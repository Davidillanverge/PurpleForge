"""Toolsets for CLI subscription brains (Claude Code / GitHub Copilot) via ``mcp_server.agent_tools``.

Policies (``DEPLOY_BASH_DENY``, ``READONLY_BASH``, ``VALIDATOR_BASH_DENY``,
``FORGE_BY_MODE``, ``REFERENCE_HOSTS``) come from ``core.policies`` — shared as a
single source of truth with the CrewAI engine in ``src/crew/toolsets.py``.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import ClassVar, Literal

import yaml
from pydantic import BaseModel, Field

from agents.background import make_forge_wait_tool
from agents.tools import (
    BashTool,
    FileEditTool,
    FileReadTool,
    FileWriteTool,
    ForgeTool,
    GlobTool,
    GrepTool,
    PathGuard,
    Tool,
    ToolResult,
    WebFetchTool,
    forge_pythonpath,
    run_subprocess,
    scrub_env,
)
from core.policies import (
    DEPLOY_BASH_DENY,
    FORGE_BY_MODE,
    READONLY_BASH,
    REFERENCE_HOSTS,
    SCRATCH_DIR,
    VALIDATOR_BASH_DENY,
    VALIDATOR_FORGE_SUBCOMMANDS,
    Mode,
)

TOOLSETS = ("lab-designer", "deploy-operator", "deploy-operator-teardown", "purple-validator", "catalog-author")

_CHECK_SCRIPT = r"""
import sys
from pathlib import Path
import jsonschema, yaml, forge

action, target = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "")

def schema_for(p):
    if "vulnerabilities" in p.parts:
        return forge.load_vulnerability_schema()
    if "themes" in p.parts:
        return forge.load_theme_schema()
    return None

def check(p):
    p = Path(p)
    schema = schema_for(p)
    if schema is None:
        print(f"{p}: no JSON Schema for this location (only catalog/vulnerabilities, catalog/themes)")
        return True
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    errors = sorted(jsonschema.Draft202012Validator(schema).iter_errors(data), key=str)
    for e in errors:
        print(f"{p}: {'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}")
    if not errors and "vulnerabilities" in p.parts:
        missing = [k for k in ("mitigate", "neutralized_by") if not data.get(k)]
        for k in missing:
            print(f"{p}: missing {k} (invariant #2)")
        return not missing
    return not errors

if action == "validate_file":
    ok = check(target)
else:
    files = sorted(Path("catalog/vulnerabilities").glob("*.yml")) + sorted(Path("catalog/themes").glob("*.yml"))
    ok = all([check(f) for f in files])
    forge.load_vuln_catalog()
    print(f"checked {len(files)} catalog files")
print("OK" if ok else "FAIL")
sys.exit(0 if ok else 1)
"""


class CatalogCheckInput(BaseModel):
    action: Literal["validate_file", "catalog_suite", "lab_spec_check"] = Field(
        description="validate_file, catalog_suite, or lab_spec_check on a scratch spec."
    )
    path: str | None = Field(default=None, description="File for validate_file / lab_spec_check.")


class CatalogCheckTool(Tool):
    name = "catalog_check"
    description = "Validate catalog content with forge's own schemas and loaders (fixed commands, no shell)."
    Input: ClassVar[type[BaseModel]] = CatalogCheckInput

    def __init__(self, repo_root: Path) -> None:
        self.repo_root = Path(repo_root)
        self.catalog_guard = PathGuard(repo_root, [repo_root / "catalog"])
        self.scratch_guard = PathGuard(repo_root, [repo_root / SCRATCH_DIR])
        env = scrub_env(os.environ)
        env["PYTHONPATH"] = forge_pythonpath(env)
        self.env = env

    async def run(self, args: BaseModel) -> ToolResult:
        assert isinstance(args, CatalogCheckInput)
        try:
            if args.action == "validate_file":
                if not args.path:
                    return ToolResult(content="validate_file needs a path", is_error=True)
                argv = [
                    sys.executable,
                    "-c",
                    _CHECK_SCRIPT,
                    "validate_file",
                    str(self.catalog_guard.resolve(args.path)),
                ]
            elif args.action == "catalog_suite":
                argv = [sys.executable, "-c", _CHECK_SCRIPT, "catalog_suite"]
            else:
                if not args.path:
                    return ToolResult(content="lab_spec_check needs a path", is_error=True)
                spec = self.scratch_guard.resolve(args.path)
                argv = [sys.executable, "-m", "forge", "lab-spec", str(spec), "--check-only"]
        except PermissionError as exc:
            return ToolResult(content=str(exc), is_error=True)
        return await run_subprocess(argv, cwd=self.repo_root, env=self.env, timeout=300)


def _resolve_lab_dir(repo_root: Path, spec_path: str) -> tuple[str, Path]:
    full = (repo_root / spec_path).resolve()
    if not full.is_file():
        raise ValueError(f"spec not found: {spec_path}")
    data = yaml.safe_load(full.read_text(encoding="utf-8")) or {}
    lab = (data.get("metadata") or {}).get("id") or (data.get("lab") or {}).get("name")
    if not lab:
        raise ValueError(f"{spec_path}: missing lab name / metadata.id")
    lab_dir = repo_root / "generated" / lab
    if not ((lab_dir / "lab-manifest.json").is_file() or (lab_dir / "lab-manifest-v2.json").is_file()):
        raise ValueError(f"{lab_dir / 'lab-manifest.json'} not found — generate and deploy the lab first")
    rel = str(full.relative_to(repo_root.resolve())) if full.is_relative_to(repo_root.resolve()) else str(full)
    return rel, lab_dir


def build_toolset(
    agent: str,
    repo_root: Path,
    *,
    lab_name: str | None = None,
    spec_path: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> list[Tool]:
    """Build the lane-confined ``Tool`` list for a CLI subscription brain run."""
    repo_root = Path(repo_root)
    if agent == "lab-designer":
        if not lab_name:
            raise ValueError("lab-designer needs a lab")
        spec_rel = f"specs/{lab_name}.yml"
        spec_file = repo_root / spec_rel
        return [
            ForgeTool(
                repo_root,
                allowed_subcommands={"lab-spec"},
                required_flags={"lab-spec": {"--check-only"}},
                spec_lock=spec_rel,
            ),
            FileReadTool(repo_root),
            FileWriteTool(repo_root, roots=[spec_file]),
            FileEditTool(repo_root, roots=[spec_file]),
            GrepTool(repo_root),
            GlobTool(repo_root),
        ]

    if agent in ("deploy-operator", "deploy-operator-teardown"):
        if not spec_path:
            raise ValueError(f"{agent} needs a spec")
        mode = Mode.TEARDOWN if agent.endswith("teardown") else Mode.DEPLOY
        return [
            ForgeTool(
                repo_root,
                allowed_subcommands=FORGE_BY_MODE[mode],
                spec_lock=spec_path,
                forbidden_flags={"--skip-guardrail"},
                required_flags={"teardown": {"--force"}},
                allow_cloud_credentials=True,
                environ=environ,
            ),
            BashTool(
                repo_root,
                deny_patterns=DEPLOY_BASH_DENY,
                approve_unless_readonly=READONLY_BASH,
                allow_cloud_credentials=True,
                environ=environ,
            ),
            FileReadTool(repo_root),
            GrepTool(repo_root),
            GlobTool(repo_root),
            make_forge_wait_tool(),
        ]

    if agent == "purple-validator":
        if not spec_path:
            raise ValueError("purple-validator needs a spec")
        rel_spec, lab_dir = _resolve_lab_dir(repo_root, spec_path)
        return [
            ForgeTool(repo_root, allowed_subcommands=VALIDATOR_FORGE_SUBCOMMANDS, spec_lock=rel_spec),
            BashTool(repo_root, deny_patterns=VALIDATOR_BASH_DENY),
            FileReadTool(repo_root),
            FileWriteTool(repo_root, roots=[lab_dir]),
            GrepTool(repo_root),
            GlobTool(repo_root),
            make_forge_wait_tool(),
        ]

    if agent == "catalog-author":
        (repo_root / SCRATCH_DIR).mkdir(parents=True, exist_ok=True)
        roots = [repo_root / "catalog", repo_root / "templates" / "ansible" / "vulns", repo_root / SCRATCH_DIR]
        return [
            FileReadTool(repo_root),
            FileWriteTool(repo_root, roots=roots),
            FileEditTool(repo_root, roots=roots),
            GrepTool(repo_root),
            GlobTool(repo_root),
            WebFetchTool(REFERENCE_HOSTS),
            CatalogCheckTool(repo_root),
        ]

    raise ValueError(f"unknown toolset {agent!r}; known: {', '.join(TOOLSETS)}")
