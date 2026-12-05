"""Toolsets for CLI subscription brains (Claude Code / GitHub Copilot) via ``mcp_server.agent_tools``.

Policies (``DEPLOY_BASH_DENY``, ``READONLY_BASH``, ``VALIDATOR_BASH_DENY``,
``FORGE_BY_MODE``) come from ``core.policies`` — shared as a single source of
truth with the CrewAI engine in ``src/crew/toolsets.py``.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

import yaml

from agents.background import make_forge_wait_tool
from agents.tools import (
    BashTool,
    FileEditTool,
    FileReadTool,
    FileWriteTool,
    ForgeTool,
    GlobTool,
    GrepTool,
    Tool,
)
from core.policies import (
    DEPLOY_BASH_DENY,
    FORGE_BY_MODE,
    READONLY_BASH,
    VALIDATOR_BASH_DENY,
    VALIDATOR_FORGE_SUBCOMMANDS,
    Mode,
)

TOOLSETS = ("lab-designer", "deploy-operator", "deploy-operator-teardown", "purple-validator")


def _resolve_lab_dir(repo_root: Path, spec_path: str) -> tuple[str, Path]:
    full = (repo_root / spec_path).resolve()
    if not full.is_file():
        raise ValueError(f"spec not found: {spec_path}")
    data = yaml.safe_load(full.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict) or data.get("schema_version") != "2.0":
        raise ValueError(f"{spec_path}: expected LabSpec v2 (schema_version: '2.0')")
    lab = (data.get("metadata") or {}).get("id")
    if not lab:
        raise ValueError(f"{spec_path}: missing metadata.id")
    lab_dir = repo_root / "generated" / lab
    if not (lab_dir / "lab-manifest-v2.json").is_file():
        raise ValueError(f"{lab_dir / 'lab-manifest-v2.json'} not found — generate and deploy the lab first")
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
        spec_rel = f"specs/{lab_name}.spec.yml"
        spec_file = repo_root / spec_rel
        return [
            ForgeTool(
                repo_root,
                allowed_subcommands={"check"},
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

    raise ValueError(f"unknown toolset {agent!r}; known: {', '.join(TOOLSETS)}")
