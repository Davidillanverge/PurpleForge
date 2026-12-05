"""Deterministic forge steps the API runs itself (no AI): compile + guardrail.

They drive the lab FSM designed → compiled → ready. Running them here — not via
an agent — keeps the gate deterministic: an LLM can't talk a lab into READY.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel

from core.security import forge_pythonpath, run_subprocess, scrub_env


class ForgeStep(BaseModel):
    command: str
    exit_code: int | None
    ok: bool
    output: str


class SpecError(ValueError):
    pass


def _is_v2_spec(data: Any) -> bool:
    return isinstance(data, dict) and data.get("schema_version") == "2.0"


def resolve_spec(repo_root: Path, spec_path: str, lab_name: str) -> tuple[Path, dict[str, Any]]:
    """specs/<x>.yml|.json inside the repo, existing, whose metadata.id (v2) or lab.name matches the lab.
    Returns the resolved path and the parsed spec."""
    specs_dir = (repo_root / "specs").resolve()
    path = (repo_root / spec_path).resolve()
    if not path.is_relative_to(specs_dir) or path.suffix not in (".yml", ".yaml", ".json"):
        raise SpecError(f"spec_path must be a .yml/.json under specs/, got {spec_path!r}")
    if not path.is_file():
        raise SpecError(f"spec not found: {spec_path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise SpecError(f"{spec_path}: invalid YAML/JSON: {exc}") from exc
    if _is_v2_spec(data):
        name = (data.get("metadata") or {}).get("id")
        if name != lab_name:
            raise SpecError(f"{spec_path}: metadata.id is {name!r}, expected {lab_name!r}")
        return path, data
    name = (data.get("lab") or {}).get("name") if isinstance(data, dict) else None
    if name != lab_name:
        raise SpecError(f"{spec_path}: lab.name is {name!r}, expected {lab_name!r}")
    return path, data


def _check_v2_spec(repo_root: Path, spec: Path) -> ForgeStep:
    from forge.artifacts import ArtifactResolutionError, ArtifactResolver
    from forge.spec import SpecValidationError, parse_spec

    rel = str(spec.relative_to(repo_root.resolve()))
    try:
        parsed = parse_spec(spec)
        artifacts = ArtifactResolver(repo_root).resolve_all(
            parsed.spec, repo_root / "generated" / parsed.spec.metadata.id, dry_run=True
        )
    except (SpecValidationError, ArtifactResolutionError) as exc:
        return ForgeStep(command=f"forge spec-v2 check {rel}", exit_code=1, ok=False, output=str(exc))
    summary = (
        f"PASS: LabSpec v2 valid (hash={parsed.spec_hash[:12]}, "
        f"machines={len(parsed.spec.machines)}, vulns={len(parsed.spec.vulnerabilities)}, "
        f"artifacts={len(artifacts)}, isolation={parsed.spec.network.isolation})"
    )
    return ForgeStep(command=f"forge spec-v2 check {rel}", exit_code=0, ok=True, output=summary)


def _compile_v2_spec(repo_root: Path, spec: Path, lab_name: str) -> list[ForgeStep]:
    from forge.artifacts import ArtifactResolutionError, ArtifactResolver
    from forge.config import generate_configuration
    from forge.spec import SpecValidationError, parse_spec

    rel = str(spec.relative_to(repo_root.resolve()))
    out_dir = repo_root / "generated" / lab_name
    try:
        parsed = parse_spec(spec)
        resolved_artifacts = ArtifactResolver(repo_root).resolve_all(parsed.spec, out_dir, allow_network=False)
        generate_configuration(parsed, resolved_artifacts, out_dir)
    except (SpecValidationError, ArtifactResolutionError) as exc:
        return [ForgeStep(command=f"forge spec-v2 compile {rel}", exit_code=1, ok=False, output=str(exc))]

    step_compile = ForgeStep(
        command=f"forge spec-v2 compile {rel}",
        exit_code=0,
        ok=True,
        output=f"compiled LabSpec v2 (hash={parsed.spec_hash[:12]}) -> generated/{lab_name}/",
    )
    # Guardrail invariants check for v2 (isolation=vpn-only + zero reconciliation failures)
    guard_ok = parsed.spec.network.isolation == "vpn-only" and not parsed.reconciliation.failures
    step_guard = ForgeStep(
        command=f"forge spec-v2 guardrail {rel}",
        exit_code=0 if guard_ok else 1,
        ok=guard_ok,
        output="PASS: isolation=vpn-only, defense reconciliation clean" if guard_ok else "FAIL: guardrail violation",
    )
    return [step_compile, step_guard]


async def run_forge(repo_root: Path, *args: str, timeout: float) -> ForgeStep:
    env = scrub_env(os.environ)
    env["PYTHONPATH"] = forge_pythonpath(env)
    res = await run_subprocess([sys.executable, "-m", "forge", *args], cwd=repo_root, env=env, timeout=timeout)
    code = res.data.get("exit_code")
    return ForgeStep(command="forge " + " ".join(args), exit_code=code, ok=code == 0, output=res.content)


async def compile_and_guardrail(repo_root: Path, spec: Path, lab_name: str, *, timeout: float) -> list[ForgeStep]:
    """``forge lab-spec`` then (only if it passed) ``forge guardrail`` (supports LabSpec v2 natively)."""
    try:
        raw = yaml.safe_load(spec.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        raw = None
    if _is_v2_spec(raw):
        return _compile_v2_spec(repo_root, spec, lab_name)
    out_dir = str(repo_root / "generated" / lab_name)
    rel = str(spec.relative_to(repo_root.resolve()))
    steps = [await run_forge(repo_root, "lab-spec", rel, "--out-dir", out_dir, timeout=timeout)]
    if steps[0].ok:
        steps.append(await run_forge(repo_root, "guardrail", rel, "--out-dir", out_dir, timeout=timeout))
    return steps


async def check_spec(repo_root: Path, spec: Path, *, timeout: float) -> ForgeStep:
    """``forge lab-spec --check-only``: validate + reconcile, writes nothing (supports LabSpec v2 natively)."""
    try:
        raw = yaml.safe_load(spec.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        raw = None
    if _is_v2_spec(raw):
        return _check_v2_spec(repo_root, spec)
    rel = str(spec.relative_to(repo_root.resolve()))
    return await run_forge(repo_root, "lab-spec", rel, "--check-only", timeout=timeout)


async def generate(repo_root: Path, spec: Path, lab_name: str, *, timeout: float) -> tuple[ForgeStep, list[str]]:
    """``forge generate`` into <repo_root>/generated/<lab>/ (no --plan: no cloud calls).
    Returns the step and the generated files (relative to the lab dir)."""
    out_dir = repo_root / "generated" / lab_name
    rel = str(spec.relative_to(repo_root.resolve()))
    step = await run_forge(repo_root, "generate", rel, "--out-dir", str(out_dir), timeout=timeout)
    files = (
        sorted(str(p.relative_to(out_dir)) for p in out_dir.rglob("*") if p.is_file() and ".terraform" not in p.parts)
        if out_dir.is_dir()
        else []
    )
    return step, files
