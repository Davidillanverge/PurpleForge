"""Deterministic forge v2 steps the API runs itself (no AI): check, compile + guardrail, generate.

Drives the lab FSM designed → compiled → ready purely on LabSpec v2 — an LLM can never
talk a lab into READY.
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


def resolve_spec(repo_root: Path, spec_path: str, lab_name: str) -> tuple[Path, dict[str, Any]]:
    """Verify ``generated/<lab>/spec.yml`` (or legacy ``specs/<x>.yml``) exists, is LabSpec v2, and matches ``lab_name``."""
    gen_dir = (repo_root / "generated").resolve()
    specs_dir = (repo_root / "specs").resolve()
    path = (repo_root / spec_path).resolve()
    in_allowed = path.is_relative_to(gen_dir) or path.is_relative_to(specs_dir)
    if not in_allowed or path.suffix not in (".yml", ".yaml", ".json"):
        raise SpecError(f"spec_path must be a .yml/.yaml/.json under generated/<lab>/, got {spec_path!r}")
    if not path.is_file():
        raise SpecError(f"spec not found: {spec_path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise SpecError(f"{spec_path}: invalid YAML/JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != "2.0":
        raise SpecError(f"{spec_path}: expected LabSpec v2 (schema_version: '2.0')")
    name = (data.get("metadata") or {}).get("id")
    if name != lab_name:
        raise SpecError(f"{spec_path}: metadata.id is {name!r}, expected {lab_name!r}")
    return path, data


async def run_forge(repo_root: Path, *args: str, timeout: float) -> ForgeStep:
    env = scrub_env(os.environ)
    env["PYTHONPATH"] = forge_pythonpath(env)
    res = await run_subprocess([sys.executable, "-m", "forge", *args], cwd=repo_root, env=env, timeout=timeout)
    code = res.data.get("exit_code")
    return ForgeStep(command="forge " + " ".join(args), exit_code=code, ok=code == 0, output=res.content)


async def check_spec(repo_root: Path, spec: Path, *, timeout: float) -> ForgeStep:
    """``forge check <spec>``: parse, schema-validate, and reconcile LabSpec v2 without writing."""
    rel = str(spec.relative_to(repo_root.resolve()))
    return await run_forge(repo_root, "check", rel, timeout=timeout)


async def compile_and_guardrail(repo_root: Path, spec: Path, lab_name: str, *, timeout: float) -> list[ForgeStep]:
    """``forge generate`` + ``forge guardrail`` into ``generated/<lab>/``."""
    out_dir = str(repo_root / "generated" / lab_name)
    rel = str(spec.relative_to(repo_root.resolve()))
    steps = [await run_forge(repo_root, "generate", rel, "--out-dir", out_dir, timeout=timeout)]
    if steps[0].ok:
        steps.append(await run_forge(repo_root, "guardrail", rel, "--out-dir", out_dir, timeout=timeout))
    return steps


async def generate(repo_root: Path, spec: Path, lab_name: str, *, timeout: float) -> tuple[ForgeStep, list[str]]:
    """``forge generate`` into ``<repo_root>/generated/<lab>/`` (cloud-free, deterministic)."""
    out_dir = repo_root / "generated" / lab_name
    rel = str(spec.relative_to(repo_root.resolve()))
    step = await run_forge(repo_root, "generate", rel, "--out-dir", str(out_dir), timeout=timeout)
    files = (
        sorted(str(p.relative_to(out_dir)) for p in out_dir.rglob("*") if p.is_file() and ".terraform" not in p.parts)
        if out_dir.is_dir()
        else []
    )
    return step, files


async def export(repo_root: Path, spec: Path, dest: Path, *, timeout: float) -> ForgeStep:
    """``forge export``: package the lab into ``dest`` (outside ``generated/``) without touching it."""
    rel = str(spec.relative_to(repo_root.resolve()))
    return await run_forge(repo_root, "export", rel, "--output", str(dest), timeout=timeout)
