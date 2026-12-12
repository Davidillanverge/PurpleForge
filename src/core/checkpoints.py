"""Phase checkpoint persistence for BuildLabFlow (engine-agnostic, zero crewai import).

Stored at ``generated/<lab_id>/build-checkpoint.json`` so any phase
(``design``, ``architecture``, ``deploy``, ``validation``, ``reporting``)
can be resumed without re-executing earlier phases.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

BuildPhase = Literal["design", "architecture", "deploy", "validation", "reporting"]
BUILD_PHASES: tuple[BuildPhase, ...] = ("design", "architecture", "deploy", "validation", "reporting")
CHECKPOINT_FILENAME = "build-checkpoint.json"


def checkpoint_path(repo_root: Path, lab_id: str) -> Path:
    return Path(repo_root).resolve() / "generated" / lab_id / CHECKPOINT_FILENAME


def load_build_checkpoint(repo_root: Path, lab_id: str) -> dict[str, Any] | None:
    p = checkpoint_path(repo_root, lab_id)
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def save_build_checkpoint(repo_root: Path, lab_id: str, payload: dict[str, Any]) -> Path:
    p = checkpoint_path(repo_root, lab_id)
    p.parent.mkdir(parents=True, exist_ok=True)
    record = {**payload, "updated_at": datetime.now(timezone.utc).isoformat()}
    p.write_text(json.dumps(record, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
    return p


def resumable_phases(repo_root: Path, lab_id: str, *, lab_state: str | None = None) -> dict[str, bool]:
    """Return which creation phases can be started/resumed right now for ``lab_id``."""
    ck = load_build_checkpoint(repo_root, lab_id) or {}
    completed = set(ck.get("completed_phases") or [])
    has_infra = bool(ck.get("infra_design"))
    needs_offensive = ck.get("needs_offensive", True)
    has_design = "design" in completed or (has_infra and (not needs_offensive or bool(ck.get("ctf_design"))))
    spec_rel = ck.get("spec_path") or f"generated/{lab_id}/spec.yml"
    spec_exists = (Path(repo_root).resolve() / spec_rel).is_file()
    has_arch = "architecture" in completed and spec_exists
    has_deploy = "deploy" in completed or lab_state in ("deployed", "validated")
    return {
        "design": True,
        "architecture": has_design,
        "deploy": has_arch,
        "validation": has_deploy,
        "reporting": bool(completed),
    }
