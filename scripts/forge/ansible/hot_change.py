"""Incremental hot-change playbook generator (apply + rollback) using primitives only."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge.core import dump_yaml
from forge.models import ParsedSpec
from forge.primitives import compile_primitive_rollback, compile_primitive_step, wrap_block_rescue


@dataclass
class HotChangeStep:
    id: str
    target_machine: str
    primitive: str
    params: dict[str, Any] = field(default_factory=dict)
    rollback_params: dict[str, Any] | None = None
    description: str = ""


def _check_upload(src: str, step_id: str, lab_dir: Path) -> None:
    """The upload must exist and belong to this lab (never another lab's files)."""
    uploads = (lab_dir / "uploads").resolve()
    full = (lab_dir.resolve().parents[1] / src).resolve()
    if not full.is_relative_to(uploads) or not full.is_file():
        raise ValueError(f"hot-change step '{step_id}': {src!r} is not a file uploaded for this lab")


def generate_hot_change_playbook(
    plan_id: str,
    steps: list[HotChangeStep],
    parsed: ParsedSpec,
    out_dir: Path,
    *,
    secrets: dict[str, Any] | None = None,
) -> tuple[Path, Path]:
    """Generate incremental apply + rollback playbooks under ``ansible/playbooks/hot-changes/``."""
    machines = {m.id: m for m in parsed.spec.machines}
    hc_dir = out_dir / "ansible" / "playbooks" / "hot-changes"
    hc_dir.mkdir(parents=True, exist_ok=True)

    apply_plays: list[dict[str, Any]] = []
    rollback_plays: list[dict[str, Any]] = []

    for step in steps:
        m = machines.get(step.target_machine)
        if m is None:
            raise ValueError(f"hot-change step '{step.id}' targets unknown machine '{step.target_machine}'")
        if step.primitive == "copy_file":
            _check_upload(str(step.params.get("src") or ""), step.id, out_dir)
        tasks = compile_primitive_step(
            step.primitive, step.params,
            label=f"hot:{plan_id}:{step.id}:{step.primitive}",
            os_family=m.os.family, secrets=secrets, supernet=parsed.spec.network.supernet,
        )
        apply_plays.append(
            {
                "name": f"PurpleForge | hot-change | {plan_id} | {step.id} -> {step.target_machine}",
                "hosts": step.target_machine,
                "gather_facts": False,
                "tasks": wrap_block_rescue(tasks, label=f"hot:{plan_id}:{step.id}"),
            }
        )
        rb_tasks = compile_primitive_rollback(
            step.primitive, step.rollback_params or step.params,
            label=f"hot-rollback:{plan_id}:{step.id}", os_family=m.os.family,
        )
        if rb_tasks:
            rollback_plays.append(
                {
                    "name": f"PurpleForge | hot-rollback | {plan_id} | {step.id} -> {step.target_machine}",
                    "hosts": step.target_machine,
                    "gather_facts": False,
                    "tasks": rb_tasks,
                }
            )

    apply_path = hc_dir / f"{plan_id}-apply.yml"
    rollback_path = hc_dir / f"{plan_id}-rollback.yml"
    apply_path.write_text(dump_yaml(apply_plays or [{"name": "noop", "hosts": "all", "tasks": []}]), encoding="utf-8")
    rollback_path.write_text(dump_yaml(list(reversed(rollback_plays)) or [{"name": "noop", "hosts": "all", "tasks": []}]), encoding="utf-8")
    return apply_path, rollback_path
