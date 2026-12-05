"""Incremental Hot-Change Playbook Generator.

Compiles approved ``hot_change`` steps (users, groups, permissions, policies,
service/app configs, vulnerabilities) into a targeted Ansible playbook +
paired rollback playbook, avoiding Terraform or full-lab redeployment.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from forge.spec.models import ImplementationSpec, ParsedSpec

from .drivers import compile_implementation, compile_rollback, wrap_block_rescue


class HotChangeStep(BaseModel):
    id: str
    target_machine: str
    description: str
    implementation: ImplementationSpec


def generate_hot_change_playbook(
    plan_id: str,
    steps: list[HotChangeStep],
    parsed: ParsedSpec,
    out_dir: Path,
    *,
    env_vars: dict[str, str] | None = None,
) -> tuple[Path, Path]:
    """Emit ``hot-change-<plan_id>.yml`` and ``hot-change-<plan_id>-rollback.yml``."""
    machines_by_id = {m.id: m for m in parsed.spec.machines}
    pb_dir = out_dir / "ansible" / "playbooks"
    pb_dir.mkdir(parents=True, exist_ok=True)

    apply_plays: list[dict[str, Any]] = []
    rollback_plays: list[dict[str, Any]] = []

    for step in steps:
        m = machines_by_id.get(step.target_machine)
        if m is None:
            raise ValueError(f"hot-change step {step.id!r} targets unknown machine {step.target_machine!r}")
        tasks = compile_implementation(
            step.implementation,
            label=f"hot:{plan_id}:{step.id}",
            os_family=m.os.family,
            env_vars=env_vars,
        )
        apply_plays.append(
            {
                "name": f"PurpleForge | hot-change {plan_id} | {step.id} -> {m.id}",
                "hosts": m.id,
                "gather_facts": False,
                "tasks": wrap_block_rescue(tasks, label=f"hot:{step.id}"),
            }
        )
        rb_tasks = compile_rollback(step.implementation, label=f"hot:{plan_id}:{step.id}", os_family=m.os.family)
        if rb_tasks:
            rollback_plays.append(
                {
                    "name": f"PurpleForge | hot-change-rollback {plan_id} | {step.id} -> {m.id}",
                    "hosts": m.id,
                    "gather_facts": False,
                    "tasks": rb_tasks,
                }
            )

    apply_path = pb_dir / f"hot-change-{plan_id}.yml"
    rollback_path = pb_dir / f"hot-change-{plan_id}-rollback.yml"
    apply_path.write_text(
        "---\n" + yaml.safe_dump(apply_plays, sort_keys=False, allow_unicode=True, width=120), encoding="utf-8"
    )
    rollback_path.write_text(
        "---\n"
        + yaml.safe_dump(
            list(reversed(rollback_plays)) or [{"name": "no-rollback-steps", "hosts": "all", "tasks": []}],
            sort_keys=False,
            allow_unicode=True,
            width=120,
        ),
        encoding="utf-8",
    )
    return apply_path, rollback_path
