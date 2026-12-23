"""Deterministic engine tools for CrewAI agents:
- PFSpecValidateTool: validates a LabSpec v2 file + dry-run ArtifactResolver
- PFStateDiffTool: reads Desired State vs Actual State and returns DriftReport
- PFValidationProbeTool: runs 3-level ValidationExecutor and persists report
- PFHotChangeTool: compiles + executes approved hot-change playbooks (with approval gate & events)
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from pathlib import Path
from typing import Any

from crewai.tools import BaseTool
from pydantic import BaseModel, Field, PrivateAttr, ValidationError

from core.approvals import ApprovalGate
from core.events import EventEmitter, EventType
from core.security import PathGuard, truncate
from forge.artifacts import ArtifactResolutionError, ArtifactResolver
from forge.config import HotChangeStep, generate_hot_change_playbook
from forge.secrets import derive_secrets
from forge.spec import SpecValidationError, parse_spec
from forge.state import discover_actual_state, load_actual_state, reconcile_states
from forge.translator import load_spec_unvalidated
from forge.validation import ProbeRunner, ValidationExecutor


# --------------------------------------------------------------------------- Spec Validate


class SpecValidateInput(BaseModel):
    spec_path: str = Field(description="Repo-relative path to a LabSpec v2 YAML/JSON file.")


class PFSpecValidateTool(BaseTool):
    name: str = "spec_validate"
    description: str = (
        "Validate a LabSpec v2 file against its schema, dependency graph, defense reconciliation, "
        "and dry-run ArtifactResolver. Returns JSON summary or exact validation errors."
    )
    args_schema: type[BaseModel] = SpecValidateInput

    _repo_root: Path = PrivateAttr()
    _guard: PathGuard = PrivateAttr()

    def __init__(self, repo_root: Path, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._repo_root = Path(repo_root).resolve()
        self._guard = PathGuard(self._repo_root, [self._repo_root / "specs", self._repo_root / "generated"])

    def _run(self, spec_path: str) -> str:
        try:
            resolved = self._guard.resolve(spec_path)
        except PermissionError as exc:
            return f"refused: {exc}"
        try:
            parsed = parse_spec(resolved)
            artifacts = ArtifactResolver(self._repo_root).resolve_all(
                parsed.spec, self._repo_root / "generated" / parsed.spec.metadata.id, dry_run=True
            )
        except (SpecValidationError, ArtifactResolutionError) as exc:
            return f"INVALID:\n{exc}"
        return json.dumps(
            {
                "valid": True,
                "lab_id": parsed.spec.metadata.id,
                "spec_hash": parsed.spec_hash,
                "resolved_ips": parsed.resolved_ips,
                "artifacts": [a.id for a in artifacts],
                "excluded_controls": [c.model_dump() for c in parsed.reconciliation.excluded_controls],
                "warnings": parsed.warnings,
            },
            indent=2,
        )


def format_schema_errors(exc: Exception, *, max_items: int = 30) -> str:
    """Turn verbose Pydantic ValidationErrors into a compact, actionable bullet list."""
    if isinstance(exc, ValidationError):
        lines: list[str] = []
        seen: set[str] = set()
        for err in exc.errors():
            loc = ".".join(str(p) for p in err.get("loc", ()))
            msg = err.get("msg", "invalid")
            line = f"- {loc}: {msg}" if loc else f"- {msg}"
            if line not in seen:
                seen.add(line)
                lines.append(line)
            if len(lines) >= max_items:
                remaining = len(exc.errors()) - max_items
                if remaining > 0:
                    lines.append(f"... (+{remaining} more errors)")
                break
        return f"{len(exc.errors())} LabSpecV2 schema errors:\n" + "\n".join(lines)
    return truncate(str(exc), 2000)


class PFSpecSchemaCheckTool(BaseTool):
    """Pure LabSpecV2 Pydantic schema check (no static business-rule or defense-reconciliation blocking)."""

    name: str = "spec_schema_check"
    description: str = (
        "Check YAML syntax and LabSpecV2 Pydantic field names/types plus design mistakes that would leave a "
        "vulnerability unexploitable or a probe unable to fail. "
        "Always call this after writing or editing specs/<lab_id>.spec.yml and fix any reported field errors."
    )
    args_schema: type[BaseModel] = SpecValidateInput

    _repo_root: Path = PrivateAttr()
    _guard: PathGuard = PrivateAttr()

    def __init__(self, repo_root: Path, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._repo_root = Path(repo_root).resolve()
        self._guard = PathGuard(self._repo_root, [self._repo_root / "specs", self._repo_root / "generated"])

    def _run(self, spec_path: str) -> str:
        try:
            resolved = self._guard.resolve(spec_path)
        except PermissionError as exc:
            return f"refused: {exc}"
        try:
            parsed = load_spec_unvalidated(resolved)
        except Exception as exc:  # noqa: BLE001
            return f"SCHEMA_ERROR:\n{format_schema_errors(exc)}"
        from forge.effects import design_findings
        from forge.primitives import KNOWN_PRIMITIVES

        bad_prims: list[str] = []
        for v in parsed.spec.vulnerabilities:
            for idx, st in enumerate(v.steps):
                if st.primitive not in KNOWN_PRIMITIVES:
                    bad_prims.append(
                        f"- vulnerabilities.{v.id}.steps.{idx}: unknown primitive {st.primitive!r}"
                    )
        if bad_prims:
            avail = ", ".join(sorted(KNOWN_PRIMITIVES))
            return "SCHEMA_ERROR:\n" + "\n".join(bad_prims) + f"\nAvailable primitives: {avail}"
        findings = design_findings(parsed.spec)
        if findings:
            return "SCHEMA_ERROR:\n" + "\n".join(f"- {f}" for f in findings)
        return json.dumps(
            {
                "schema_ok": True,
                "lab_id": parsed.spec.metadata.id,
                "machines": len(parsed.spec.machines),
                "vulnerabilities": len(parsed.spec.vulnerabilities),
            },
            indent=2,
        )


# --------------------------------------------------------------------------- State Diff


class StateDiffInput(BaseModel):
    spec_path: str = Field(description="Repo-relative path to the desired LabSpec v2 file.")


class PFStateDiffTool(BaseTool):
    name: str = "state_diff"
    description: str = (
        "Compare Desired State (LabSpec v2) against Actual State (generated/<lab>/actual-state.json) "
        "and return a deterministic DriftReport JSON."
    )
    args_schema: type[BaseModel] = StateDiffInput

    _repo_root: Path = PrivateAttr()

    def __init__(self, repo_root: Path, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._repo_root = Path(repo_root).resolve()

    def _run(self, spec_path: str) -> str:
        try:
            parsed = load_spec_unvalidated((self._repo_root / spec_path).resolve())
        except Exception as exc:  # noqa: BLE001
            return f"UNREADABLE SPEC:\n{exc}"
        lab_dir = self._repo_root / "generated" / parsed.spec.metadata.id
        actual = load_actual_state(lab_dir) or discover_actual_state(lab_dir, parsed)
        drift = reconcile_states(parsed, actual)
        return drift.model_dump_json(indent=2)


# --------------------------------------------------------------------------- Validation Probe


class ValidationProbeInput(BaseModel):
    spec_path: str = Field(description="Repo-relative path to LabSpec v2.")
    phase: str = Field(default="ad_hoc", description="initial | final | ad_hoc")


class PFValidationProbeTool(BaseTool):
    name: str = "validation_probe"
    description: str = (
        "Run deterministic 3-level validation probes (infrastructure, configuration, scenario) "
        "declared in LabSpec v2 and return structured ValidationReport JSON with concrete evidence."
    )
    args_schema: type[BaseModel] = ValidationProbeInput

    _repo_root: Path = PrivateAttr()
    _probe_runner: ProbeRunner | None = PrivateAttr(default=None)

    def __init__(self, repo_root: Path, *, probe_runner: ProbeRunner | None = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._repo_root = Path(repo_root).resolve()
        self._probe_runner = probe_runner

    def _run(self, spec_path: str, phase: str = "ad_hoc") -> str:
        try:
            parsed = load_spec_unvalidated((self._repo_root / spec_path).resolve())
        except Exception as exc:  # noqa: BLE001
            return f"UNREADABLE SPEC:\n{exc}"
        lab_dir = self._repo_root / "generated" / parsed.spec.metadata.id
        executor = ValidationExecutor(lab_dir, parsed, probe_runner=self._probe_runner)
        report = executor.run(phase=phase)
        executor.save(report)
        return report.model_dump_json(indent=2)


# --------------------------------------------------------------------------- Hot Change Compiler/Runner


class HotChangeInput(BaseModel):
    spec_path: str = Field(description="Repo-relative path to LabSpec v2.")
    plan_id: str = Field(description="Approved ChangePlan ID.")
    steps: list[dict[str, Any]] = Field(description="List of HotChangeStep dicts to compile into a targeted playbook.")


class PFHotChangeTool(BaseTool):
    name: str = "compile_hot_change"
    description: str = (
        "Compile approved hot-change steps into an incremental Ansible playbook (+ rollback playbook) "
        "under generated/<lab>/ansible/playbooks/ without touching Terraform."
    )
    args_schema: type[BaseModel] = HotChangeInput

    _repo_root: Path = PrivateAttr()
    _spec_lock: str | None = PrivateAttr(default=None)
    _approval_gate: ApprovalGate | None = PrivateAttr(default=None)
    _emitter: EventEmitter | None = PrivateAttr(default=None)
    _event_loop: asyncio.AbstractEventLoop | None = PrivateAttr(default=None)

    def __init__(
        self,
        repo_root: Path,
        *,
        spec_lock: str | None = None,
        approval_gate: ApprovalGate | None = None,
        emitter: EventEmitter | None = None,
        event_loop: asyncio.AbstractEventLoop | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._repo_root = Path(repo_root).resolve()
        self._spec_lock = spec_lock
        self._approval_gate = approval_gate
        self._emitter = emitter
        self._event_loop = event_loop

    def _run(self, spec_path: str, plan_id: str, steps: list[dict[str, Any]]) -> str:
        call_id = f"crew-{uuid.uuid4().hex[:12]}"
        started = time.monotonic()
        if self._emitter is not None:
            self._emitter.emit_sync(
                EventType.TOOL_CALL,
                loop=self._event_loop,
                id=call_id,
                name=self.name,
                arguments={"spec_path": spec_path, "plan_id": plan_id, "step_count": len(steps)},
            )

        if self._spec_lock and (self._repo_root / spec_path).resolve() != (self._repo_root / self._spec_lock).resolve():
            msg = f"refused: locked to {self._spec_lock} (got {spec_path})"
            if self._emitter is not None:
                self._emitter.emit_sync(
                    EventType.TOOL_RESULT, loop=self._event_loop, id=call_id, name=self.name,
                    is_error=True, content=msg, data={"refused": True},
                    duration_ms=int((time.monotonic() - started) * 1000),
                )
            return msg

        try:
            parsed = load_spec_unvalidated((self._repo_root / spec_path).resolve())
            typed_steps: list[HotChangeStep] = []
            for idx, s in enumerate(steps, 1):
                if isinstance(s, HotChangeStep):
                    typed_steps.append(s)
                    continue
                if not isinstance(s, dict):
                    raise ValueError(f"step #{idx} must be a dict, got {type(s).__name__}")
                target_machine = str(s.get("target_machine") or s.get("target") or "").strip()
                primitive = str(s.get("primitive") or "").strip()
                if not target_machine:
                    raise ValueError(f"step #{idx} missing required 'target_machine' (or 'target')")
                if not primitive:
                    raise ValueError(f"step #{idx} missing required 'primitive'")
                typed_steps.append(
                    HotChangeStep(
                        id=str(s.get("id") or f"step-{idx}"),
                        target_machine=target_machine,
                        primitive=primitive,
                        params=dict(s.get("params") or {}),
                        rollback_params=dict(s["rollback_params"]) if s.get("rollback_params") is not None else None,
                        description=str(s.get("description") or ""),
                    )
                )
            lab_dir = self._repo_root / "generated" / parsed.spec.metadata.id
            secrets = derive_secrets(parsed.spec)
            apply_pb, rollback_pb = generate_hot_change_playbook(
                plan_id, typed_steps, parsed, lab_dir, secrets=secrets
            )
        except Exception as exc:  # noqa: BLE001
            msg = f"error compiling hot-change: {exc}"
            if self._emitter is not None:
                self._emitter.emit_sync(
                    EventType.TOOL_RESULT, loop=self._event_loop, id=call_id, name=self.name,
                    is_error=True, content=truncate(msg, 4_000), data={},
                    duration_ms=int((time.monotonic() - started) * 1000),
                )
            return msg

        rel_apply = str(apply_pb.relative_to(self._repo_root))
        rel_rollback = str(rollback_pb.relative_to(self._repo_root))
        out = json.dumps(
            {
                "plan_id": plan_id,
                "apply_playbook": rel_apply,
                "rollback_playbook": rel_rollback,
                "step_count": len(typed_steps),
                "run_hint": (
                    f"docker exec pf-ansible ansible-playbook "
                    f"-i /repo/generated/{parsed.spec.metadata.id}/ansible/inventory/hosts.yml "
                    f"/repo/{rel_apply}"
                ),
            },
            indent=2,
        )
        if self._emitter is not None:
            self._emitter.emit_sync(
                EventType.TOOL_RESULT, loop=self._event_loop, id=call_id, name=self.name,
                is_error=False, content=out, data={"exit_code": 0},
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        return out
