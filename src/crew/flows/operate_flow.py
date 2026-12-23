"""OperateLabFlow — runtime lifecycle orchestration over validation_crew + deploy_crew + report_writer.

Modes:
- ``deploy``:        initial deployment via ``validation_crew`` (lab_monitor -> lab_validator)
- ``validate_only``: 3-level exploitability validation via ``validation_crew.lab_validator``
- ``modify``:        continuous change via ``deploy_crew`` (lab_manager -> deploy_operator) -> lab_validator
- ``teardown``:      controlled cost-zero destruction via ``deploy_crew.deploy_operator`` behind ApprovalGate
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Literal

from crewai.flow.flow import Flow, listen, or_, router, start
from pydantic import BaseModel

from core.approvals import ApprovalGate
from core.events import EventEmitter, EventType
from crew.agents.report_writer import generate_report
from crew.crews.deploy_crew.deploy_crew import DeployCrew
from crew.crews.validation_crew import ValidationCrew
from crew.schemas import ChangePlan, ExecutionEvidence, MonitorDiagnosis
from forge.state import discover_actual_state, reconcile_states, save_actual_state
from forge.translator import load_spec_unvalidated
from forge.validation import ProbeRunner, ValidationExecutor, ValidationReport

OperateMode = Literal["deploy", "validate_only", "modify", "teardown"]


class OperateFlowState(BaseModel):
    lab_id: str = ""
    spec_path: str = ""
    mode: OperateMode = "modify"
    change_request: str = ""
    actual_state: dict[str, Any] | None = None
    drift_report: dict[str, Any] | None = None
    monitor_diagnosis: dict[str, Any] | None = None
    initial_validation: dict[str, Any] | None = None
    change_plan: dict[str, Any] | None = None
    execution_evidence: dict[str, Any] | None = None
    final_validation: dict[str, Any] | None = None
    report: dict[str, Any] | None = None
    status: str = "pending"
    error: str = ""


class OperateLabFlow(Flow[OperateFlowState]):
    """Orchestrates validation_crew, deploy_crew (lab_manager + deploy_operator), and report_writer."""

    def __init__(
        self,
        repo_root: Path,
        spec_rel: str,
        *,
        change_request: str = "",
        mode: OperateMode = "modify",
        provider: str | None = None,
        environ: Mapping[str, str] | None = None,
        llm: Any = None,
        agent_llms: Mapping[str, Any] | None = None,
        approval_gate: ApprovalGate | None = None,
        emitter: EventEmitter | None = None,
        event_loop: asyncio.AbstractEventLoop | None = None,
        probe_runner: ProbeRunner | None = None,
        monitor_runner: Callable[[str], MonitorDiagnosis] | None = None,
        manager_runner: Callable[[dict[str, Any]], ChangePlan] | None = None,
        operator_runner: Callable[[ChangePlan], ExecutionEvidence] | None = None,
        validator_runner: Callable[[str, str], ValidationReport] | None = None,
        use_llm_for_report: bool = True,
    ) -> None:
        super().__init__()
        self._repo_root = Path(repo_root).resolve()
        self._spec_rel = spec_rel
        self._change_request = change_request
        self._mode: OperateMode = mode
        self._provider = provider
        self._environ = environ
        self._llm = llm
        self._agent_llms = dict(agent_llms or {})
        self._approval_gate = approval_gate
        self._emitter = emitter
        self._event_loop = event_loop
        self._probe_runner = probe_runner
        self._monitor_runner = monitor_runner
        self._manager_runner = manager_runner
        self._operator_runner = operator_runner
        self._validator_runner = validator_runner
        self._use_llm_for_report = use_llm_for_report
        self._parsed = None

    def _emit(self, event_type: EventType, **data: Any) -> None:
        if self._emitter is not None:
            self._emitter.emit_sync(event_type, loop=self._event_loop, **data)

    def _phase(self, phase: str, status: str, detail: str) -> None:
        self._emit(EventType.ASSISTANT_MESSAGE, content=f"[{phase.upper()}] {detail}", phase=phase, phase_status=status)

    def _lab_dir(self) -> Path:
        return self._repo_root / "generated" / self.state.lab_id

    def _run_validator(self, phase: str) -> ValidationReport:
        if self._validator_runner is not None:
            rep = self._validator_runner(self._spec_rel, phase)
        elif self._probe_runner is not None or (self._llm is None and "lab_validator" not in self._agent_llms):
            assert self._parsed is not None
            rep = ValidationExecutor(self._lab_dir(), self._parsed, probe_runner=self._probe_runner).run(phase=phase)
        else:
            out = (
                ValidationCrew(
                    self._repo_root,
                    self._spec_rel,
                    self.state.lab_id,
                    llm=self._llm,
                    agent_llms=self._agent_llms,
                    emitter=self._emitter,
                    event_loop=self._event_loop,
                    probe_runner=self._probe_runner,
                )
                .validator_crew()
                .kickoff(inputs={"lab_id": self.state.lab_id, "spec_rel": self._spec_rel, "phase": phase})
            )
            rep = getattr(out, "pydantic", None)
            if rep is None:
                assert self._parsed is not None
                rep = ValidationExecutor(self._lab_dir(), self._parsed, probe_runner=self._probe_runner).run(phase=phase)

        lab_dir = self._lab_dir()
        lab_dir.mkdir(parents=True, exist_ok=True)
        fname = "validation-final.json" if phase in ("final", "post_change", "post_deploy") else f"validation-{phase}.json"
        (lab_dir / fname).write_text(rep.model_dump_json(indent=2) + "\n", encoding="utf-8")
        return rep

    @start()
    def discover_state(self) -> str:
        spec_file = (self._repo_root / self._spec_rel).resolve()
        try:
            self._parsed = load_spec_unvalidated(spec_file)
        except Exception as exc:  # noqa: BLE001
            self.state.status = "failed"
            self.state.error = f"unreadable spec: {exc}"
            return "failed"

        self.state.lab_id = self._parsed.spec.metadata.id
        self.state.spec_path = self._spec_rel
        self.state.mode = self._mode
        self.state.change_request = self._change_request
        self.state.status = "running"
        self._emit(EventType.RUN_STARTED, task=f"{self._mode} lab {self.state.lab_id}", lab_id=self.state.lab_id)

        snap = discover_actual_state(self._lab_dir(), self._parsed, provider=self._provider)
        save_actual_state(self._lab_dir(), snap)
        drift = reconcile_states(self._parsed, snap)
        self.state.actual_state = snap.model_dump(mode="json")
        self.state.drift_report = drift.model_dump(mode="json")
        return self._mode

    @router(discover_state)
    def route_by_mode(self, mode: str) -> str:
        if mode == "failed":
            return "do_finalize_report"
        if mode == "validate_only":
            return "do_validate_only"
        if mode == "deploy":
            return "do_initial_deploy"
        return "do_plan_changes"

    @listen("do_validate_only")
    def run_validate_only(self) -> str:
        self._phase("validation", "running", f"Validating {self.state.lab_id}...")
        rep = self._run_validator("final")
        self._phase("validation", "done", f"Validation finished: {rep.overall_status}")
        self.state.initial_validation = rep.model_dump(mode="json")
        self.state.final_validation = rep.model_dump(mode="json")
        assert self._parsed is not None
        snap = discover_actual_state(self._lab_dir(), self._parsed, validation=rep, provider=self._provider)
        save_actual_state(self._lab_dir(), snap)
        self.state.actual_state = snap.model_dump(mode="json")
        self.state.status = "completed" if rep.overall_status == "passed" else "completed_with_findings"
        return "report"

    @listen("do_initial_deploy")
    def run_initial_deploy(self) -> str:
        """Initial deploy via validation_crew: lab_monitor -> lab_validator."""
        try:
            if self._monitor_runner is not None:
                diag = self._monitor_runner(self._spec_rel)
            else:
                out = (
                    ValidationCrew(
                        self._repo_root,
                        self._spec_rel,
                        self.state.lab_id,
                        environ=self._environ,
                        llm=self._llm,
                        agent_llms=self._agent_llms,
                        approval_gate=self._approval_gate,
                        emitter=self._emitter,
                        event_loop=self._event_loop,
                    )
                    .monitor_crew()
                    .kickoff(inputs={"lab_id": self.state.lab_id, "spec_rel": self._spec_rel})
                )
                diag = getattr(out, "pydantic", None) or MonitorDiagnosis(
                    lab_id=self.state.lab_id, deployed_ok=False, failure_category="translator_error"
                )
            self.state.monitor_diagnosis = diag.model_dump(mode="json")
        except Exception as exc:  # noqa: BLE001
            self.state.status = "failed"
            self.state.error = f"lab_monitor failed: {exc}"
            return "report"

        if not diag.deployed_ok:
            self.state.status = "failed"
            self.state.error = f"{diag.failure_category}: {diag.root_cause}"
            return "report"

        rep = self._run_validator("post_deploy")
        self.state.final_validation = rep.model_dump(mode="json")
        assert self._parsed is not None
        snap = discover_actual_state(self._lab_dir(), self._parsed, validation=rep, provider=self._provider)
        save_actual_state(self._lab_dir(), snap)
        self.state.actual_state = snap.model_dump(mode="json")
        self.state.status = "completed" if rep.overall_status == "passed" else "completed_with_findings"
        return "report"

    @listen("do_plan_changes")
    def plan_changes(self) -> str:
        """deploy_crew.lab_manager evaluates feasibility, conflicts, and builds ChangePlan."""
        ctx_payload = {
            "lab_id": self.state.lab_id,
            "spec_rel": self._spec_rel,
            "change_request": self._change_request or f"{self._mode} laboratory {self.state.lab_id}",
            "drift_json": json.dumps(self.state.drift_report or {}),
            "validation_json": json.dumps(self.state.initial_validation or {}),
        }
        try:
            if self._manager_runner is not None:
                plan = self._manager_runner(ctx_payload)
            else:
                out = (
                    DeployCrew(
                        self._repo_root,
                        self._spec_rel,
                        self.state.lab_id,
                        mode=self._mode,
                        llm=self._llm,
                        agent_llms=self._agent_llms,
                        emitter=self._emitter,
                        event_loop=self._event_loop,
                    )
                    .manager_crew()
                    .kickoff(inputs=ctx_payload)
                )
                plan = getattr(out, "pydantic", None)
                if plan is None:
                    raise RuntimeError("lab_manager did not return a structured ChangePlan")
            self.state.change_plan = plan.model_dump(mode="json")
        except Exception as exc:  # noqa: BLE001
            self.state.status = "failed"
            self.state.error = f"lab_manager failed: {exc}"
            return "failed"

        if not plan.feasible:
            self.state.status = "refused"
            self.state.error = plan.infeasibility_reason or "change request deemed infeasible by lab_manager"
            return "skip_exec"
        if plan.change_kind == "noop" or not plan.steps:
            self.state.status = "completed"
            return "skip_exec"
        return "execute"

    @router(plan_changes)
    def route_after_plan(self, decision: str) -> str:
        return "do_execute_plan" if decision == "execute" else "do_finalize_report"

    @listen("do_execute_plan")
    def execute_plan(self) -> str:
        """deploy_crew.deploy_operator executes approved ChangePlan steps."""
        assert self.state.change_plan is not None
        plan = ChangePlan.model_validate(self.state.change_plan)

        # Enforce fail-closed human approval gate on the ChangePlan before executing!
        # The human approval gate is enforced HERE, before deploy_operator runs. The
        # operator never sees the decision unless we tell it, so a safety-tuned model
        # faced with a plan flagged "requires_human_approval" hunts for a sign-off
        # record, finds none, and fail-closes. approval_note carries the gate's verdict
        # into the operator's task so it knows approval already happened.
        approval_note = (
            "This ChangePlan does not require human approval; proceed to execute it."
        )
        if plan.requires_human_approval:
            if self._approval_gate is None:
                self.state.execution_evidence = ExecutionEvidence(
                    plan_id=plan.plan_id,
                    lab_id=self.state.lab_id,
                    overall_status="denied",
                    summary="no approval gate configured (fail closed)",
                ).model_dump(mode="json")
                self.state.status = "refused"
                self.state.error = "no approval gate configured (fail closed)"
                return "report"
            decision = self._approval_gate.request_sync(
                call_id=f"plan-{plan.plan_id}",
                tool_name="change_plan",
                arguments={
                    "plan_id": plan.plan_id,
                    "lab_id": plan.lab_id,
                    "request_summary": plan.request_summary,
                    "change_kind": plan.change_kind,
                    "affected_components": list(plan.affected_components),
                    "conflicts_and_risks": list(plan.conflicts_and_risks),
                    "expected_post_state": plan.expected_post_state,
                    "required_post_validations": list(plan.required_post_validations),
                    "steps_count": len(plan.steps),
                    "steps": [
                        {
                            "id": s.id,
                            "scope": s.scope,
                            "target": s.target,
                            "action": s.action,
                            "description": s.description,
                            "primitive": s.primitive,
                            **(
                                {"file": f"{s.params.get('src')} -> {s.params.get('path')}"}
                                if s.primitive == "copy_file"
                                else {}
                            ),
                            "rollback_hint": s.rollback_hint,
                        }
                        for s in plan.steps
                    ],
                },
                reason=f"Approve ChangePlan {plan.plan_id}: {plan.request_summary}",
            )
            if not decision.approved:
                self.state.execution_evidence = ExecutionEvidence(
                    plan_id=plan.plan_id,
                    lab_id=self.state.lab_id,
                    overall_status="denied",
                    summary=f"denied by {decision.by}: {decision.comment}",
                ).model_dump(mode="json")
                self.state.status = "refused"
                self.state.error = decision.comment or "change plan denied"
                return "report"
            approval_note = (
                f"The platform's human approval gate ALREADY APPROVED this ChangePlan "
                f"(plan_id={plan.plan_id}) — approved by {decision.by}"
                + (f": {decision.comment}" if decision.comment else "")
                + ". Do NOT look for any approval file/artifact and do NOT re-request "
                "approval; proceed to execute the approved steps."
            )

        try:
            if self._operator_runner is not None:
                ev = self._operator_runner(plan)
            else:
                out = (
                    DeployCrew(
                        self._repo_root,
                        self._spec_rel,
                        self.state.lab_id,
                        mode=self._mode,
                        environ=self._environ,
                        llm=self._llm,
                        agent_llms=self._agent_llms,
                        approval_gate=self._approval_gate,
                        emitter=self._emitter,
                        event_loop=self._event_loop,
                    )
                    .operator_crew()
                    .kickoff(
                        inputs={
                            "lab_id": self.state.lab_id,
                            "spec_rel": self._spec_rel,
                            "change_plan_json": plan.model_dump_json(indent=2),
                            "approval_note": approval_note,
                        }
                    )
                )
                ev = getattr(out, "pydantic", None) or ExecutionEvidence(
                    plan_id=plan.plan_id, lab_id=self.state.lab_id, overall_status="failed", summary="no evidence"
                )
            self.state.execution_evidence = ev.model_dump(mode="json")
        except Exception as exc:  # noqa: BLE001
            self.state.status = "failed"
            self.state.error = f"deploy_operator failed: {exc}"
            return "report"

        if ev.overall_status == "denied":
            self.state.status = "refused"
            self.state.error = ev.summary or "change denied by human approval gate"
            return "report"
        if ev.overall_status != "succeeded":
            self.state.status = "failed"
            self.state.error = ev.summary or f"execution status={ev.overall_status}"
            return "report"

        if self._mode == "teardown":
            assert self._parsed is not None
            snap = discover_actual_state(self._lab_dir(), self._parsed, provider=self._provider)
            snap.deployed = False
            save_actual_state(self._lab_dir(), snap)
            self.state.actual_state = snap.model_dump(mode="json")
            self.state.status = "completed"
            return "report"

        # Re-validate after change via validation_crew.lab_validator
        rep = self._run_validator("post_change")
        self.state.final_validation = rep.model_dump(mode="json")
        assert self._parsed is not None
        snap = discover_actual_state(self._lab_dir(), self._parsed, validation=rep, provider=self._provider)
        save_actual_state(self._lab_dir(), snap)
        self.state.actual_state = snap.model_dump(mode="json")
        self.state.status = "completed" if rep.overall_status == "passed" else "completed_with_findings"
        return "report"

    @listen(or_("do_finalize_report", run_validate_only, run_initial_deploy, execute_plan))
    def finalize_report(self) -> OperateFlowState:
        if self.state.report is not None:
            return self.state

        if self.state.status == "failed" and self.state.monitor_diagnosis:
            rtype = "deployment_diagnosis"
        elif self.state.status == "failed":
            rtype = "deployment_failure"
        elif self._mode == "validate_only":
            rtype = "validation"
        elif self._mode == "modify":
            rtype = "configuration_change"
        else:
            rtype = "deployment"

        evidence = {
            "lab_id": self.state.lab_id,
            "mode": self._mode,
            "status": self.state.status,
            "error": self.state.error,
            "actual_state": self.state.actual_state,
            "drift_report": self.state.drift_report,
            "monitor_diagnosis": self.state.monitor_diagnosis,
            "change_plan": self.state.change_plan,
            "execution_evidence": self.state.execution_evidence,
            "final_validation": self.state.final_validation,
        }
        self._phase("reporting", "running", f"Generating {rtype} report for {self.state.lab_id}...")
        report_llm = self._agent_llms.get("report_writer", self._llm)
        rep = generate_report(
            self._repo_root,
            report_type=rtype,  # type: ignore[arg-type]
            lab_id=self.state.lab_id or "unknown",
            evidence=evidence,
            llm=report_llm,
            use_llm=self._use_llm_for_report and report_llm is not None,
        )
        self.state.report = rep.model_dump(mode="json")
        if self.state.lab_id:
            lab_dir = self._lab_dir()
            out_dir = lab_dir / "reports"
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / f"{rtype}.md").write_text(rep.markdown, encoding="utf-8")
            if rtype != "validation":
                (lab_dir / "lab-report.md").write_text(rep.markdown, encoding="utf-8")

        self._phase("reporting", "done", rep.title)
        if self.state.status == "failed":
            self._emit(EventType.RUN_FAILED, error=self.state.error, output=rep.title)
        else:
            self._emit(EventType.RUN_COMPLETED, output=rep.title)
        return self.state
