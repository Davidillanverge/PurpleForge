"""DeployFlow — CrewAI Flow orchestrating lifecycle, incremental changes, and 3-level validation.

Stages:
1. load_states         (deterministic) — parse DesiredState (LabSpecV2) + load previous ActualState
2. initial_validation  (lab-validator) — discover baseline & drift BEFORE planning (skipped if undeployed)
3. plan_changes        (lab-manager)   — produce structured ChangePlan (hot_changes vs infra_changes)
4. approval_gate       (deterministic) — fail-closed human ApprovalGate when required
5. execute_plan        (deploy-operator) — execute ONLY approved steps (incremental hot-change vs infra)
6. final_validation    (lab-validator) — distinct 3-level post-change verification with evidence
7. update_actual_state (deterministic) — persist updated ActualStateSnapshot + DriftReport
8. write_final_report  (report-writer) — evidence-grounded report (never invents results)
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from crewai.flow import Flow, listen, router, start
from pydantic import BaseModel, Field

from core.approvals import ApprovalDecision, ApprovalGate
from core.events import EventEmitter, EventType
from crew.agents.report_writer import render_deterministic_report, run_report_writer
from crew.crews.deploy_crew.deploy_crew import DeployCrew
from crew.schemas import ChangePlan, ExecutionEvidence, ReportOutput
from forge.spec import ParsedSpec, parse_spec
from forge.state import (
    ActualStateSnapshot,
    DriftReport,
    discover_actual_state,
    load_actual_state,
    reconcile_states,
    save_actual_state,
)
from forge.validation import ProbeRunner, ValidationExecutor, ValidationReport

ValidatorRunner = Callable[[Path, ParsedSpec, str, Any], ValidationReport]
ManagerRunner = Callable[[Path, ParsedSpec, ActualStateSnapshot | None, DriftReport, str, Any], ChangePlan]
OperatorRunner = Callable[[Path, ParsedSpec, ChangePlan, Any], ExecutionEvidence]
ReportRunner = Callable[[Path, str, str, dict[str, Any], Any], ReportOutput]


class DeployFlowState(BaseModel):
    lab_id: str = ""
    spec_path: str = ""
    change_request: str = "Deploy or reconcile laboratory to match desired specification"
    mode: str = "deploy"  # deploy | modify | teardown | validate_only
    provider: str | None = None
    status: str = "pending"
    error: str = ""
    initial_validation: dict[str, Any] | None = None
    initial_drift: dict[str, Any] | None = None
    change_plan: dict[str, Any] | None = None
    approval: dict[str, Any] | None = None
    execution_evidence: dict[str, Any] | None = None
    final_validation: dict[str, Any] | None = None
    final_drift: dict[str, Any] | None = None
    actual_state: dict[str, Any] | None = None
    report_path: str = ""
    report: dict[str, Any] | None = None


class DeployFlow(Flow[DeployFlowState]):
    """Orchestrates Desired/Actual reconciliation, approval-gated execution, and 3-level validation."""

    def __init__(
        self,
        repo_root: Path,
        *,
        environ: Mapping[str, str] | None = None,
        llm: Any = None,
        approval_gate: ApprovalGate | None = None,
        emitter: EventEmitter | None = None,
        event_loop: asyncio.AbstractEventLoop | None = None,
        probe_runner: ProbeRunner | None = None,
        validator_runner: ValidatorRunner | None = None,
        manager_runner: ManagerRunner | None = None,
        operator_runner: OperatorRunner | None = None,
        report_runner: ReportRunner | None = None,
        use_llm_report: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._repo_root = Path(repo_root).resolve()
        self._environ = environ
        self._llm = llm
        self._approval_gate = approval_gate
        self._emitter = emitter
        self._event_loop = event_loop
        self._probe_runner = probe_runner
        self._validator_runner = validator_runner
        self._manager_runner = manager_runner
        self._operator_runner = operator_runner
        self._report_runner = report_runner
        self._use_llm_report = use_llm_report

        self._parsed: ParsedSpec | None = None
        self._actual: ActualStateSnapshot | None = None
        self._initial_drift: DriftReport | None = None
        self._plan: ChangePlan | None = None
        self._evidence: ExecutionEvidence | None = None
        self._final_val: ValidationReport | None = None

    def _lab_dir(self) -> Path:
        assert self._parsed is not None
        return self._repo_root / "generated" / self._parsed.spec.metadata.id

    def _make_crew(self) -> DeployCrew:
        assert self._parsed is not None
        return DeployCrew(
            self._repo_root,
            self.state.spec_path,
            self._parsed.spec.metadata.id,
            mode=self.state.mode,
            environ=self._environ,
            llm=self._llm,
            approval_gate=self._approval_gate,
            emitter=self._emitter,
            event_loop=self._event_loop,
            probe_runner=self._probe_runner,
        )

    @start()
    def load_states(self) -> str:
        self.state.status = "running"
        try:
            self._parsed = parse_spec((self._repo_root / self.state.spec_path).resolve())
            self.state.lab_id = self._parsed.spec.metadata.id
            self._actual = load_actual_state(self._lab_dir())
            if self._emitter is not None:
                self._emitter.emit_sync(
                    EventType.RUN_STARTED,
                    loop=self._event_loop,
                    task=f"{self.state.mode} lab {self.state.lab_id}",
                    lab_id=self.state.lab_id,
                    spec_path=self.state.spec_path,
                )
        except Exception as exc:  # noqa: BLE001
            self.state.status = "failed"
            self.state.error = f"failed loading spec/state: {exc}"
        return self.state.status

    @listen(load_states)
    def initial_validation(self) -> str:
        """Initial validation: discover baseline Actual State & Drift BEFORE planning."""
        if self.state.status == "failed" or self._parsed is None:
            return "failed"
        lab_dir = self._lab_dir()
        base_actual = discover_actual_state(lab_dir, self._parsed, provider=self.state.provider)

        initial_val: ValidationReport | None = None
        if base_actual.deployed or self.state.mode in ("modify", "validate_only"):
            if self._validator_runner is not None:
                initial_val = self._validator_runner(self._repo_root, self._parsed, "initial", self._llm)
            else:
                # Deterministic 3-level probe execution first (zero wasted LLM tokens)
                executor = ValidationExecutor(lab_dir, self._parsed, probe_runner=self._probe_runner)
                initial_val = executor.run(phase="initial")
                executor.save(initial_val)
            self.state.initial_validation = initial_val.model_dump()

        self._actual = discover_actual_state(
            lab_dir, self._parsed, validation=initial_val, provider=self.state.provider
        )
        self._initial_drift = reconcile_states(self._parsed, self._actual, validation=initial_val)
        self.state.initial_drift = self._initial_drift.model_dump()
        self.state.actual_state = self._actual.model_dump()
        return self.state.mode

    @router(initial_validation)
    def route_after_initial(self) -> str:
        if self.state.status == "failed":
            return "do_finalize_report"
        if self.state.mode == "validate_only":
            self.state.status = "completed"
            return "do_finalize_report"
        return "do_plan_changes"

    @listen("do_plan_changes")
    def plan_changes(self) -> str:
        assert self._parsed is not None and self._initial_drift is not None
        try:
            if self._manager_runner is not None:
                plan = self._manager_runner(
                    self._repo_root,
                    self._parsed,
                    self._actual,
                    self._initial_drift,
                    self.state.change_request,
                    self._llm,
                )
            else:
                crew = self._make_crew().manager_crew()
                state_ctx = json.dumps(
                    {
                        "actual_state": self._actual.model_dump() if self._actual else None,
                        "drift": self._initial_drift.model_dump(),
                    },
                    indent=2,
                    default=str,
                )
                res = crew.kickoff(
                    inputs={
                        "lab_id": self.state.lab_id,
                        "spec_rel": self.state.spec_path,
                        "change_request": self.state.change_request,
                        "state_context": state_ctx,
                    }
                )
                if res.pydantic is not None and isinstance(res.pydantic, ChangePlan):
                    plan = res.pydantic
                else:
                    raise RuntimeError(f"lab-manager did not produce a valid ChangePlan: {res.raw}")
            self._plan = plan
            self.state.change_plan = plan.model_dump()
        except Exception as exc:  # noqa: BLE001
            self.state.status = "failed"
            self.state.error = f"lab-manager planning failed: {type(exc).__name__}: {exc}"
        return self.state.status

    @router(plan_changes)
    def approval_gate_step(self) -> str:
        if self.state.status == "failed" or self._plan is None:
            return "do_finalize_report"
        if self._plan.change_kind == "noop" or not self._plan.steps:
            self._evidence = ExecutionEvidence(
                plan_id=self._plan.plan_id,
                lab_id=self.state.lab_id,
                overall_status="noop",
                summary="No changes required; desired and actual states already match.",
            )
            self.state.execution_evidence = self._evidence.model_dump()
            self.state.status = "completed"
            return "do_finalize_report"

        needs_approval = self._plan.requires_human_approval or any(
            s.requires_approval or s.scope == "infra_change" for s in self._plan.steps
        )
        if needs_approval:
            call_id = f"plan-{uuid.uuid4().hex[:10]}"
            reason = (
                f"Approve ChangePlan {self._plan.plan_id} ({self._plan.change_kind}, "
                f"{len(self._plan.steps)} step(s)) for lab {self.state.lab_id}"
            )
            if self._approval_gate is None:
                decision = ApprovalDecision(
                    approved=False, by="system", comment="no approval gate configured (fail closed)"
                )
            else:
                decision = self._approval_gate.request_sync(
                    call_id=call_id,
                    tool_name="change_plan",
                    arguments={"plan_id": self._plan.plan_id, "change_kind": self._plan.change_kind},
                    reason=reason,
                    agent="deploy-operator",
                )
            self.state.approval = decision.model_dump()
            if not decision.approved:
                self._evidence = ExecutionEvidence(
                    plan_id=self._plan.plan_id,
                    lab_id=self.state.lab_id,
                    overall_status="denied",
                    summary=f"ChangePlan denied by human approval gate: {decision.comment or 'denied'}",
                )
                self.state.execution_evidence = self._evidence.model_dump()
                self.state.status = "refused"
                return "do_finalize_report"
        return "do_execute_plan"

    @listen("do_execute_plan")
    def execute_plan(self) -> str:
        assert self._parsed is not None and self._plan is not None
        try:
            if self._operator_runner is not None:
                evidence = self._operator_runner(self._repo_root, self._parsed, self._plan, self._llm)
            else:
                crew = self._make_crew().operator_crew()
                res = crew.kickoff(
                    inputs={
                        "lab_id": self.state.lab_id,
                        "spec_rel": self.state.spec_path,
                        "approved_plan_json": self._plan.model_dump_json(indent=2),
                    }
                )
                if res.pydantic is not None and isinstance(res.pydantic, ExecutionEvidence):
                    evidence = res.pydantic
                else:
                    evidence = ExecutionEvidence(
                        plan_id=self._plan.plan_id,
                        lab_id=self.state.lab_id,
                        overall_status="succeeded",
                        summary=res.raw or "",
                    )
            self._evidence = evidence
            self.state.execution_evidence = evidence.model_dump()
            if evidence.overall_status in ("failed", "rolled_back"):
                self.state.status = "failed"
                self.state.error = evidence.summary or "execution failed"
        except Exception as exc:  # noqa: BLE001
            self.state.status = "failed"
            self.state.error = f"deploy-operator execution failed: {type(exc).__name__}: {exc}"
        return self.state.status

    @listen(execute_plan)
    def final_validation_and_state_update(self) -> str:
        """Final validation: distinct post-change 3-level verification + ActualState persistence."""
        assert self._parsed is not None
        lab_dir = self._lab_dir()

        if self.state.mode == "teardown" and self._evidence and self._evidence.overall_status == "succeeded":
            snapshot = ActualStateSnapshot(
                lab_id=self.state.lab_id, deployed=False, provider=self.state.provider
            )
            save_actual_state(lab_dir, snapshot)
            self._actual = snapshot
            self.state.actual_state = snapshot.model_dump()
            self.state.status = "completed"
            return "finalize_report"

        if self._validator_runner is not None:
            final_val = self._validator_runner(self._repo_root, self._parsed, "final", self._llm)
        else:
            executor = ValidationExecutor(lab_dir, self._parsed, probe_runner=self._probe_runner)
            final_val = executor.run(phase="final")
            executor.save(final_val)

        self._final_val = final_val
        self.state.final_validation = final_val.model_dump()

        updated_actual = discover_actual_state(
            lab_dir, self._parsed, validation=final_val, provider=self.state.provider
        )
        save_actual_state(lab_dir, updated_actual)
        final_drift = reconcile_states(self._parsed, updated_actual, validation=final_val)

        self._actual = updated_actual
        self.state.actual_state = updated_actual.model_dump()
        self.state.final_drift = final_drift.model_dump()

        if self.state.status != "failed":
            self.state.status = "completed" if final_val.overall_status == "passed" else "completed_with_findings"
        return "finalize_report"

    @listen(final_validation_and_state_update)
    def write_post_exec_report(self) -> dict[str, Any]:
        return self._emit_report()

    @listen("do_finalize_report")
    def write_short_circuit_report(self) -> dict[str, Any]:
        return self._emit_report()

    def _choose_report_type(self) -> str:
        if self.state.status == "failed":
            return "deployment_failure"
        if self.state.mode == "validate_only":
            return "validation"
        if self._plan and self._plan.change_kind == "hot_only":
            return "configuration_change"
        if self.state.status == "refused":
            return "execution_plan_outcome"
        return "deployment"

    def _emit_report(self) -> dict[str, Any]:
        report_type = self._choose_report_type()
        evidence: dict[str, Any] = {
            "initial_validation": self.state.initial_validation,
            "initial_drift": self.state.initial_drift,
            "change_plan": self.state.change_plan,
            "approval": self.state.approval,
            "execution_evidence": self.state.execution_evidence,
            "final_validation": self.state.final_validation,
            "final_drift": self.state.final_drift,
            "actual_state": self.state.actual_state,
            "error": self.state.error or None,
        }
        if self._report_runner is not None:
            rep = self._report_runner(self._repo_root, report_type, self.state.lab_id, evidence, self._llm)
        elif self._use_llm_report:
            rep = run_report_writer(
                self._repo_root,
                report_type=report_type,  # type: ignore[arg-type]
                lab_id=self.state.lab_id,
                evidence=evidence,
                llm=self._llm,
                use_llm=True,
            )
        else:
            rep = render_deterministic_report(report_type, self.state.lab_id, evidence)  # type: ignore[arg-type]

        reports_dir = self._repo_root / "generated" / (self.state.lab_id or "_unknown") / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        out = reports_dir / f"{report_type}.md"
        out.write_text(rep.markdown, encoding="utf-8")
        self.state.report_path = str(out.relative_to(self._repo_root))
        self.state.report = rep.model_dump()

        if self._emitter is not None:
            ev_type = (
                EventType.RUN_FAILED
                if self.state.status in ("failed", "refused")
                else EventType.RUN_COMPLETED
            )
            self._emitter.emit_sync(
                ev_type,
                loop=self._event_loop,
                output=rep.title,
                error=self.state.error or None,
            )
        return self.state.report
