"""BuildLabFlow — end-to-end creation & initial validation lifecycle across 3 Crews + pure translator.

Lifecycle:
1. ``design_crew`` (lab_designer -> ctf_designer)
2. ``architect_crew``:
   - ``design_validator`` checks vulns vs defense compatibility (bounded feedback loop to design_crew)
   - ``spec_creator`` creates provider-independent LabSpec
   - ``vuln_creator`` composes vulnerabilities from ``catalog/primitives/``
3. Pure deterministic translator (``forge.translator.translate_lab`` — ZERO static validation)
4. Optional ``validation_crew`` (when ``auto_deploy=True``):
   - ``lab_monitor`` runs initial deploy behind ApprovalGate and diagnoses failures:
     * ``spec_error``          -> bounded retry via ``spec_creator`` -> re-translate
     * ``vulnerability_error`` -> bounded retry via ``vuln_creator`` -> re-translate
     * ``translator_error``    -> stop & emit diagnostic report
   - ``lab_validator`` confirms live config & exploitability
5. ``report_writer`` (independent, evidence-only)
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from crewai.flow.flow import Flow, listen, or_, router, start
from pydantic import BaseModel, Field

from core.approvals import ApprovalGate
from core.events import EventEmitter, EventType
from crew.agents.report_writer import generate_report
from crew.crews.architect_crew import ArchitectCrew
from crew.crews.design_crew.design_crew import DesignCrew
from crew.crews.validation_crew import ValidationCrew
from crew.schemas import (
    CTFDesign,
    DesignValidationReport,
    InfraDesign,
    MonitorDiagnosis,
    SpecCreationResult,
    VulnCreationResult,
)
from forge.spec import DeploymentProfile
from forge.translator import load_spec_unvalidated, translate_lab
from forge.validation import ProbeRunner, ValidationReport


class BuildFlowState(BaseModel):
    lab_id: str = ""
    request: str = ""
    auto_deploy: bool = False
    spec_path: str = ""
    spec_hash: str = ""
    design_attempt: int = 0
    max_design_retries: int = 2
    monitor_attempt: int = 0
    max_monitor_retries: int = 2
    design_feedback: str = ""
    fix_context: str = ""
    infra_design: dict[str, Any] | None = None
    ctf_design: dict[str, Any] | None = None
    design_validation: dict[str, Any] | None = None
    spec_result: dict[str, Any] | None = None
    vuln_result: dict[str, Any] | None = None
    monitor_diagnosis: dict[str, Any] | None = None
    validation_report: dict[str, Any] | None = None
    generated_dir: str = ""
    terraform_dir: str = ""
    ansible_dir: str = ""
    artifacts: list[dict[str, Any]] = Field(default_factory=list)
    report: dict[str, Any] | None = None
    status: str = "pending"
    error: str = ""


class BuildLabFlow(Flow[BuildFlowState]):
    """Orchestrates design_crew -> architect_crew -> pure translator -> validation_crew -> report_writer."""

    def __init__(
        self,
        repo_root: Path,
        lab_id: str,
        request: str,
        *,
        profile: DeploymentProfile | None = None,
        auto_deploy: bool = False,
        environ: Mapping[str, str] | None = None,
        llm: Any = None,
        approval_gate: ApprovalGate | None = None,
        emitter: EventEmitter | None = None,
        event_loop: asyncio.AbstractEventLoop | None = None,
        probe_runner: ProbeRunner | None = None,
        design_runner: Callable[[str, str, str], tuple[InfraDesign, CTFDesign]] | None = None,
        design_validator_runner: Callable[[dict[str, Any], dict[str, Any]], DesignValidationReport] | None = None,
        spec_creator_runner: Callable[[dict[str, Any], dict[str, Any], str], SpecCreationResult] | None = None,
        vuln_creator_runner: Callable[[dict[str, Any], str], VulnCreationResult] | None = None,
        monitor_runner: Callable[[str], MonitorDiagnosis] | None = None,
        validator_runner: Callable[[str], ValidationReport] | None = None,
        use_llm_for_report: bool = False,
    ) -> None:
        super().__init__()
        self._repo_root = Path(repo_root).resolve()
        self._lab_id = lab_id
        self._request = request
        self._profile = profile or DeploymentProfile(provider="aws", region="eu-west-1")
        self._auto_deploy = auto_deploy
        self._environ = environ
        self._llm = llm
        self._approval_gate = approval_gate
        self._emitter = emitter
        self._event_loop = event_loop
        self._probe_runner = probe_runner
        self._design_runner = design_runner
        self._design_validator_runner = design_validator_runner
        self._spec_creator_runner = spec_creator_runner
        self._vuln_creator_runner = vuln_creator_runner
        self._monitor_runner = monitor_runner
        self._validator_runner = validator_runner
        self._use_llm_for_report = use_llm_for_report

    def _emit(self, event_type: EventType, **data: Any) -> None:
        if self._emitter is not None:
            self._emitter.emit_sync(event_type, loop=self._event_loop, **data)

    @start()
    def init_build(self) -> str:
        self.state.lab_id = self._lab_id
        self.state.request = self._request
        self.state.auto_deploy = self._auto_deploy
        self.state.spec_path = f"specs/{self._lab_id}.spec.yml"
        self.state.status = "running"
        self._emit(EventType.RUN_STARTED, task=f"build lab {self._lab_id}", lab_id=self._lab_id)
        return "design"

    @listen(init_build)
    def run_design_and_validate(self) -> str:
        """Run design_crew -> architect_crew.design_validator with bounded conflict-resolution loop."""
        while True:
            self.state.design_attempt += 1
            self._emit(
                EventType.ASSISTANT_MESSAGE,
                content=f"Running design_crew (attempt {self.state.design_attempt}) for {self._lab_id}...",
            )
            try:
                if self._design_runner is not None:
                    infra, ctf = self._design_runner(self._lab_id, self._request, self.state.design_feedback)
                    self.state.infra_design = infra.model_dump(mode="json")
                    self.state.ctf_design = ctf.model_dump(mode="json")
                else:
                    crew_out = (
                        DesignCrew(self._repo_root, self._lab_id, llm=self._llm)
                        .crew()
                        .kickoff(
                            inputs={
                                "lab_id": self._lab_id,
                                "request": self._request,
                                "feedback": self.state.design_feedback or "none",
                            }
                        )
                    )
                    tasks_out = getattr(crew_out, "tasks_output", []) or []
                    if len(tasks_out) >= 1 and getattr(tasks_out[0], "pydantic", None):
                        self.state.infra_design = tasks_out[0].pydantic.model_dump(mode="json")
                    if len(tasks_out) >= 2 and getattr(tasks_out[1], "pydantic", None):
                        self.state.ctf_design = tasks_out[1].pydantic.model_dump(mode="json")
            except Exception as exc:  # noqa: BLE001
                self.state.status = "failed"
                self.state.error = f"design_crew failed: {exc}"
                return "failed"

            # Semantic compatibility validation via architect_crew.design_validator
            try:
                if self._design_validator_runner is not None:
                    val_rep = self._design_validator_runner(self.state.infra_design or {}, self.state.ctf_design or {})
                else:
                    out = (
                        ArchitectCrew(self._repo_root, self._lab_id, llm=self._llm)
                        .validator_crew()
                        .kickoff(
                            inputs={
                                "lab_id": self._lab_id,
                                "infra_design": json.dumps(self.state.infra_design or {}),
                                "ctf_design": json.dumps(self.state.ctf_design or {}),
                            }
                        )
                    )
                    val_rep = getattr(out, "pydantic", None) or DesignValidationReport(lab_id=self._lab_id, compatible=True)
                self.state.design_validation = val_rep.model_dump(mode="json")
            except Exception as exc:  # noqa: BLE001
                self.state.status = "failed"
                self.state.error = f"design_validator failed: {exc}"
                return "failed"

            if val_rep.compatible:
                self.state.fix_context = json.dumps(
                    {
                        "required_defense_adjustments": val_rep.required_defense_adjustments,
                        "missing_prerequisites": val_rep.missing_prerequisites,
                    }
                )
                return "compatible"

            if self.state.design_attempt > self.state.max_design_retries:
                self.state.status = "failed"
                self.state.error = f"design_validator found unresolved conflicts after {self.state.design_attempt} attempt(s): {val_rep.summary}"
                return "failed"

            self.state.design_feedback = json.dumps(val_rep.model_dump(mode="json"))

    def _run_spec_creator(self) -> None:
        if self._spec_creator_runner is not None:
            res = self._spec_creator_runner(
                self.state.infra_design or {}, self.state.ctf_design or {}, self.state.fix_context
            )
        else:
            out = (
                ArchitectCrew(self._repo_root, self._lab_id, llm=self._llm)
                .spec_crew()
                .kickoff(
                    inputs={
                        "lab_id": self._lab_id,
                        "infra_design": json.dumps(self.state.infra_design or {}),
                        "ctf_design": json.dumps(self.state.ctf_design or {}),
                        "fix_context": self.state.fix_context or "none",
                    }
                )
            )
            res = getattr(out, "pydantic", None) or SpecCreationResult(
                lab_id=self._lab_id, spec_path=f"specs/{self._lab_id}.spec.yml"
            )
        self.state.spec_result = res.model_dump(mode="json")
        if res.spec_path:
            self.state.spec_path = res.spec_path

    def _run_vuln_creator(self) -> None:
        if self._vuln_creator_runner is not None:
            res = self._vuln_creator_runner(self.state.ctf_design or {}, self.state.fix_context)
        else:
            out = (
                ArchitectCrew(self._repo_root, self._lab_id, llm=self._llm)
                .vuln_crew()
                .kickoff(
                    inputs={
                        "lab_id": self._lab_id,
                        "ctf_design": json.dumps(self.state.ctf_design or {}),
                        "fix_context": self.state.fix_context or "none",
                    }
                )
            )
            res = getattr(out, "pydantic", None) or VulnCreationResult(
                lab_id=self._lab_id, spec_path=self.state.spec_path
            )
        self.state.vuln_result = res.model_dump(mode="json")

    def _run_pure_translator(self) -> bool:
        """Pure deterministic translation (NO static validation)."""
        spec_file = self._repo_root / self.state.spec_path
        if not spec_file.is_file():
            self.state.status = "failed"
            self.state.error = f"spec file not written at {self.state.spec_path}"
            return False
        out_dir = self._repo_root / "generated" / self._lab_id
        try:
            res = translate_lab(
                spec_file,
                self._profile,
                out_dir,
                repo_root=self._repo_root,
                spec_path=spec_file,
                allow_network=False,
            )
        except Exception as exc:  # noqa: BLE001
            self.state.status = "failed"
            self.state.error = f"deterministic translator error: {exc}"
            self.state.monitor_diagnosis = MonitorDiagnosis(
                lab_id=self._lab_id,
                deployed_ok=False,
                failure_category="translator_error",
                failed_phase="translate",
                root_cause=str(exc),
                target_component="scripts/forge/translator.py",
            ).model_dump(mode="json")
            return False
        self.state.spec_hash = res.parsed.spec_hash
        self.state.generated_dir = str(out_dir.relative_to(self._repo_root))
        self.state.terraform_dir = str(res.terraform_dir.relative_to(self._repo_root))
        self.state.ansible_dir = str(res.ansible_dir.relative_to(self._repo_root))
        self.state.artifacts = [a.model_dump() for a in res.artifacts]
        return True

    @router(run_design_and_validate)
    def route_after_design(self, verdict: str) -> str:
        return "do_architect_and_translate" if verdict == "compatible" else "do_report"

    @listen("do_architect_and_translate")
    def architect_and_translate(self) -> str:
        try:
            self._run_spec_creator()
            self._run_vuln_creator()
        except Exception as exc:  # noqa: BLE001
            self.state.status = "failed"
            self.state.error = f"architect_crew failed: {exc}"
            return "done"
        if not self._run_pure_translator():
            return "done"
        if not self.state.auto_deploy:
            self.state.status = "completed"
            return "done"
        return "monitor"

    @router(architect_and_translate)
    def route_after_translate(self, next_step: str) -> str:
        return "do_validation_crew" if next_step == "monitor" else "do_report"

    @listen("do_validation_crew")
    def run_validation_crew(self) -> str:
        """lab_monitor (deploy + root-cause diagnosis with bounded remediation loop) -> lab_validator."""
        while True:
            self.state.monitor_attempt += 1
            try:
                if self._monitor_runner is not None:
                    diag = self._monitor_runner(self.state.spec_path)
                else:
                    out = (
                        ValidationCrew(
                            self._repo_root,
                            self.state.spec_path,
                            self._lab_id,
                            environ=self._environ,
                            llm=self._llm,
                            approval_gate=self._approval_gate,
                            emitter=self._emitter,
                            event_loop=self._event_loop,
                        )
                        .monitor_crew()
                        .kickoff(inputs={"lab_id": self._lab_id, "spec_rel": self.state.spec_path})
                    )
                    diag = getattr(out, "pydantic", None) or MonitorDiagnosis(
                        lab_id=self._lab_id, deployed_ok=False, failure_category="translator_error", root_cause="no diagnosis"
                    )
                self.state.monitor_diagnosis = diag.model_dump(mode="json")
            except Exception as exc:  # noqa: BLE001
                self.state.status = "failed"
                self.state.error = f"lab_monitor crashed: {exc}"
                return "done"

            if diag.deployed_ok:
                break

            # Failure classification routing!
            if diag.failure_category == "translator_error":
                self.state.status = "failed"
                self.state.error = f"translator_error ({diag.failed_phase}): {diag.root_cause}"
                return "done"

            if self.state.monitor_attempt > self.state.max_monitor_retries:
                self.state.status = "failed"
                self.state.error = (
                    f"{diag.failure_category} persisted after {self.state.monitor_attempt} attempt(s): {diag.root_cause}"
                )
                return "done"

            # Bounded automated remediation loop -> fix spec or vuln primitives, then re-translate
            self.state.fix_context = json.dumps(diag.model_dump(mode="json"))
            try:
                if diag.failure_category == "spec_error":
                    self._run_spec_creator()
                elif diag.failure_category == "vulnerability_error":
                    self._run_vuln_creator()
            except Exception as exc:  # noqa: BLE001
                self.state.status = "failed"
                self.state.error = f"remediation ({diag.failure_category}) failed: {exc}"
                return "done"

            if not self._run_pure_translator():
                return "done"

        # Initial deploy succeeded -> run lab_validator to prove config & exploitability
        try:
            if self._validator_runner is not None:
                val = self._validator_runner(self.state.spec_path)
            else:
                out = (
                    ValidationCrew(
                        self._repo_root,
                        self.state.spec_path,
                        self._lab_id,
                        llm=self._llm,
                        emitter=self._emitter,
                        event_loop=self._event_loop,
                        probe_runner=self._probe_runner,
                    )
                    .validator_crew()
                    .kickoff(inputs={"lab_id": self._lab_id, "spec_rel": self.state.spec_path, "phase": "post_deploy"})
                )
                val = getattr(out, "pydantic", None)
            if val is not None:
                self.state.validation_report = val.model_dump(mode="json")
                lab_dir = self._repo_root / "generated" / self._lab_id
                lab_dir.mkdir(parents=True, exist_ok=True)
                (lab_dir / "validation-final.json").write_text(val.model_dump_json(indent=2) + "\n", encoding="utf-8")
                self.state.status = "completed" if val.overall_status == "passed" else "completed_with_findings"
            else:
                self.state.status = "completed"
        except Exception as exc:  # noqa: BLE001
            self.state.status = "failed"
            self.state.error = f"lab_validator failed: {exc}"
        return "done"

    @listen(or_("do_report", run_validation_crew))
    def write_final_report(self) -> BuildFlowState:
        if self.state.report is not None:
            return self.state

        if self.state.status == "failed" and self.state.monitor_diagnosis:
            rtype = "deployment_diagnosis"
        elif self.state.validation_report:
            rtype = "validation"
        elif self.state.status == "failed":
            rtype = "deployment_failure"
        else:
            rtype = "lab_design"

        evidence = {
            "lab_id": self._lab_id,
            "spec_path": self.state.spec_path,
            "spec_hash": self.state.spec_hash,
            "status": self.state.status,
            "error": self.state.error,
            "design_validation": self.state.design_validation,
            "vuln_result": self.state.vuln_result,
            "monitor_diagnosis": self.state.monitor_diagnosis,
            "validation_report": self.state.validation_report,
            "generated_dir": self.state.generated_dir,
            "artifacts": self.state.artifacts,
        }
        rep = generate_report(
            self._repo_root,
            report_type=rtype,  # type: ignore[arg-type]
            lab_id=self._lab_id,
            evidence=evidence,
            llm=self._llm,
            use_llm=self._use_llm_for_report and self._llm is not None,
        )
        self.state.report = rep.model_dump(mode="json")
        out_dir = self._repo_root / "generated" / self._lab_id / "reports"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{rtype}.md").write_text(rep.markdown, encoding="utf-8")

        if self.state.status == "failed":
            self._emit(EventType.RUN_FAILED, error=self.state.error, output=rep.title)
        else:
            self._emit(EventType.RUN_COMPLETED, output=rep.title)
        return self.state
