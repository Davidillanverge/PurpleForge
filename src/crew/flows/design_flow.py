"""DesignFlow — CrewAI Flow orchestrating end-to-end laboratory & CTF design.

Stages:
1. start_design       (deterministic) — initialize state, emit RUN_STARTED
2. run_design_crew    (crew-design)   — lab-designer -> ctf-designer -> spec-creator
3. validate_spec      (deterministic) — SpecParser + ArtifactResolver dry-run
4. generate_artifacts (deterministic) — ArtifactResolver + InfraGenerator (TF) + ConfigGenerator (Ansible)
5. write_report       (report-writer) — evidence-grounded design report
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path
from typing import Any

from crewai.flow import Flow, listen, router, start
from pydantic import BaseModel, Field

from core.events import EventEmitter, EventType
from crew.agents.report_writer import render_deterministic_report, run_report_writer
from crew.crews.design_crew.design_crew import DesignCrew
from crew.schemas import ReportOutput, SpecCreationResult
from forge.artifacts import ArtifactResolver
from forge.config import generate_configuration
from forge.infra import derive_v2_secrets, generate_infrastructure
from forge.spec import DeploymentProfile, ParsedSpec, SpecValidationError, parse_spec

DesignCrewRunner = Callable[[Path, str, str, Any], SpecCreationResult]
ReportRunner = Callable[[Path, str, str, dict[str, Any], Any], ReportOutput]


class DesignFlowState(BaseModel):
    lab_id: str = ""
    request: str = ""
    spec_path: str = ""
    spec_hash: str = ""
    status: str = "pending"
    error: str = ""
    validation_errors: list[str] = Field(default_factory=list)
    artifacts_dir: str = ""
    terraform_dir: str = ""
    ansible_dir: str = ""
    report_path: str = ""
    spec_result: dict[str, Any] | None = None
    report: dict[str, Any] | None = None


def _default_design_runner(repo_root: Path, lab_id: str, request: str, llm: Any) -> SpecCreationResult:
    dc = DesignCrew(repo_root, lab_id, llm=llm)
    res = dc.crew().kickoff(inputs={"lab_id": lab_id, "request": request})
    if res.pydantic is not None and isinstance(res.pydantic, SpecCreationResult):
        return res.pydantic
    spec_rel = f"specs/{lab_id}.spec.yml"
    return SpecCreationResult(
        lab_id=lab_id,
        spec_path=spec_rel,
        valid=(repo_root / spec_rel).is_file(),
        summary=res.raw or "",
    )


class DesignFlow(Flow[DesignFlowState]):
    """Orchestrates ``crew-design`` -> deterministic engine generation -> ``report-writer``."""

    def __init__(
        self,
        repo_root: Path,
        *,
        profile: DeploymentProfile | None = None,
        llm: Any = None,
        emitter: EventEmitter | None = None,
        event_loop: asyncio.AbstractEventLoop | None = None,
        design_runner: DesignCrewRunner | None = None,
        report_runner: ReportRunner | None = None,
        use_llm_report: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._repo_root = Path(repo_root).resolve()
        self._profile = profile
        self._llm = llm
        self._emitter = emitter
        self._event_loop = event_loop
        self._design_runner = design_runner or _default_design_runner
        self._report_runner = report_runner
        self._use_llm_report = use_llm_report
        self._parsed: ParsedSpec | None = None

    @start()
    def start_design(self) -> str:
        self.state.status = "running"
        if not self.state.spec_path and self.state.lab_id:
            self.state.spec_path = f"specs/{self.state.lab_id}.spec.yml"
        if self._emitter is not None:
            self._emitter.emit_sync(
                EventType.RUN_STARTED,
                loop=self._event_loop,
                task=f"design lab {self.state.lab_id}",
                lab_id=self.state.lab_id,
            )
        return self.state.lab_id

    @listen(start_design)
    def run_design_crew(self) -> str:
        try:
            result = self._design_runner(self._repo_root, self.state.lab_id, self.state.request, self._llm)
            self.state.spec_result = result.model_dump()
            if result.spec_path:
                self.state.spec_path = result.spec_path
        except Exception as exc:  # noqa: BLE001
            self.state.status = "failed"
            self.state.error = f"design_crew failed: {type(exc).__name__}: {exc}"
        return self.state.spec_path

    @router(run_design_crew)
    def validate_spec(self) -> str:
        if self.state.status == "failed":
            return "design_failed"
        spec_file = (self._repo_root / self.state.spec_path).resolve()
        try:
            parsed = parse_spec(spec_file)
            ArtifactResolver(self._repo_root).resolve_all(
                parsed.spec, self._repo_root / "generated" / parsed.spec.metadata.id, dry_run=True
            )
            self._parsed = parsed
            self.state.spec_hash = parsed.spec_hash
            self.state.validation_errors = []
            return "spec_valid"
        except SpecValidationError as exc:
            self.state.status = "failed"
            self.state.validation_errors = exc.errors
            self.state.error = str(exc)
            return "design_failed"
        except Exception as exc:  # noqa: BLE001
            self.state.status = "failed"
            self.state.error = f"spec validation error: {exc}"
            return "design_failed"

    @listen("spec_valid")
    def generate_artifacts(self) -> str:
        assert self._parsed is not None
        out_dir = self._repo_root / "generated" / self._parsed.spec.metadata.id
        out_dir.mkdir(parents=True, exist_ok=True)
        try:
            secrets = derive_v2_secrets(self._parsed.spec)
            resolved_artifacts = ArtifactResolver(self._repo_root).resolve_all(
                self._parsed.spec, out_dir, allow_network=False
            )
            ansible_dir = generate_configuration(self._parsed, resolved_artifacts, out_dir, secrets=secrets)
            self.state.artifacts_dir = str((out_dir / "artifacts").relative_to(self._repo_root))
            self.state.ansible_dir = str(ansible_dir.relative_to(self._repo_root))
            if self._profile is not None:
                tf_dir = generate_infrastructure(self._parsed, self._profile, out_dir, secrets=secrets)
                self.state.terraform_dir = str(tf_dir.relative_to(self._repo_root))
            self.state.status = "completed"
        except Exception as exc:  # noqa: BLE001
            self.state.status = "failed"
            self.state.error = f"artifact generation failed: {type(exc).__name__}: {exc}"
        return self.state.status

    @listen(generate_artifacts)
    def write_design_report(self) -> dict[str, Any]:
        return self._emit_report("lab_design")

    @listen("design_failed")
    def write_failure_report(self) -> dict[str, Any]:
        return self._emit_report("deployment_failure")

    def _emit_report(self, report_type: str) -> dict[str, Any]:
        evidence: dict[str, Any] = {
            "spec_result": self.state.spec_result,
            "spec_path": self.state.spec_path,
            "spec_hash": self.state.spec_hash or None,
            "validation_errors": self.state.validation_errors or None,
            "artifacts_dir": self.state.artifacts_dir or None,
            "terraform_dir": self.state.terraform_dir or None,
            "ansible_dir": self.state.ansible_dir or None,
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
            ev_type = EventType.RUN_COMPLETED if self.state.status == "completed" else EventType.RUN_FAILED
            self._emitter.emit_sync(
                ev_type,
                loop=self._event_loop,
                output=rep.title,
                error=self.state.error or None,
            )
        return self.state.report
