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
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Literal

from crewai.flow.flow import Flow, listen, or_, router, start
from pydantic import BaseModel, Field

from core.approvals import ApprovalGate
from core.checkpoints import BUILD_PHASES, BuildPhase, load_build_checkpoint, save_build_checkpoint
from core.events import EventEmitter, EventType
from crew.agents.report_writer import generate_report
from crew.crews.architect_crew import ArchitectCrew
from crew.text_authoring import author_spec, is_text_llm
from crew.crews.design_crew.design_crew import DesignCrew
from crew.crews.validation_crew import ValidationCrew
from crew.tools.engine_tools import format_schema_errors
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
    start_from_phase: BuildPhase = "design"
    completed_phases: list[str] = Field(default_factory=list)
    auto_deploy: bool = False
    needs_offensive: bool = True
    deploy_skipped: bool = False
    validation_skipped: bool = False
    spec_path: str = ""
    spec_hash: str = ""
    design_attempt: int = 0
    max_design_retries: int = 2
    translate_attempt: int = 0
    max_translate_retries: int = 2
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
        start_from_phase: BuildPhase = "design",
        auto_deploy: bool = False,
        confirm_deploy: bool = True,
        confirm_validation: bool = True,
        environ: Mapping[str, str] | None = None,
        llm: Any = None,
        agent_llms: Mapping[str, Any] | None = None,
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
        use_llm_for_report: bool = True,
    ) -> None:
        super().__init__()
        self._repo_root = Path(repo_root).resolve()
        self._lab_id = lab_id
        self._request = request
        self._profile = profile or DeploymentProfile(provider="aws", region="eu-west-1")
        self._start_from_phase: BuildPhase = start_from_phase
        self._auto_deploy = auto_deploy
        self._confirm_deploy = confirm_deploy
        self._confirm_validation = confirm_validation
        self._environ = environ
        self._llm = llm
        self._agent_llms = dict(agent_llms or {})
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

    def _kickoff_with_transient_retry(
        self,
        fn: Callable[[], Any],
        *,
        phase: str,
        crew_agent: str,
        max_attempts: int = 3,
        base_delay: float = 5.0,
    ) -> Any:
        """Retry CrewAI kickoff briefly on transient LLM provider errors (empty response, 429, 502, 503)."""
        transient_tokens = (
            "returned no content",
            "none or empty",
            "empty response",
            "no structured output",
            "rate limit",
            "ratelimit",
            "429",
            "500",
            "502",
            "503",
            "504",
            "overloaded",
            "timed out",
            "timeout",
            "connection",
            "provider returned error",
            "service unavailable",
        )
        for attempt in range(1, max_attempts + 1):
            try:
                return fn()
            except Exception as exc:  # noqa: BLE001
                low = str(exc).lower()
                is_transient = any(tok in low for tok in transient_tokens)
                if not is_transient or attempt >= max_attempts:
                    raise
                delay = base_delay * attempt
                self._emit_phase(
                    phase,
                    "running",
                    f"Transient LLM provider response in {crew_agent} ({str(exc)[:140]}). Retrying in {int(delay)}s ({attempt}/{max_attempts - 1})...",
                    crew_agent=crew_agent,
                )
                time.sleep(delay)

    @staticmethod
    def _structured(out: Any, model: type[BaseModel]) -> Any:
        """Task output as ``model``; recovers JSON from raw text (``<think>`` blocks, ```json fences) that
        weaker models emit instead of clean structured output. Raises a retryable error when nothing parses."""
        parsed = getattr(out, "pydantic", None)
        if parsed is not None:
            return parsed
        raw = re.sub(r"<think>.*?</think>", "", str(getattr(out, "raw", "") or ""), flags=re.DOTALL)
        for cand in (*re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", raw, flags=re.DOTALL), raw[raw.find("{") : raw.rfind("}") + 1]):
            try:
                return model.model_validate_json(cand)
            except ValueError:
                continue
        raise RuntimeError(f"{model.__name__}: no structured output from the LLM")

    def _emit_phase(
        self,
        phase: str,
        status: str,
        detail: str = "",
        *,
        crew_agent: str | None = None,
        extra_detail: str | None = None,
    ) -> None:
        msg = f"[{phase.upper()}] {detail or status}"
        kw: dict[str, Any] = {"content": msg, "phase": phase, "phase_status": status}
        if crew_agent:
            kw["crew_agent"] = crew_agent
        if extra_detail:
            kw["detail"] = extra_detail
        self._emit(EventType.ASSISTANT_MESSAGE, **kw)

    def _load_manifest_for_approval(self) -> dict[str, Any]:
        manifest_path = self._repo_root / "generated" / self._lab_id / "lab-manifest-v2.json"
        if not manifest_path.is_file():
            return {}
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            return {
                "isolation": data.get("isolation"),
                "cost": data.get("cost"),
                "machines": [
                    {"id": m.get("id"), "role": m.get("role"), "distro": m.get("distro")}
                    for m in (data.get("machines") or [])
                ],
                "vulns": data.get("vulns") or [],
            }
        except (OSError, ValueError):
            return {}

    def _save_checkpoint(self, completed_phase: str | None = None) -> None:
        if completed_phase and completed_phase not in self.state.completed_phases:
            self.state.completed_phases.append(completed_phase)
        payload = {
            "lab_id": self._lab_id,
            "request": self.state.request,
            "profile": self._profile.model_dump(mode="json"),
            "completed_phases": list(self.state.completed_phases),
            "needs_offensive": self.state.needs_offensive,
            "spec_path": self.state.spec_path,
            "spec_hash": self.state.spec_hash,
            "fix_context": self.state.fix_context,
            "infra_design": self.state.infra_design,
            "ctf_design": self.state.ctf_design,
            "design_validation": self.state.design_validation,
            "spec_result": self.state.spec_result,
            "vuln_result": self.state.vuln_result,
            "generated_dir": self.state.generated_dir,
            "terraform_dir": self.state.terraform_dir,
            "ansible_dir": self.state.ansible_dir,
            "artifacts": self.state.artifacts,
            "monitor_diagnosis": self.state.monitor_diagnosis,
            "validation_report": self.state.validation_report,
        }
        save_build_checkpoint(self._repo_root, self._lab_id, payload)

    def _hydrate_from_checkpoint(self) -> bool:
        ck = load_build_checkpoint(self._repo_root, self._lab_id)
        if not ck:
            return False
        if not self.state.request and ck.get("request"):
            self.state.request = str(ck["request"])
            self._request = self.state.request
        if "needs_offensive" in ck:
            self.state.needs_offensive = bool(ck["needs_offensive"])
        for fld in (
            "spec_path",
            "spec_hash",
            "fix_context",
            "infra_design",
            "ctf_design",
            "design_validation",
            "spec_result",
            "vuln_result",
            "generated_dir",
            "terraform_dir",
            "ansible_dir",
            "artifacts",
            "monitor_diagnosis",
            "validation_report",
        ):
            val = ck.get(fld)
            if val is not None and val != "":
                setattr(self.state, fld, val)
        # Keep only completed phases strictly before the resume point
        start_idx = BUILD_PHASES.index(self._start_from_phase)
        prior = set(BUILD_PHASES[:start_idx])
        self.state.completed_phases = [p for p in (ck.get("completed_phases") or []) if p in prior]
        for ph in BUILD_PHASES[:start_idx]:
            self._emit_phase(ph, "done", "Restored from saved checkpoint")
        return True

    @start()
    def init_build(self) -> str:
        self.state.lab_id = self._lab_id
        self.state.request = self._request
        self.state.start_from_phase = self._start_from_phase
        self.state.auto_deploy = self._auto_deploy
        self.state.spec_path = f"generated/{self._lab_id}/spec.yml"
        self.state.status = "running"
        task_label = (
            f"build lab {self._lab_id} (from phase {self._start_from_phase})"
            if self._start_from_phase != "design"
            else f"build lab {self._lab_id}"
        )
        self._emit(EventType.RUN_STARTED, task=task_label, lab_id=self._lab_id)
        if self._start_from_phase != "design":
            loaded = self._hydrate_from_checkpoint()
            if not loaded and self._start_from_phase == "architecture":
                self.state.status = "failed"
                self.state.error = "No prior Design phase checkpoint found to resume from Architecture"
                self._emit_phase("architecture", "failed", self.state.error)
                return "do_report"
        return self._start_from_phase

    @router(init_build)
    def route_from_start(self, phase: str) -> str:
        return {
            "design": "do_design",
            "architecture": "do_architect_and_translate",
            "deploy": "do_validation_crew",
            "validation": "do_validation_only",
            "reporting": "do_report",
        }.get(phase, "do_report")

    def _make_design_crew(self) -> DesignCrew:
        return DesignCrew(
            self._repo_root,
            self._lab_id,
            llm=self._llm,
            agent_llms=self._agent_llms,
            emitter=self._emitter,
            event_loop=self._event_loop,
        )

    @listen("do_design")
    def run_lab_design(self) -> str:
        """Run lab_designer only, then decide whether offensive design is needed."""
        self._emit_phase("design", "running", f"Running lab_designer for {self._lab_id}...")
        try:
            if self._design_runner is not None:
                infra, ctf = self._design_runner(self._lab_id, self._request, self.state.design_feedback)
                self.state.infra_design = infra.model_dump(mode="json")
                self.state.ctf_design = ctf.model_dump(mode="json")
                self.state.needs_offensive = infra.needs_offensive
            else:
                out = self._kickoff_with_transient_retry(
                    lambda: self._structured(
                        self._make_design_crew()
                        .lab_designer_crew()
                        .kickoff(
                            inputs={
                                "lab_id": self._lab_id,
                                "request": self._request,
                                "feedback": self.state.design_feedback or "none",
                            }
                        ),
                        InfraDesign,
                    ),
                    phase="design",
                    crew_agent="lab_designer",
                )
                self.state.infra_design = out.model_dump(mode="json")
                self.state.needs_offensive = out.needs_offensive
        except Exception as exc:  # noqa: BLE001
            self.state.status = "failed"
            self.state.error = f"lab_designer failed: {exc}"
            self._emit_phase("design", "failed", self.state.error)
            return "failed"

        self._emit_phase(
            "design",
            "running",
            f"Lab infrastructure designed (needs_offensive={self.state.needs_offensive})",
        )
        return "offensive" if self.state.needs_offensive else "infra_only"

    @router(run_lab_design)
    def route_design_scope(self, scope: str) -> str:
        if scope == "failed":
            return "do_report"
        return "do_offensive_design" if scope == "offensive" else "do_architect_and_translate"

    def _run_design_pair(self) -> None:
        """Run lab_designer + ctf_designer together (for feedback-loop retries)."""
        if self._design_runner is not None:
            infra, ctf = self._design_runner(self._lab_id, self._request, self.state.design_feedback)
            self.state.infra_design = infra.model_dump(mode="json")
            self.state.ctf_design = ctf.model_dump(mode="json")
        else:
            crew_out = self._kickoff_with_transient_retry(
                lambda: self._make_design_crew()
                .crew()
                .kickoff(
                    inputs={
                        "lab_id": self._lab_id,
                        "request": self._request,
                        "feedback": self.state.design_feedback or "none",
                    }
                ),
                phase="design",
                crew_agent="lab_designer",
            )
            tasks_out = getattr(crew_out, "tasks_output", []) or []
            if len(tasks_out) < 2:
                raise RuntimeError("design crew: no structured output from the LLM")
            self.state.infra_design = self._structured(tasks_out[0], InfraDesign).model_dump(mode="json")
            self.state.ctf_design = self._structured(tasks_out[1], CTFDesign).model_dump(mode="json")

    @listen("do_offensive_design")
    def run_offensive_design(self) -> str:
        """Run ctf_designer + design_validator with bounded conflict-resolution loop."""
        while True:
            self.state.design_attempt += 1
            if not self.state.ctf_design:
                self._emit_phase(
                    "design",
                    "running",
                    f"Running design pair (attempt {self.state.design_attempt}) for {self._lab_id}...",
                )
                try:
                    self._run_design_pair()
                except Exception as exc:  # noqa: BLE001
                    self.state.status = "failed"
                    self.state.error = f"design_crew failed: {exc}"
                    self._emit_phase("design", "failed", self.state.error)
                    return "failed"

            self._emit_phase("design", "done", f"Design completed for {self._lab_id}")
            self._emit_phase("architecture", "running", "Validating design ⟷ defenses compatibility (design_validator)...")

            try:
                if self._design_validator_runner is not None:
                    val_rep = self._design_validator_runner(self.state.infra_design or {}, self.state.ctf_design or {})
                else:
                    val_rep = self._kickoff_with_transient_retry(
                        lambda: self._structured(
                            ArchitectCrew(
                                self._repo_root,
                                self._lab_id,
                                llm=self._llm,
                                agent_llms=self._agent_llms,
                                emitter=self._emitter,
                                event_loop=self._event_loop,
                            )
                            .validator_crew()
                            .kickoff(
                                inputs={
                                    "lab_id": self._lab_id,
                                    "infra_design": json.dumps(self.state.infra_design or {}),
                                    "ctf_design": json.dumps(self.state.ctf_design or {}),
                                }
                            ),
                            DesignValidationReport,
                        ),
                        phase="architecture",
                        crew_agent="design_validator",
                    )
                self.state.design_validation = val_rep.model_dump(mode="json")
            except Exception as exc:  # noqa: BLE001
                self.state.status = "failed"
                self.state.error = f"design_validator failed: {exc}"
                self._emit_phase("architecture", "failed", self.state.error)
                return "failed"

            if val_rep.compatible:
                self.state.fix_context = json.dumps(
                    {
                        "required_defense_adjustments": val_rep.required_defense_adjustments,
                        "missing_prerequisites": val_rep.missing_prerequisites,
                    }
                )
                self._save_checkpoint("design")
                return "compatible"

            if self.state.design_attempt > self.state.max_design_retries:
                self.state.status = "failed"
                self.state.error = f"design_validator found unresolved conflicts after {self.state.design_attempt} attempt(s): {val_rep.summary}"
                self._emit_phase("architecture", "failed", self.state.error)
                return "failed"

            self.state.design_feedback = json.dumps(val_rep.model_dump(mode="json"))
            self.state.ctf_design = None  # force re-run design pair with feedback

    def _run_spec_creator(self) -> None:
        self._emit_phase(
            "architecture",
            "running",
            f"Agent spec_creator authoring {self.state.spec_path}...",
            crew_agent="spec_creator",
        )
        if self._spec_creator_runner is not None:
            res = self._spec_creator_runner(
                self.state.infra_design or {}, self.state.ctf_design or {}, self.state.fix_context
            )
        elif is_text_llm(self._agent_llms.get("spec_creator", self._llm)):
            res = SpecCreationResult(
                **self._kickoff_with_transient_retry(
                    lambda: author_spec(
                        self._agent_llms.get("spec_creator", self._llm),
                        self._repo_root,
                        self._lab_id,
                        "create_lab_specification",
                        {
                            "infra_design": json.dumps(self.state.infra_design or {}),
                            "ctf_design": json.dumps(self.state.ctf_design or {}),
                            "fix_context": self.state.fix_context or "none",
                        },
                        spec_rel=f"generated/{self._lab_id}/spec.yml",
                    ),
                    phase="architecture",
                    crew_agent="spec_creator",
                )
            )
        else:
            out = self._kickoff_with_transient_retry(
                lambda: ArchitectCrew(
                    self._repo_root,
                    self._lab_id,
                    llm=self._llm,
                    agent_llms=self._agent_llms,
                    emitter=self._emitter,
                    event_loop=self._event_loop,
                )
                .spec_crew()
                .kickoff(
                    inputs={
                        "lab_id": self._lab_id,
                        "infra_design": json.dumps(self.state.infra_design or {}),
                        "ctf_design": json.dumps(self.state.ctf_design or {}),
                        "fix_context": self.state.fix_context or "none",
                    }
                ),
                phase="architecture",
                crew_agent="spec_creator",
            )
            res = getattr(out, "pydantic", None) or SpecCreationResult(
                lab_id=self._lab_id, spec_path=f"generated/{self._lab_id}/spec.yml"
            )
        self.state.spec_result = res.model_dump(mode="json")
        if res.spec_path and (self._repo_root / res.spec_path).is_file():
            self.state.spec_path = res.spec_path
        elif not (self._repo_root / self.state.spec_path).is_file():
            canonical = f"generated/{self._lab_id}/spec.yml"
            if (self._repo_root / canonical).is_file():
                self.state.spec_path = canonical

    def _run_vuln_creator(self) -> None:
        self._emit_phase(
            "architecture",
            "running",
            f"Agent vuln_creator composing vulnerabilities with primitives in {self.state.spec_path}...",
            crew_agent="vuln_creator",
        )
        if self._vuln_creator_runner is not None:
            res = self._vuln_creator_runner(self.state.ctf_design or {}, self.state.fix_context)
        elif is_text_llm(self._agent_llms.get("vuln_creator", self._llm)):
            res = VulnCreationResult(
                **self._kickoff_with_transient_retry(
                    lambda: author_spec(
                        self._agent_llms.get("vuln_creator", self._llm),
                        self._repo_root,
                        self._lab_id,
                        "create_primitive_vulnerabilities",
                        {
                            "ctf_design": json.dumps(self.state.ctf_design or {}),
                            "fix_context": self.state.fix_context or "none",
                        },
                        spec_rel=self.state.spec_path,
                    ),
                    phase="architecture",
                    crew_agent="vuln_creator",
                )
            )
        else:
            out = self._kickoff_with_transient_retry(
                lambda: ArchitectCrew(
                    self._repo_root,
                    self._lab_id,
                    llm=self._llm,
                    agent_llms=self._agent_llms,
                    emitter=self._emitter,
                    event_loop=self._event_loop,
                )
                .vuln_crew()
                .kickoff(
                    inputs={
                        "lab_id": self._lab_id,
                        "ctf_design": json.dumps(self.state.ctf_design or {}),
                        "fix_context": self.state.fix_context or "none",
                    }
                ),
                phase="architecture",
                crew_agent="vuln_creator",
            )
            res = getattr(out, "pydantic", None) or VulnCreationResult(
                lab_id=self._lab_id, spec_path=self.state.spec_path
            )
        self.state.vuln_result = res.model_dump(mode="json")

    def _sync_profile_telemetry_and_bas(self, spec_file: Path) -> None:
        """Telemetry/BAS = what the profile already enables (UI checkboxes) + what the request or spec mentions."""
        corpus_parts = [self._request or ""]
        try:
            raw_spec = spec_file.read_text(encoding="utf-8")
            import yaml as _yaml

            doc = _yaml.safe_load(raw_spec) or {}
            if isinstance(doc, dict):
                defense = doc.get("defense") or {}
                if isinstance(defense, dict):
                    for edr in defense.get("edr") or []:
                        if isinstance(edr, dict) and edr.get("product"):
                            corpus_parts.append(str(edr["product"]))
                for m in doc.get("machines") or []:
                    if isinstance(m, dict):
                        for svc in m.get("services") or []:
                            if isinstance(svc, dict) and svc.get("name"):
                                corpus_parts.append(str(svc["name"]))
        except Exception:  # noqa: BLE001
            pass

        text = " ".join(corpus_parts).lower()
        tel: dict[str, Any] = {}
        bas: dict[str, Any] = {}

        existing_tel = self._profile.telemetry if isinstance(self._profile.telemetry, dict) else {}
        existing_bas = self._profile.bas if isinstance(self._profile.bas, dict) else {}

        def already(slot: str, provider: str) -> bool:
            cfg = existing_tel.get(slot)
            return isinstance(cfg, dict) and cfg.get("provider") == provider and bool(cfg.get("enabled", True))

        if already("edr", "elastic"):
            tel["edr"] = {"provider": "elastic", "enabled": True}
        if already("siem", "elastic") or "elastic" in text or "fleet" in text:
            tel["siem"] = {"provider": "elastic", "enabled": True}
        if (
            already("edr", "microsoft-defender")
            or "defender for endpoint" in text
            or "microsoft-defender" in text
            or " mde" in text
        ):
            tel["edr"] = {"provider": "microsoft-defender", "enabled": True}
        if already("swg", "cloudflare") or "warp" in text:
            tel["swg"] = {"provider": "cloudflare", "enabled": True}
        if already("xdr", "wazuh") or "wazuh" in text:
            tel["xdr"] = {"provider": "wazuh", "enabled": True}
        existing_net = existing_tel.get("network") if isinstance(existing_tel.get("network"), dict) else {}
        existing_ids = existing_tel.get("ids") if isinstance(existing_tel.get("ids"), dict) else {}
        zeek_already = existing_net.get("provider") == "zeek" and bool(existing_net.get("enabled", True))
        zeek_env = str((self._environ or {}).get("PF_ZEEK_ENABLED", "")).strip().lower() in ("1", "true", "yes", "on")
        suricata_already = (
            (existing_ids.get("provider") == "suricata" and bool(existing_ids.get("enabled", True)))
            or (existing_net.get("provider") == "suricata" and bool(existing_net.get("enabled", True)))
        )
        suricata_env = str((self._environ or {}).get("PF_SURICATA_ENABLED", "")).strip().lower() in ("1", "true", "yes", "on")
        if suricata_already or suricata_env or "suricata" in text:
            tel["ids"] = {"provider": "suricata", "enabled": True}
        generic_net_tel = (
            "network telemetry" in text or "telemetria de red" in text or "telemetría de red" in text
        ) and "suricata" not in text
        if zeek_already or zeek_env or "zeek" in text or generic_net_tel:
            tel["network"] = {"provider": "zeek", "enabled": True}
        caldera = existing_bas.get("caldera")
        caldera_already = isinstance(caldera, dict) and bool(caldera.get("enabled", True))
        if caldera_already or "caldera" in text or "sandcat" in text:
            bas["caldera"] = {"enabled": True}

        self._profile = self._profile.model_copy(update={"telemetry": tel or None, "bas": bas or None})

    def _merge_missing_vulns_from_result(self, spec_file: Path) -> None:
        """If vuln_creator returned vulnerabilities in JSON but left spec.yml empty, merge them."""
        vr = self.state.vuln_result
        if not isinstance(vr, dict) or not vr.get("vulnerabilities"):
            return
        try:
            import yaml as _yaml

            doc = _yaml.safe_load(spec_file.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and not doc.get("vulnerabilities"):
                doc["vulnerabilities"] = vr["vulnerabilities"]
                spec_file.write_text(_yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8")
        except Exception:  # noqa: BLE001
            pass

    def _spec_completeness_errors(self, parsed: Any) -> list[str]:
        """Verify spec.yml did not silently drop designed machines, vulns, chains, or themed AD users."""
        errs: list[str] = []
        spec = parsed.spec
        infra = self.state.infra_design if isinstance(self.state.infra_design, dict) else {}
        ctf = self.state.ctf_design if isinstance(self.state.ctf_design, dict) else {}

        designed_machines = {
            str(m["id"]) for m in (infra.get("machines") or []) if isinstance(m, dict) and m.get("id")
        }
        spec_machines = {m.id for m in spec.machines}
        missing_machines = sorted(designed_machines - spec_machines)
        if missing_machines:
            errs.append(f"spec.yml is missing designed machine(s): {missing_machines}")

        if self.state.needs_offensive:
            designed_vulns = ctf.get("conceptual_vulnerabilities") or ctf.get("vulnerabilities") or []
            if designed_vulns and not spec.vulnerabilities:
                errs.append(
                    f"spec.yml has empty vulnerabilities[] despite CTFDesign defining {len(designed_vulns)} vulnerability(ies)"
                )

            designed_chains = ctf.get("attack_chains") or []
            if designed_chains and not spec.attack_chains:
                errs.append(
                    f"spec.yml has empty attack_chains[] despite CTFDesign defining {len(designed_chains)} attack chain(s)"
                )

            themed = ctf.get("themed_directory") if isinstance(ctf.get("themed_directory"), dict) else None
            if themed and themed.get("users") and spec.active_directory is not None:
                designed_users = {
                    str(u["username"]).lower()
                    for u in (themed.get("users") or [])
                    if isinstance(u, dict) and u.get("username")
                }
                spec_users = {u.username.lower() for u in spec.active_directory.principals.users}
                missing_users = sorted(designed_users - spec_users)
                if missing_users:
                    errs.append(f"spec.yml is missing themed AD user(s) from CTFDesign: {missing_users}")
        return errs

    def _run_pure_translator(self) -> bool:
        """Pure deterministic translation + completeness guard against stripped specs."""
        spec_file = self._repo_root / self.state.spec_path
        if not spec_file.is_file():
            canonical = self._repo_root / f"generated/{self._lab_id}/spec.yml"
            if canonical.is_file():
                self.state.spec_path = f"generated/{self._lab_id}/spec.yml"
                spec_file = canonical
        if not spec_file.is_file():
            self.state.status = "failed"
            self.state.error = f"spec file not written at {self.state.spec_path}"
            return False
        self._merge_missing_vulns_from_result(spec_file)
        self._sync_profile_telemetry_and_bas(spec_file)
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
            compact = format_schema_errors(exc)
            self.state.status = "failed"
            self.state.error = f"deterministic translator error: {compact}"
            self.state.monitor_diagnosis = MonitorDiagnosis(
                lab_id=self._lab_id,
                deployed_ok=False,
                failure_category="translator_error",
                failed_phase="translate",
                root_cause=compact,
                target_component="scripts/forge/translator.py",
            ).model_dump(mode="json")
            return False
        completeness_errors = self._spec_completeness_errors(res.parsed)
        if completeness_errors:
            msg = "; ".join(completeness_errors)
            self.state.status = "failed"
            self.state.error = f"incomplete spec.yml: {msg}"
            return False
        self.state.spec_hash = res.parsed.spec_hash
        self.state.generated_dir = str(out_dir.relative_to(self._repo_root))
        self.state.terraform_dir = str(res.terraform_dir.relative_to(self._repo_root))
        self.state.ansible_dir = str(res.ansible_dir.relative_to(self._repo_root))
        self.state.artifacts = [a.model_dump() for a in res.artifacts]
        return True

    @router(run_offensive_design)
    def route_after_offensive_design(self, verdict: str) -> str:
        return "do_architect_and_translate" if verdict == "compatible" else "do_report"

    @listen("do_architect_and_translate")
    def architect_and_translate(self) -> str:
        self._emit_phase("architecture", "running", "Generating LabSpec v2 and Terraform/Ansible artifacts...")
        try:
            self._run_spec_creator()
            if self.state.needs_offensive:
                self._run_vuln_creator()
        except Exception as exc:  # noqa: BLE001
            self.state.status = "failed"
            self.state.error = f"architect_crew failed: {exc}"
            self._emit_phase("architecture", "failed", self.state.error)
            return "done"

        while True:
            self.state.translate_attempt += 1
            if self._run_pure_translator():
                self.state.status = "running"
                self.state.error = ""
                self.state.monitor_diagnosis = None
                break
            if self.state.translate_attempt > self.state.max_translate_retries:
                self._emit_phase("architecture", "failed", self.state.error)
                return "done"
            is_prim_error = self.state.needs_offensive and (
                "unknown primitive" in self.state.error.lower()
                or "primitive" in self.state.error.lower() and "available:" in self.state.error.lower()
            )
            self._emit_phase(
                "architecture",
                "running",
                f"Fixing {'primitives (custom_configs + vuln steps)' if is_prim_error else 'LabSpec v2 schema'} "
                f"(retry {self.state.translate_attempt}/{self.state.max_translate_retries})...",
                crew_agent="spec_creator" if not is_prim_error else None,
            )
            self.state.fix_context = json.dumps(
                {
                    "schema_validation_error": self.state.error[:4000],
                    "instruction": (
                        "Call list_primitives and get_primitive_schema, replace every unknown primitive in "
                        f"generated/{self._lab_id}/spec.yml (in both machines[].custom_configs and "
                        "vulnerabilities[].steps) with valid catalog primitives, and verify with spec_schema_check."
                        if is_prim_error
                        else f"Fix every missing/extra field error in generated/{self._lab_id}/spec.yml and verify with spec_schema_check."
                    ),
                }
            )
            try:
                if is_prim_error:
                    self._run_spec_creator()
                    self._run_vuln_creator()
                else:
                    self._run_spec_creator()
            except Exception as exc:  # noqa: BLE001
                self.state.status = "failed"
                self.state.error = f"repair failed: {exc}"
                self._emit_phase("architecture", "failed", self.state.error)
                return "done"

        self._save_checkpoint("architecture")
        self._emit_phase(
            "architecture",
            "done",
            f"Architecture compiled in {self.state.generated_dir} ({len(self.state.artifacts)} artifacts, hash {self.state.spec_hash[:10]})",
            crew_agent="translator",
            extra_detail=json.dumps(
                {
                    "spec_path": self.state.spec_path,
                    "spec_hash": self.state.spec_hash,
                    "generated_dir": self.state.generated_dir,
                    "terraform_dir": self.state.terraform_dir,
                    "ansible_dir": self.state.ansible_dir,
                    "artifacts_count": len(self.state.artifacts),
                },
                indent=2,
            ),
        )
        if not self.state.auto_deploy:
            self._emit_phase("deploy", "skipped", "Automatic deploy disabled")
            self._emit_phase("validation", "skipped", "Validation skipped without deploy")
            self.state.status = "completed"
            return "done"
        return "monitor"

    @router(architect_and_translate)
    def route_after_translate(self, next_step: str) -> str:
        return "do_validation_crew" if next_step == "monitor" else "do_report"

    def _fail_deploy(self, error_msg: str) -> str:
        """Mark deploy failed and, if an approval gate is active, offer human-approved teardown."""
        self.state.status = "failed"
        self.state.error = error_msg
        self._emit_phase("deploy", "failed", error_msg)
        self._offer_teardown_on_deploy_failure(error_msg)
        return "done"

    def _offer_teardown_on_deploy_failure(self, failure_reason: str) -> None:
        """Ask human confirmation to destroy partial cloud resources when deployment fails."""
        if self._approval_gate is None or not self.state.spec_path:
            return
        gen_dir = self._repo_root / (self.state.generated_dir or f"generated/{self._lab_id}")
        if not (gen_dir / "teardown.sh").is_file():
            return

        self._emit_phase(
            "deploy",
            "waiting_approval",
            f"Deploy failed for {self._lab_id}. Waiting for human approval to destroy partial resources...",
        )
        decision = self._approval_gate.request_sync(
            call_id=f"build-teardown-on-fail-{self._lab_id}",
            tool_name="phase_teardown",
            arguments={
                "phase": "teardown",
                "lab_id": self._lab_id,
                "provider": self._profile.provider,
                "region": self._profile.region,
                "spec_path": self.state.spec_path,
                "reason": "deploy_failed",
                "error": failure_reason,
            },
            reason=(
                f"Deploy failed for {self._lab_id} ({self._profile.provider}/{self._profile.region}): "
                f"{failure_reason[:220]}. Approve teardown to destroy partial resources to cost-zero?"
            ),
        )
        if not decision.approved:
            self._emit_phase(
                "deploy",
                "failed",
                f"{failure_reason} (teardown declined by {decision.by} — partial resources may remain)",
            )
            return

        self._emit_phase(
            "deploy",
            "running",
            f"Running teardown for {self._lab_id} (approved by {decision.by})...",
        )
        env = dict(os.environ)
        if self._environ:
            env.update({str(k): str(v) for k, v in self._environ.items()})
        cmd = [
            sys.executable,
            "-m",
            "forge",
            "teardown",
            self.state.spec_path,
            "--force",
            "--out-dir",
            str(gen_dir),
        ]
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(self._repo_root),
                env=env,
                capture_output=True,
                text=True,
                timeout=2700,
            )
        except Exception as exc:  # noqa: BLE001
            self.state.error = f"{failure_reason} (teardown error: {exc})"
            self._emit_phase("deploy", "failed", self.state.error)
            return

        if proc.returncode == 0:
            self.state.error = f"{failure_reason} (teardown completed to cost-zero)"
            self._emit_phase(
                "deploy",
                "failed",
                self.state.error,
                extra_detail="teardown_completed",
            )
        else:
            tail = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[-600:]
            self.state.error = f"{failure_reason} (teardown failed with exit {proc.returncode})"
            self._emit_phase("deploy", "failed", self.state.error, extra_detail=tail)

    @listen("do_validation_crew")
    def run_validation_crew(self) -> str:
        """lab_monitor (deploy + root-cause diagnosis with bounded remediation loop) -> lab_validator."""
        # Phase 3: Deploy — always run deterministic forge generate (translate_lab)
        # before deploying so Terraform, Ansible playbooks, and lifecycle scripts
        # always reflect the latest templates/translator (including [from deploy] resumes).
        self._emit_phase(
            "deploy",
            "running",
            f"Running forge generate for {self._lab_id} ({self._profile.provider}/{self._profile.region})...",
        )
        if not self._run_pure_translator():
            self._emit_phase("deploy", "failed", self.state.error or "forge generate failed before deploy")
            return "done"
        self._save_checkpoint("architecture")

        # Ask human confirmation before touching cloud infrastructure
        deploy_preapproved = False
        if self._confirm_deploy and self._approval_gate is not None:
            self._emit_phase(
                "deploy",
                "waiting_approval",
                f"Waiting for confirmation to deploy {self._lab_id} on {self._profile.provider}/{self._profile.region}",
            )
            deploy_args: dict[str, Any] = {
                "phase": "deploy",
                "lab_id": self._lab_id,
                "provider": self._profile.provider,
                "region": self._profile.region,
                "auto_shutdown": self._profile.auto_shutdown,
                "budget_alert_usd": self._profile.budget_alert_usd,
                "spec_path": self.state.spec_path,
                "generated_dir": self.state.generated_dir,
                **self._load_manifest_for_approval(),
            }
            decision = self._approval_gate.request_sync(
                call_id=f"build-deploy-{self._lab_id}",
                tool_name="phase_deploy",
                arguments=deploy_args,
                reason=f"Confirm Deploy phase for {self._lab_id} ({self._profile.provider}/{self._profile.region})",
            )
            if not decision.approved:
                self.state.deploy_skipped = True
                self.state.validation_skipped = True
                self.state.status = "completed"
                self._emit_phase(
                    "deploy",
                    "skipped",
                    f"Deploy skipped by {decision.by}: {decision.comment or 'denied by user'}",
                )
                self._emit_phase("validation", "skipped", "Validation skipped because the lab was not deployed")
                return "done"
            deploy_preapproved = True

        self._emit_phase(
            "deploy",
            "running",
            f"Deploying {self._lab_id} on {self._profile.provider}/{self._profile.region}...",
        )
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
                            agent_llms=self._agent_llms,
                            approval_gate=self._approval_gate,
                            deploy_preapproved=deploy_preapproved,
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
                return self._fail_deploy(f"lab_monitor crashed: {exc}")

            if diag.deployed_ok:
                self._save_checkpoint("deploy")
                self._emit_phase("deploy", "done", f"Deploy of {self._lab_id} completed successfully")
                break

            # Failure classification routing!
            is_timeout = diag.failure_category == "timeout" or any(
                "timed out" in (txt or "").lower()
                for txt in (diag.root_cause, diag.evidence_excerpt)
            )
            if is_timeout:
                if self._approval_gate is not None:
                    self._emit_phase(
                        "deploy",
                        "waiting_approval",
                        f"Deploy timed out ({diag.failed_phase or 'deploy'}): {diag.root_cause}. Waiting for approval to restart deploy...",
                    )
                    retry_decision = self._approval_gate.request_sync(
                        call_id=f"build-deploy-retry-{self._lab_id}-{self.state.monitor_attempt}",
                        tool_name="phase_deploy",
                        arguments={
                            "phase": "deploy",
                            "lab_id": self._lab_id,
                            "provider": self._profile.provider,
                            "region": self._profile.region,
                            "spec_path": self.state.spec_path,
                            "retry_after_timeout": True,
                            "attempt": self.state.monitor_attempt + 1,
                            "failed_phase": diag.failed_phase,
                            "root_cause": diag.root_cause,
                        },
                        reason=(
                            f"Deploy timed out for {self._lab_id} ({diag.failed_phase or 'deploy'}): "
                            f"{diag.root_cause}. Approve to restart deploy?"
                        ),
                    )
                    if retry_decision.approved:
                        deploy_preapproved = True
                        self._emit_phase(
                            "deploy",
                            "running",
                            f"Re-running forge generate and restarting deploy for {self._lab_id} after timeout (approved by {retry_decision.by})...",
                        )
                        if not self._run_pure_translator():
                            return self._fail_deploy(self.state.error or "forge generate failed before deploy retry")
                        continue
                    return self._fail_deploy(
                        f"deploy timed out and restart denied by {retry_decision.by}: {diag.root_cause}"
                    )

                return self._fail_deploy(f"deploy timed out ({diag.failed_phase or 'deploy'}): {diag.root_cause}")

            if diag.failure_category == "translator_error":
                return self._fail_deploy(f"translator_error ({diag.failed_phase}): {diag.root_cause}")

            if self.state.monitor_attempt > self.state.max_monitor_retries:
                return self._fail_deploy(
                    f"{diag.failure_category} persisted after {self.state.monitor_attempt} attempt(s): {diag.root_cause}"
                )

            # Bounded automated remediation loop -> fix spec or vuln primitives, then re-translate
            self.state.fix_context = json.dumps(diag.model_dump(mode="json"))
            self._emit_phase(
                "deploy",
                "running",
                f"Retry {self.state.monitor_attempt}: remediating {diag.failure_category}...",
            )
            try:
                if diag.failure_category == "spec_error":
                    self._run_spec_creator()
                elif diag.failure_category == "vulnerability_error":
                    self._run_vuln_creator()
            except Exception as exc:  # noqa: BLE001
                return self._fail_deploy(f"remediation ({diag.failure_category}) failed: {exc}")

            if not self._run_pure_translator():
                return self._fail_deploy(self.state.error or "translator failed during deploy remediation")

        return self._run_validation_phase()

    @listen("do_validation_only")
    def run_validation_only_phase(self) -> str:
        return self._run_validation_phase()

    def _run_validation_phase(self) -> str:
        # Phase 4: Validation — ask human confirmation before running live exploitability probes
        if self._confirm_validation and self._approval_gate is not None:
            self._emit_phase(
                "validation",
                "waiting_approval",
                f"Waiting for confirmation to run 3-tier validation on {self._lab_id}",
            )
            decision = self._approval_gate.request_sync(
                call_id=f"build-validate-{self._lab_id}",
                tool_name="phase_validation",
                arguments={
                    "phase": "validation",
                    "lab_id": self._lab_id,
                    "spec_path": self.state.spec_path,
                    "provider": self._profile.provider,
                    "region": self._profile.region,
                },
                reason=f"Confirm Validation phase (infrastructure, configuration, and scenario) for {self._lab_id}",
            )
            if not decision.approved:
                self.state.validation_skipped = True
                self.state.status = "completed"
                self._save_checkpoint("validation")
                self._emit_phase(
                    "validation",
                    "skipped",
                    f"Validation skipped by {decision.by}: {decision.comment or 'denied by user'}",
                )
                return "done"

        # Initial deploy succeeded -> run lab_validator to prove config & exploitability
        self._emit_phase("validation", "running", f"Validating configuration and exploitability in {self._lab_id}...")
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
                        agent_llms=self._agent_llms,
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
                self._save_checkpoint("validation")
                self._emit_phase("validation", "done", f"Validation finished: {val.overall_status}")
            else:
                self.state.status = "completed"
                self._save_checkpoint("validation")
                self._emit_phase("validation", "done", "Validation finished")
        except Exception as exc:  # noqa: BLE001
            self.state.status = "failed"
            self.state.error = f"lab_validator failed: {exc}"
            self._emit_phase("validation", "failed", self.state.error)
        return "done"

    @listen(or_("do_report", run_validation_crew, run_validation_only_phase))
    def write_final_report(self) -> BuildFlowState:
        if self.state.report is not None:
            return self.state

        self._emit_phase("reporting", "running", f"Generating final report for {self._lab_id}...")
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
            "deploy_skipped": self.state.deploy_skipped,
            "validation_skipped": self.state.validation_skipped,
            "design_validation": self.state.design_validation,
            "vuln_result": self.state.vuln_result,
            "monitor_diagnosis": self.state.monitor_diagnosis,
            "validation_report": self.state.validation_report,
            "generated_dir": self.state.generated_dir,
            "artifacts": self.state.artifacts,
        }
        report_llm = self._agent_llms.get("report_writer", self._llm)
        rep = generate_report(
            self._repo_root,
            report_type=rtype,  # type: ignore[arg-type]
            lab_id=self._lab_id,
            evidence=evidence,
            llm=report_llm,
            use_llm=self._use_llm_for_report and report_llm is not None,
        )
        self.state.report = rep.model_dump(mode="json")
        out_dir = self._repo_root / "generated" / self._lab_id / "reports"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{rtype}.md").write_text(rep.markdown, encoding="utf-8")
        # Also write canonical lab-report.md read by the UI /labs/<id>/report page
        (self._repo_root / "generated" / self._lab_id / "lab-report.md").write_text(
            rep.markdown, encoding="utf-8"
        )
        self._save_checkpoint("reporting")
        rep_mode = (rep.metadata or {}).get("mode", "deterministic")
        fallback_err = (rep.metadata or {}).get("llm_fallback_error")
        phase_msg = f"{rep.title} [{rep_mode}]"
        if fallback_err:
            phase_msg += f" (LLM fallback: {fallback_err})"
        self._emit_phase("reporting", "done", phase_msg)

        if self.state.status == "failed":
            self._emit(EventType.RUN_FAILED, error=self.state.error, output=rep.title)
        else:
            self._emit(EventType.RUN_COMPLETED, output=rep.title)
        return self.state
