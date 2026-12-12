"""Agents the API can launch, and how each one couples to the lab FSM.

A run's effect on its lab is decided by a deterministic **outcome** computed from
what actually happened (the persisted tool calls/results, approvals, and files on
disk) — never from the agent's own claim of success.

This registry wires the CrewAI Flows + Crews (BuildLabFlow, OperateLabFlow,
lab-manager, report-writer) into the existing FastAPI/DB/FSM/SSE/Approval plumbing,
while keeping CLI brains (claude-subscription, copilot-subscription) operational.
"""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import timezone
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy.ext.asyncio import AsyncSession

from api import integrations
from core.approvals import ApprovalGate, Approver
from core.events import AgentResult, EventCallback, EventEmitter, RunCancelled, RunStatus
from core.outcomes import (
    Outcome,
    deploy_outcome,
    teardown_outcome,
    validate_outcome,
)
from db.models import AgentEvent, Lab
from db.states import LabState
from llm.provider import LLMProvider


class AgentPreconditionError(ValueError):
    """The agent can't start (missing spec/manifest/toolchain, wrong lab...). Maps to 422."""


@dataclass
class AgentContext:
    llm: LLMProvider
    repo_root: Path
    on_event: EventCallback
    approver: Approver
    lab: Lab | None
    instructions: str = ""
    deploy_env: Mapping[str, str | None] = field(default_factory=dict)
    #: Resolved tenant CrewAI LLM (from ProviderConfig DB rows or .env fallback)
    crew_llm: Any = None
    #: Per-CrewAI-agent LLM overrides from /settings/agents (agent_name -> crewai.LLM)
    crew_agent_llms: dict[str, Any] = field(default_factory=dict)
    crew_provider: str | None = None
    crew_model: str | None = None
    approval_timeout_seconds: float = 3600.0


@dataclass
class PreparedRun:
    task: str
    execute: Callable[[str], Awaitable[AgentResult]]
    brief: str = ""
    lab_name: str | None = None
    spec_path: str | None = None


@dataclass
class OutcomeContext:
    session: AsyncSession
    lab: Lab
    result: AgentResult | None
    events: Sequence[AgentEvent]
    repo_root: Path
    previous_state: LabState | None


StateFn = Callable[[Lab], LabState]


@dataclass(frozen=True)
class AgentSpec:
    name: str
    description: str
    prepare: Callable[[AgentContext], PreparedRun]
    requires_lab: bool = True
    allowed_states: frozenset[LabState] = field(default_factory=frozenset)
    running_state: LabState | None = None
    success_state: LabState | None = None
    failure_state: LabState | StateFn | None = None
    outcome: Callable[[OutcomeContext], Awaitable[Outcome]] | None = None
    deploy_env: bool = False

    def failure_for(self, lab: Lab) -> LabState | None:
        return self.failure_state(lab) if callable(self.failure_state) else self.failure_state


# --------------------------------------------------------------------------- helpers


def _run_flow_sync(
    flow_fn: Callable[[EventEmitter, ApprovalGate], tuple[RunStatus, str, str | None]],
    agent_name: str,
    run_id: str,
    emitter: EventEmitter,
    gate: ApprovalGate,
) -> AgentResult:
    try:
        status, output, error = flow_fn(emitter, gate)
        return AgentResult(
            run_id=run_id,
            agent=agent_name,
            status=status,
            output=output,
            error=error,
        )
    except RunCancelled:
        return AgentResult(run_id=run_id, agent=agent_name, status=RunStatus.FAILED, error="cancelled by operator")
    except Exception as exc:  # noqa: BLE001
        return AgentResult(
            run_id=run_id,
            agent=agent_name,
            status=RunStatus.FAILED,
            error=f"{type(exc).__name__}: {exc}",
        )


async def _run_flow_async(
    flow_fn: Callable[[EventEmitter, ApprovalGate], tuple[RunStatus, str, str | None]],
    ctx: AgentContext,
    agent_name: str,
    run_id: str,
) -> AgentResult:
    loop = asyncio.get_running_loop()
    emitter = EventEmitter(run_id, agent_name, ctx.on_event)
    gate = ApprovalGate(
        run_id=run_id,
        agent=agent_name,
        approver=ctx.approver,
        emitter=emitter,
        loop=loop,
        timeout_seconds=ctx.approval_timeout_seconds,
    )
    try:
        return await asyncio.to_thread(_run_flow_sync, flow_fn, agent_name, run_id, emitter, gate)
    except asyncio.CancelledError:
        emitter.cancel()  # the worker thread can't be killed: it stops at its next event
        raise


def _resolve_lab_spec(repo_root: Path, spec_path: str) -> tuple[str, str, str]:
    """Return ``(spec_rel, lab_id, provider)`` from a LabSpec v2 file (provider from deployment-profile.json if present)."""
    full = (repo_root / spec_path).resolve()
    if not full.is_file():
        raise AgentPreconditionError(f"spec not found: {spec_path}")
    data = yaml.safe_load(full.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict) or data.get("schema_version") != "2.0":
        raise AgentPreconditionError(f"{spec_path}: expected LabSpec v2 (schema_version: '2.0')")
    meta = data.get("metadata") or {}
    name = meta.get("id")
    if not name:
        raise AgentPreconditionError(f"{spec_path}: missing metadata.id")
    rel = str(full.relative_to(repo_root.resolve()))
    provider = ""
    prof_file = repo_root / "generated" / name / "deployment-profile.json"
    if prof_file.is_file():
        try:
            provider = str(json.loads(prof_file.read_text(encoding="utf-8")).get("provider") or "")
        except (OSError, ValueError):
            pass
    return rel, name, provider


def _status_from_flow(state_status: str) -> RunStatus:
    if state_status in ("completed", "completed_with_findings"):
        return RunStatus.COMPLETED
    if state_status == "refused":
        return RunStatus.REFUSED
    return RunStatus.FAILED


# --------------------------------------------------------------------------- lab-designer (BuildLabFlow)


def _prepare_designer(ctx: AgentContext) -> PreparedRun:
    assert ctx.lab is not None
    lab = ctx.lab
    expected_v2 = f"generated/{lab.name}/spec.yml"
    expected_v1 = f"specs/{lab.name}.yml"
    if lab.spec_path and lab.spec_path not in (expected_v2, expected_v1):
        raise AgentPreconditionError(
            f"the designer writes {expected_v2} (or {expected_v1}); this lab uses {lab.spec_path}"
        )
    request = "\n\n".join(x for x in (lab.description, ctx.instructions) if x and x.strip())
    name = lab.name
    repo_root = ctx.repo_root
    crew_llm = ctx.crew_llm
    crew_agent_llms = ctx.crew_agent_llms
    target_spec = lab.spec_path or expected_v2

    def flow_fn(emitter: EventEmitter, _gate: ApprovalGate) -> tuple[RunStatus, str, str | None]:
        from crew.adapter import run_design_flow

        st = run_design_flow(
            repo_root,
            name,
            request or "(design a sensible small purple-team lab)",
            llm=crew_llm,
            agent_llms=crew_agent_llms,
            emitter=emitter,
            event_loop=_gate._loop,
        )
        out = (st.report or {}).get("markdown") or st.spec_path or ""
        return _status_from_flow(st.status), out, st.error or None

    async def execute(run_id: str) -> AgentResult:
        return await _run_flow_async(flow_fn, ctx, "lab-designer", run_id)

    return PreparedRun(
        task=f"design lab {name} → {target_spec}",
        execute=execute,
        lab_name=name,
        spec_path=target_spec,
    )


async def _designer_outcome(ctx: OutcomeContext) -> Outcome:
    lab = ctx.lab
    for rel in (f"generated/{lab.name}/spec.yml", f"generated/{lab.name}/spec.json"):
        full = ctx.repo_root / rel
        if full.is_file():
            from forge.spec import SpecValidationError, parse_spec

            try:
                parsed = parse_spec(full)
            except SpecValidationError as exc:
                back = LabState.DESIGNED if lab.spec_path else LabState.DRAFT
                return Outcome(back, f"lab-designer produced invalid LabSpec v2: {exc}", error=str(exc))
            lab.spec_path = rel
            return Outcome(
                LabState.DESIGNED,
                f"BuildLabFlow wrote valid LabSpec v2 {rel} (hash {parsed.spec_hash[:10]})",
            )
    back = LabState.DESIGNED if lab.spec_path else LabState.DRAFT
    return Outcome(back, f"lab-designer produced no LabSpec v2 at generated/{lab.name}/spec.yml", error="spec not found")


DESIGNER = AgentSpec(
    name="lab-designer",
    description="Design lab & CTF scenario via design_crew (lab_designer → ctf_designer) + architect_crew (design_validator → spec_creator → vuln_creator) + pure translator",
    prepare=_prepare_designer,
    allowed_states=frozenset(
        {
            LabState.DRAFT,
            LabState.DESIGNED,
            LabState.COMPILED,
            LabState.READY,
            LabState.APPROVED,
            LabState.DESTROYED,
            LabState.FAILED,
        }
    ),
    running_state=LabState.DESIGNING,
    failure_state=lambda lab: LabState.DESIGNED if lab.spec_path else LabState.DRAFT,
    outcome=_designer_outcome,
)


# --------------------------------------------------------------------------- deploy-operator (OperateLabFlow)


def _prepare_deploy(mode: str) -> Callable[[AgentContext], PreparedRun]:
    def prepare(ctx: AgentContext) -> PreparedRun:
        assert ctx.lab is not None
        if not ctx.lab.spec_path:
            raise AgentPreconditionError("lab has no spec_path")
        repo_root = ctx.repo_root
        spec_rel, lab_name, provider = _resolve_lab_spec(repo_root, ctx.lab.spec_path)
        deploy_env = integrations.apply(os.environ, ctx.deploy_env) if ctx.deploy_env else None
        crew_llm = ctx.crew_llm
        crew_agent_llms = ctx.crew_agent_llms
        instructions = ctx.instructions

        if mode == "teardown" and not (repo_root / "generated" / lab_name).is_dir():
            raise AgentPreconditionError(f"generated/{lab_name}/ not found")

        agent_name = "deploy-operator" if mode == "deploy" else "deploy-operator-teardown"

        def flow_fn(emitter: EventEmitter, gate: ApprovalGate) -> tuple[RunStatus, str, str | None]:
            from crew.adapter import run_deploy_flow

            st = run_deploy_flow(
                repo_root,
                spec_rel,
                change_request=instructions or f"{mode} laboratory {lab_name}",
                mode=mode,
                provider=provider or None,
                environ=deploy_env,
                llm=crew_llm,
                agent_llms=crew_agent_llms,
                approval_gate=gate,
                emitter=emitter,
                event_loop=gate._loop,
            )
            out = (st.report or {}).get("markdown") or (st.execution_evidence or {}).get("summary") or ""
            return _status_from_flow(st.status), out, st.error or None

        async def execute(run_id: str) -> AgentResult:
            return await _run_flow_async(flow_fn, ctx, agent_name, run_id)

        return PreparedRun(
            task=f"{mode} lab {ctx.lab.name} ({ctx.lab.spec_path})",
            execute=execute,
            lab_name=ctx.lab.name,
            spec_path=spec_rel,
        )

    return prepare


async def _deploy_outcome(ctx: OutcomeContext) -> Outcome:
    # Check both forge tool events AND OperateLabFlow actual-state evidence
    out = deploy_outcome(ctx.events, ctx.result.error if ctx.result else None)
    if out.target is LabState.DEPLOYED:
        return out
    actual_file = ctx.repo_root / "generated" / ctx.lab.name / "actual-state.json"
    if ctx.result and ctx.result.status is RunStatus.COMPLETED and actual_file.is_file():
        try:
            snap = json.loads(actual_file.read_text(encoding="utf-8"))
            if snap.get("deployed") is True:
                return Outcome(LabState.DEPLOYED, "OperateLabFlow deployed and verified actual-state.json")
        except (OSError, ValueError):
            pass
    return out


async def _teardown_outcome(ctx: OutcomeContext) -> Outcome:
    out = teardown_outcome(ctx.events, ctx.previous_state, ctx.result.error if ctx.result else None)
    if out.target is LabState.DESTROYED:
        return out
    actual_file = ctx.repo_root / "generated" / ctx.lab.name / "actual-state.json"
    if ctx.result and ctx.result.status is RunStatus.COMPLETED and actual_file.is_file():
        try:
            snap = json.loads(actual_file.read_text(encoding="utf-8"))
            if snap.get("deployed") is False:
                return Outcome(LabState.DESTROYED, "OperateLabFlow teardown confirmed deployed=false")
        except (OSError, ValueError):
            pass
    return out


DEPLOYER = AgentSpec(
    name="deploy-operator",
    description="Initial deploy + root-cause diagnosis + exploitability validation via validation_crew (lab_monitor → lab_validator, approval-gated)",
    prepare=_prepare_deploy("deploy"),
    allowed_states=frozenset({LabState.APPROVED}),
    running_state=LabState.DEPLOYING,
    failure_state=LabState.FAILED,
    outcome=_deploy_outcome,
    deploy_env=True,
)

TEARDOWN = AgentSpec(
    name="deploy-operator-teardown",
    description="Tear a lab down to cost-zero via CrewAI OperateLabFlow (approval-gated)",
    prepare=_prepare_deploy("teardown"),
    allowed_states=frozenset({LabState.DEPLOYED, LabState.VALIDATED, LabState.STOPPED, LabState.FAILED}),
    running_state=LabState.DESTROYING,
    failure_state=LabState.FAILED,
    outcome=_teardown_outcome,
    deploy_env=True,
)


# --------------------------------------------------------------------------- lab-manager (Incremental Modify)


def _prepare_manager(ctx: AgentContext) -> PreparedRun:
    assert ctx.lab is not None
    if not ctx.lab.spec_path:
        raise AgentPreconditionError("lab has no spec_path")
    if not ctx.instructions.strip():
        raise AgentPreconditionError("lab-manager needs change instructions")
    repo_root = ctx.repo_root
    spec_rel, lab_name, provider = _resolve_lab_spec(repo_root, ctx.lab.spec_path)
    deploy_env = integrations.apply(os.environ, ctx.deploy_env) if ctx.deploy_env else None
    crew_llm = ctx.crew_llm
    crew_agent_llms = ctx.crew_agent_llms
    change_request = ctx.instructions.strip()

    def flow_fn(emitter: EventEmitter, gate: ApprovalGate) -> tuple[RunStatus, str, str | None]:
        from crew.adapter import run_deploy_flow

        st = run_deploy_flow(
            repo_root,
            spec_rel,
            change_request=change_request,
            mode="modify",
            provider=provider or None,
            environ=deploy_env,
            llm=crew_llm,
            agent_llms=crew_agent_llms,
            approval_gate=gate,
            emitter=emitter,
            event_loop=gate._loop,
        )
        out = (st.report or {}).get("markdown") or (st.change_plan or {}).get("request_summary") or ""
        return _status_from_flow(st.status), out, st.error or None

    async def execute(run_id: str) -> AgentResult:
        return await _run_flow_async(flow_fn, ctx, "lab-manager", run_id)

    return PreparedRun(
        task=f"modify lab {ctx.lab.name}: {change_request.splitlines()[0][:100]}",
        execute=execute,
        lab_name=ctx.lab.name,
        spec_path=spec_rel,
    )


async def _manager_outcome(ctx: OutcomeContext) -> Outcome:
    prev = ctx.previous_state if ctx.previous_state in (LabState.DEPLOYED, LabState.VALIDATED) else LabState.DEPLOYED
    if ctx.result is None:
        return Outcome(prev, "lab-manager run cancelled or interrupted — lab still deployed")
    if ctx.result.status in (RunStatus.REFUSED, RunStatus.CANCELLED):
        return Outcome(prev, "modification denied or cancelled — lab unchanged")
    if ctx.result.status is not RunStatus.COMPLETED:
        return Outcome(
            LabState.DEPLOYED,
            f"modification failed (lab still deployed): {ctx.result.error}",
            error=ctx.result.error,
        )

    val_file = ctx.repo_root / "generated" / ctx.lab.name / "validation-final.json"
    if val_file.is_file():
        try:
            data = json.loads(val_file.read_text(encoding="utf-8"))
            if data.get("overall_status") == "passed":
                return Outcome(LabState.VALIDATED, f"modification applied and post-validated ({data.get('summary', '')})")
            return Outcome(
                LabState.DEPLOYED,
                f"modification applied; post-validation status={data.get('overall_status')}",
            )
        except (OSError, ValueError):
            pass
    return Outcome(LabState.DEPLOYED, "modification applied — run validation to confirm")


MANAGER = AgentSpec(
    name="lab-manager",
    description="Plan & apply incremental hot/infra changes via CrewAI OperateLabFlow (reconciles Desired vs Actual state)",
    prepare=_prepare_manager,
    allowed_states=frozenset({LabState.DEPLOYED, LabState.VALIDATED}),
    running_state=LabState.MODIFYING,
    failure_state=LabState.DEPLOYED,
    outcome=_manager_outcome,
    deploy_env=True,
)


# --------------------------------------------------------------------------- purple-validator (3-level)


def _prepare_validator(ctx: AgentContext) -> PreparedRun:
    assert ctx.lab is not None
    if not ctx.lab.spec_path:
        raise AgentPreconditionError("lab has no spec_path")
    repo_root = ctx.repo_root
    spec_rel, lab_name, provider = _resolve_lab_spec(repo_root, ctx.lab.spec_path)
    lab_dir = repo_root / "generated" / lab_name
    if not (lab_dir / "lab-manifest-v2.json").is_file():
        raise AgentPreconditionError(
            f"{lab_dir / 'lab-manifest-v2.json'} not found — generate and deploy the lab first"
        )
    crew_llm = ctx.crew_llm
    crew_agent_llms = ctx.crew_agent_llms

    def flow_fn(emitter: EventEmitter, gate: ApprovalGate) -> tuple[RunStatus, str, str | None]:
        from crew.adapter import run_deploy_flow

        st = run_deploy_flow(
            repo_root,
            spec_rel,
            mode="validate_only",
            provider=provider or None,
            llm=crew_llm,
            agent_llms=crew_agent_llms,
            emitter=emitter,
            event_loop=gate._loop,
        )
        out = (st.report or {}).get("markdown") or (st.initial_validation or {}).get("summary") or ""
        return _status_from_flow(st.status), out, st.error or None

    async def execute(run_id: str) -> AgentResult:
        return await _run_flow_async(flow_fn, ctx, "purple-validator", run_id)

    return PreparedRun(
        task=f"validate lab {ctx.lab.name} ({ctx.lab.spec_path})",
        execute=execute,
        lab_name=ctx.lab.name,
        spec_path=spec_rel,
    )


async def _validate_outcome(ctx: OutcomeContext) -> Outcome:
    if ctx.result is None or ctx.result.status is not RunStatus.COMPLETED:
        why = ctx.result.error if ctx.result and ctx.result.error else "validation did not complete"
        return Outcome(LabState.DEPLOYED, f"validation did not complete — {why}", error=why)
    starts = [e.ts for e in ctx.events if e.type == "run_started" and getattr(e, "ts", None)]
    since = starts[0].replace(tzinfo=starts[0].tzinfo or timezone.utc).timestamp() if starts else None

    lab_dir = ctx.repo_root / "generated" / ctx.lab.name
    # Check LabSpec v2 3-level validation report first
    for fname in ("validation-final.json", "validation-initial.json"):
        p = lab_dir / fname
        if p.is_file() and (since is None or p.stat().st_mtime >= since - 1):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                st = data.get("overall_status")
                summary = data.get("summary") or st
                if st == "passed":
                    return Outcome(LabState.VALIDATED, f"3-level validation passed: {summary}")
                return Outcome(LabState.DEPLOYED, f"3-level validation {st}: {summary}", error=str(summary))
            except (OSError, ValueError):
                pass

    return validate_outcome(ctx.events, lab_dir, since)


VALIDATOR = AgentSpec(
    name="purple-validator",
    description="3-level validation (infra, config, scenario) via CrewAI lab-validator",
    prepare=_prepare_validator,
    allowed_states=frozenset({LabState.DEPLOYED, LabState.VALIDATED}),
    running_state=LabState.VALIDATING,
    success_state=LabState.VALIDATED,
    failure_state=LabState.DEPLOYED,
    outcome=_validate_outcome,
)


# --------------------------------------------------------------------------- report-writer (independent)


def _prepare_report_writer(ctx: AgentContext) -> PreparedRun:
    assert ctx.lab is not None
    lab = ctx.lab
    repo_root = ctx.repo_root
    crew_llm = ctx.crew_agent_llms.get("report_writer", ctx.crew_llm)
    report_type = (ctx.instructions.strip() or "current_state").split()[0]
    valid_types = {
        "lab_design",
        "ctf_design",
        "deployment",
        "deployment_diagnosis",
        "validation",
        "configuration_change",
        "deployment_failure",
        "current_state",
        "execution_plan_outcome",
    }
    if report_type not in valid_types:
        report_type = "current_state"

    def flow_fn(emitter: EventEmitter, gate: ApprovalGate) -> tuple[RunStatus, str, str | None]:
        from crew.adapter import run_report
        from core.events import EventType

        emitter.emit_sync(EventType.RUN_STARTED, loop=gate._loop, task=f"write {report_type} report for {lab.name}")
        lab_dir = repo_root / "generated" / lab.name
        evidence: dict[str, Any] = {
            "lab": {"name": lab.name, "state": lab.state.value, "spec_path": lab.spec_path, "cloud": lab.cloud},
            "actual_state": None,
            "validation_final": None,
            "manifest": None,
        }
        for key, fname in (
            ("actual_state", "actual-state.json"),
            ("validation_final", "validation-final.json"),
            ("manifest", "lab-manifest-v2.json"),
        ):
            p = lab_dir / fname
            if p.is_file():
                try:
                    evidence[key] = json.loads(p.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    pass

        rep = run_report(
            repo_root,
            report_type=report_type,  # type: ignore[arg-type]
            lab_id=lab.name,
            evidence=evidence,
            llm=crew_llm,
            use_llm=crew_llm is not None,
        )
        out_dir = lab_dir / "reports"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{report_type}.md").write_text(rep.markdown, encoding="utf-8")
        if report_type != "validation":
            (lab_dir / "lab-report.md").write_text(rep.markdown, encoding="utf-8")
        emitter.emit_sync(EventType.RUN_COMPLETED, loop=gate._loop, output=rep.title)
        return RunStatus.COMPLETED, rep.markdown, None

    async def execute(run_id: str) -> AgentResult:
        return await _run_flow_async(flow_fn, ctx, "report-writer", run_id)

    return PreparedRun(
        task=f"write {report_type} report for {lab.name}",
        execute=execute,
        lab_name=lab.name,
        spec_path=lab.spec_path,
    )


REPORT_WRITER = AgentSpec(
    name="report-writer",
    description="Generate evidence-grounded Markdown/JSON report (never invents missing results)",
    prepare=_prepare_report_writer,
    allowed_states=frozenset(
        {
            LabState.DESIGNED,
            LabState.COMPILED,
            LabState.READY,
            LabState.APPROVED,
            LabState.DEPLOYED,
            LabState.VALIDATED,
            LabState.STOPPED,
            LabState.FAILED,
            LabState.DESTROYED,
        }
    ),
)


# --------------------------------------------------------------------------- lab-creator (5-phase BuildLabFlow)


def _profile_for_lab(repo_root: Path, cloud: str | None, instructions: str) -> tuple[Any, str, str]:
    """Load DeploymentProfile from profiles/<cloud>-default.yml + optional [PROFILE]{...} header in instructions.

    Returns ``(profile, clean_instructions, start_from_phase)``.
    """
    from core.checkpoints import BUILD_PHASES, load_build_checkpoint
    from forge.spec import DeploymentProfile

    overrides: dict[str, Any] = {}
    body = instructions
    if body.startswith("[PROFILE]"):
        first, _, rest = body.partition("\n")
        try:
            parsed_hdr = json.loads(first.removeprefix("[PROFILE]").strip())
            if isinstance(parsed_hdr, dict):
                overrides = parsed_hdr
                body = rest.lstrip("\n")
        except ValueError:
            pass

    start_from_phase = str(overrides.get("start_from_phase") or "design").lower()
    if start_from_phase not in BUILD_PHASES:
        start_from_phase = "design"

    provider = str(overrides.get("provider") or cloud or "aws").lower()
    if provider not in ("aws", "azure", "gcp", "proxmox"):
        provider = "aws"
    data: dict[str, Any] = {"provider": provider}
    prof_path = repo_root / "profiles" / f"{provider}-default.yml"
    if prof_path.is_file():
        try:
            loaded = yaml.safe_load(prof_path.read_text(encoding="utf-8")) or {}
            if isinstance(loaded, dict):
                data.update(loaded)
        except (OSError, yaml.YAMLError):
            pass
    for key in ("region", "auto_shutdown", "budget_alert_usd"):
        if overrides.get(key) not in (None, ""):
            data[key] = overrides[key]
    for dict_key in ("telemetry", "bas"):
        if isinstance(overrides.get(dict_key), dict) and overrides[dict_key]:
            merged = dict(data.get(dict_key) or {})
            merged.update(overrides[dict_key])
            data[dict_key] = merged
    data["provider"] = provider
    return DeploymentProfile.model_validate(data), body, start_from_phase


def _prepare_creator(ctx: AgentContext) -> PreparedRun:
    assert ctx.lab is not None
    lab = ctx.lab
    repo_root = ctx.repo_root
    crew_llm = ctx.crew_llm
    crew_agent_llms = ctx.crew_agent_llms
    deploy_env = integrations.apply(os.environ, ctx.deploy_env) if ctx.deploy_env else None
    profile, clean_instructions, start_from_phase = _profile_for_lab(repo_root, lab.cloud, ctx.instructions or "")
    request = "\n\n".join(x for x in (lab.description, clean_instructions) if x and x.strip())
    name = lab.name
    target_spec = lab.spec_path or f"generated/{name}/spec.yml"

    def flow_fn(emitter: EventEmitter, gate: ApprovalGate) -> tuple[RunStatus, str, str | None]:
        from crew.adapter import run_build_flow

        st = run_build_flow(
            repo_root,
            name,
            request or "(design a sensible small purple-team lab)",
            profile=profile,
            start_from_phase=start_from_phase,
            auto_deploy=True,
            confirm_deploy=True,
            confirm_validation=True,
            environ=deploy_env,
            llm=crew_llm,
            agent_llms=crew_agent_llms,
            approval_gate=gate,
            emitter=emitter,
            event_loop=gate._loop,
        )
        out = (st.report or {}).get("markdown") or st.spec_path or ""
        return _status_from_flow(st.status), out, st.error or None

    async def execute(run_id: str) -> AgentResult:
        return await _run_flow_async(flow_fn, ctx, "lab-creator", run_id)

    phase_tag = f" [from {start_from_phase}]" if start_from_phase != "design" else ""
    return PreparedRun(
        task=f"create lab {name} ({profile.provider}/{profile.region}){phase_tag}",
        execute=execute,
        lab_name=name,
        spec_path=target_spec,
    )


async def _creator_outcome(ctx: OutcomeContext) -> Outcome:
    from db import repository as repo

    lab = ctx.lab
    spec_valid = False
    for rel in (f"generated/{lab.name}/spec.yml", f"generated/{lab.name}/spec.json"):
        full = ctx.repo_root / rel
        if full.is_file():
            from forge.spec import SpecValidationError, parse_spec

            try:
                parse_spec(full)
                lab.spec_path = rel
                spec_valid = True
                break
            except SpecValidationError as exc:
                back = LabState.DESIGNED if lab.spec_path else LabState.DRAFT
                return Outcome(back, f"lab-creator produced invalid LabSpec v2: {exc}", error=str(exc))

    # Inspect phase events & deploy approval from this run
    deploy_approver: str | None = None
    deploy_status: str | None = None
    validation_status: str | None = None
    teardown_completed = False
    for ev in ctx.events:
        d = ev.data or {}
        if ev.type == "approval_resolved" and d.get("approved") is True:
            cid = str(d.get("id") or "")
            if cid.startswith("build-deploy-"):
                deploy_approver = str(d.get("by") or "user:approved")
        elif ev.type == "assistant_message":
            ph = d.get("phase")
            st = d.get("phase_status")
            if ph == "deploy" and st:
                deploy_status = str(st)
                if d.get("detail") == "teardown_completed":
                    teardown_completed = True
            elif ph == "validation" and st:
                validation_status = str(st)

    if not spec_valid:
        back = LabState.DESIGNED if lab.spec_path else LabState.DRAFT
        err = ctx.result.error if ctx.result and ctx.result.error else "spec not found"
        return Outcome(back, f"lab-creator did not produce a valid spec: {err}", error=err)

    # Deploy was skipped or never approved → leave lab in DESIGNED (no infra touched)
    if deploy_approver is None or deploy_status == "skipped":
        return Outcome(
            LabState.DESIGNED,
            f"BuildLabFlow completed design & architecture for {lab.name} (deploy skipped)",
        )

    # Walk FSM audit trail cleanly: DESIGNING -> DESIGNED -> COMPILED -> READY -> APPROVED -> DEPLOYING
    for target, actor, reason in (
        (LabState.DESIGNED, "system", "BuildLabFlow design & architecture completed"),
        (LabState.COMPILED, "system", "BuildLabFlow translated LabSpec v2"),
        (LabState.READY, "system", "BuildLabFlow ready for deploy confirmation"),
        (LabState.APPROVED, deploy_approver, "BuildLabFlow deploy phase approved"),
        (LabState.DEPLOYING, "system", "BuildLabFlow started deploy phase"),
    ):
        await repo.transition_lab(ctx.session, lab.tenant_id, lab, target, actor=actor, reason=reason)

    if deploy_status != "done" or (ctx.result and ctx.result.status is not RunStatus.COMPLETED):
        err = ctx.result.error if ctx.result and ctx.result.error else "deploy phase failed"
        if teardown_completed:
            await repo.transition_lab(
                ctx.session, lab.tenant_id, lab, LabState.FAILED, actor="system", reason=err, error=err
            )
            await repo.transition_lab(
                ctx.session, lab.tenant_id, lab, LabState.DESTROYING, actor="system", reason="Approved teardown after failed deploy"
            )
            return Outcome(LabState.DESTROYED, f"BuildLabFlow deploy failed; teardown completed to cost-zero: {err}", error=err)
        return Outcome(LabState.FAILED, f"BuildLabFlow deploy failed: {err}", error=err)

    # Deploy succeeded — check validation
    val_file = ctx.repo_root / "generated" / lab.name / "validation-final.json"
    if validation_status == "done" and val_file.is_file():
        try:
            vdata = json.loads(val_file.read_text(encoding="utf-8"))
            if vdata.get("overall_status") == "passed":
                await repo.transition_lab(
                    ctx.session, lab.tenant_id, lab, LabState.DEPLOYED, actor="system", reason="BuildLabFlow deployed"
                )
                await repo.transition_lab(
                    ctx.session, lab.tenant_id, lab, LabState.VALIDATING, actor="system", reason="BuildLabFlow validation"
                )
                return Outcome(LabState.VALIDATED, "BuildLabFlow deployed and validated (3 levels passed)")
        except (OSError, ValueError):
            pass

    return Outcome(LabState.DEPLOYED, "BuildLabFlow deployed (validation skipped or has findings)")


CREATOR = AgentSpec(
    name="lab-creator",
    description="End-to-end 5-phase lab creation: Design → Architecture → Deployment (confirmation) → Validation (confirmation) → Reporting",
    prepare=_prepare_creator,
    allowed_states=frozenset(
        {
            LabState.DRAFT,
            LabState.DESIGNED,
            LabState.COMPILED,
            LabState.READY,
            LabState.APPROVED,
            LabState.DEPLOYED,
            LabState.VALIDATED,
            LabState.DESTROYED,
            LabState.FAILED,
        }
    ),
    running_state=LabState.DESIGNING,
    failure_state=lambda lab: LabState.DESIGNED if lab.spec_path else LabState.DRAFT,
    outcome=_creator_outcome,
    deploy_env=True,
)


def default_registry() -> dict[str, AgentSpec]:
    return {s.name: s for s in (CREATOR, DESIGNER, DEPLOYER, MANAGER, VALIDATOR, TEARDOWN, REPORT_WRITER)}
