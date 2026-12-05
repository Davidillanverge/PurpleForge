"""CrewAI adapter — clean entrypoints for PurpleForge's 4-Crew Flows and independent report_writer."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from core.approvals import ApprovalGate
from core.events import EventEmitter
from crew.agents.report_writer import run_report_writer
from crew.flows import BuildFlowState, BuildLabFlow, OperateFlowState, OperateLabFlow
from crew.schemas import ReportOutput, ReportType
from forge.spec import DeploymentProfile

BRAIN = "crewai"


def run_build_flow(
    repo_root: Path,
    lab_id: str,
    request: str,
    *,
    profile: DeploymentProfile | None = None,
    start_from_phase: str = "design",
    auto_deploy: bool = False,
    confirm_deploy: bool = True,
    confirm_validation: bool = True,
    environ: Mapping[str, str] | None = None,
    llm: Any = None,
    agent_llms: Mapping[str, Any] | None = None,
    approval_gate: ApprovalGate | None = None,
    emitter: EventEmitter | None = None,
    event_loop: asyncio.AbstractEventLoop | None = None,
) -> BuildFlowState:
    flow = BuildLabFlow(
        repo_root,
        lab_id,
        request,
        profile=profile,
        start_from_phase=start_from_phase,  # type: ignore[arg-type]
        auto_deploy=auto_deploy,
        confirm_deploy=confirm_deploy,
        confirm_validation=confirm_validation,
        environ=environ,
        llm=llm,
        agent_llms=agent_llms,
        approval_gate=approval_gate,
        emitter=emitter,
        event_loop=event_loop,
    )
    flow.kickoff()
    return flow.state


# Backwards-friendly alias used by src/api/registry.py
run_design_flow = run_build_flow


def run_operate_flow(
    repo_root: Path,
    spec_rel: str,
    *,
    change_request: str = "Deploy or reconcile laboratory to match desired specification",
    mode: str = "deploy",
    provider: str | None = None,
    environ: Mapping[str, str] | None = None,
    llm: Any = None,
    agent_llms: Mapping[str, Any] | None = None,
    approval_gate: ApprovalGate | None = None,
    emitter: EventEmitter | None = None,
    event_loop: asyncio.AbstractEventLoop | None = None,
) -> OperateFlowState:
    flow = OperateLabFlow(
        repo_root,
        spec_rel,
        change_request=change_request,
        mode=mode,  # type: ignore[arg-type]
        provider=provider,
        environ=environ,
        llm=llm,
        agent_llms=agent_llms,
        approval_gate=approval_gate,
        emitter=emitter,
        event_loop=event_loop,
    )
    flow.kickoff()
    return flow.state


# Backwards-friendly alias used by src/api/registry.py
run_deploy_flow = run_operate_flow


def run_report(
    repo_root: Path,
    *,
    report_type: ReportType,
    lab_id: str,
    evidence: dict[str, Any],
    llm: Any = None,
    use_llm: bool = True,
) -> ReportOutput:
    return run_report_writer(
        repo_root,
        report_type=report_type,
        lab_id=lab_id,
        evidence=evidence,
        llm=llm,
        use_llm=use_llm,
    )
