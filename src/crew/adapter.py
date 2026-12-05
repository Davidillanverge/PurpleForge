"""CrewAI adapter — clean entrypoints for DesignFlow, DeployFlow, and independent report-writer.

Ready to be wired into the FastAPI runner in the API integration phase, while
usable standalone from CLI and tests right now.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from core.approvals import ApprovalGate
from core.events import EventEmitter
from crew.agents.report_writer import run_report_writer
from crew.flows import DeployFlow, DeployFlowState, DesignFlow, DesignFlowState
from crew.schemas import ReportOutput, ReportType
from forge.spec import DeploymentProfile

BRAIN = "crewai"


def run_design_flow(
    repo_root: Path,
    lab_id: str,
    request: str,
    *,
    profile: DeploymentProfile | None = None,
    llm: Any = None,
    emitter: EventEmitter | None = None,
    event_loop: asyncio.AbstractEventLoop | None = None,
) -> DesignFlowState:
    flow = DesignFlow(
        repo_root,
        profile=profile,
        llm=llm,
        emitter=emitter,
        event_loop=event_loop,
    )
    flow.kickoff(inputs={"lab_id": lab_id, "request": request})
    return flow.state


def run_deploy_flow(
    repo_root: Path,
    spec_rel: str,
    *,
    change_request: str = "Deploy or reconcile laboratory to match desired specification",
    mode: str = "deploy",
    provider: str | None = None,
    environ: Mapping[str, str] | None = None,
    llm: Any = None,
    approval_gate: ApprovalGate | None = None,
    emitter: EventEmitter | None = None,
    event_loop: asyncio.AbstractEventLoop | None = None,
) -> DeployFlowState:
    flow = DeployFlow(
        repo_root,
        environ=environ,
        llm=llm,
        approval_gate=approval_gate,
        emitter=emitter,
        event_loop=event_loop,
    )
    flow.kickoff(
        inputs={
            "spec_path": spec_rel,
            "change_request": change_request,
            "mode": mode,
            "provider": provider,
        }
    )
    return flow.state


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
