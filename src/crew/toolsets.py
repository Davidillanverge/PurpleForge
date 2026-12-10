"""Central toolset factory for the 4-Crew PurpleForge architecture.

Strict security lanes enforced by tool construction (never by prompt alone):
1. design_crew:
   - lab_designer:     read-only repo inspection (no write, no shell, no cloud creds)
   - ctf_designer:     read-only + allowlisted https web_fetch (no write, no shell, no cloud creds)
2. architect_crew:
   - design_validator: read-only + list_primitives (evaluates defense vs vuln compatibility)
   - spec_creator:     list_primitives + get_primitive_schema + write confined ONLY to specs/<lab>.spec.* (no shell, no cloud creds)
   - vuln_creator:     list_primitives + get_primitive_schema + edit confined ONLY to specs/<lab>.spec.*
3. validation_crew:
   - lab_monitor:      initial deploy (`generate`/`deploy` behind fail-closed ApprovalGate) + READONLY_BASH + read-only logs/forge
   - lab_validator:    3-level validation_probe + VALIDATOR_BASH_DENY bash + read-only (never mutates infra)
4. deploy_crew:
   - lab_manager:      state_diff + list_primitives + get_primitive_schema + read-only (NEVER executes changes)
   - deploy_operator:  forge + compile_hot_change + READONLY_BASH-gated bash behind fail-closed ApprovalGate
5. report_writer:      read-only over evidence + optional write inside generated/<lab>/reports/
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from crewai.tools import BaseTool

from core.approvals import ApprovalGate
from core.events import EventEmitter, EventType
from core.policies import DEPLOY_BASH_DENY, READONLY_BASH, REFERENCE_HOSTS, VALIDATOR_BASH_DENY
from crew.tools.bash_tool import PFBashTool
from crew.tools.engine_tools import (
    PFHotChangeTool,
    PFSpecSchemaCheckTool,
    PFSpecValidateTool,
    PFStateDiffTool,
    PFValidationProbeTool,
)
from crew.tools.file_tools import PFFileEditTool, PFFileReadTool, PFFileWriteTool
from crew.tools.forge_tool import FORGE_INFRA_SUBCOMMANDS, PFForgeTool
from crew.tools.primitive_tools import PFGetPrimitiveSchemaTool, PFListPrimitivesTool
from crew.tools.search_tools import PFGlobTool, PFGrepTool
from crew.tools.web_fetch_tool import PFWebFetchTool
from forge.validation import ProbeRunner


def attach_tool_telemetry(
    tools: list[BaseTool],
    emitter: EventEmitter | None,
    event_loop: asyncio.AbstractEventLoop | None,
    agent_name: str | None = None,
) -> list[BaseTool]:
    """Wrap read/write/schema/primitive tools so every call streams live to the UI console."""
    if emitter is None:
        return tools
    extra = {"crew_agent": agent_name} if agent_name else {}
    for tool in tools:
        # PFBashTool and PFForgeTool already emit rich TOOL_CALL / TOOL_OUTPUT / TOOL_RESULT events
        if isinstance(tool, (PFBashTool, PFForgeTool)):
            if agent_name and not getattr(tool, "_agent_name", None):
                object.__setattr__(tool, "_agent_name", agent_name)
            continue
        if getattr(tool, "_pf_telemetry_wrapped", False):
            continue
        orig_run = tool._run

        def _make_wrapped(t_obj: BaseTool, fn: Any) -> Any:
            def _wrapped(*args: Any, **kwargs: Any) -> Any:
                call_id = f"crew-{uuid.uuid4().hex[:12]}"
                started = time.monotonic()
                safe_args = {
                    k: (v[:160] + "…" if isinstance(v, str) and len(v) > 160 else v)
                    for k, v in kwargs.items()
                }
                emitter.emit_sync(
                    EventType.TOOL_CALL,
                    loop=event_loop,
                    id=call_id,
                    name=t_obj.name,
                    arguments=safe_args,
                    **extra,
                )
                try:
                    out = fn(*args, **kwargs)
                    out_str = str(out)
                    is_err = out_str.startswith(("error:", "Error:", "refused:", "unknown "))
                    emitter.emit_sync(
                        EventType.TOOL_RESULT,
                        loop=event_loop,
                        id=call_id,
                        name=t_obj.name,
                        is_error=is_err,
                        content=out_str[:2000],
                        duration_ms=int((time.monotonic() - started) * 1000),
                        **extra,
                    )
                    return out
                except Exception as exc:
                    emitter.emit_sync(
                        EventType.TOOL_RESULT,
                        loop=event_loop,
                        id=call_id,
                        name=t_obj.name,
                        is_error=True,
                        content=f"error: {exc}"[:2000],
                        duration_ms=int((time.monotonic() - started) * 1000),
                        **extra,
                    )
                    raise

            return _wrapped

        object.__setattr__(tool, "_run", _make_wrapped(tool, orig_run))
        object.__setattr__(tool, "_pf_telemetry_wrapped", True)
    return tools


# --------------------------------------------------------------------------- 1. design_crew


def lab_designer_tools(repo_root: Path) -> list[BaseTool]:
    """lab_designer: read-only inspection of defense profiles, themes, and repo capabilities."""
    return [
        PFFileReadTool(repo_root, [repo_root]),
        PFGrepTool(repo_root, [repo_root]),
        PFGlobTool(repo_root, [repo_root]),
    ]


def ctf_designer_tools(repo_root: Path) -> list[BaseTool]:
    """ctf_designer: read-only + hardened https web_fetch (no mandatory vuln catalog)."""
    return [
        PFFileReadTool(repo_root, [repo_root]),
        PFGrepTool(repo_root, [repo_root]),
        PFGlobTool(repo_root, [repo_root]),
        PFWebFetchTool(REFERENCE_HOSTS),
    ]


# --------------------------------------------------------------------------- 2. architect_crew


def design_validator_tools(repo_root: Path) -> list[BaseTool]:
    """design_validator: inspects defense profiles, CIS rules, and available primitives (read-only)."""
    return [
        PFListPrimitivesTool(repo_root),
        PFGetPrimitiveSchemaTool(repo_root),
        PFFileReadTool(repo_root, [repo_root]),
        PFGrepTool(repo_root, [repo_root]),
        PFGlobTool(repo_root, [repo_root]),
    ]


def spec_creator_tools(repo_root: Path, lab_id: str) -> list[BaseTool]:
    """spec_creator: writes ONLY generated/<lab_id>/spec.{yml,json} (no static blocking gate, no shell)."""
    writable = [
        repo_root / f"generated/{lab_id}/spec.yml",
        repo_root / f"generated/{lab_id}/spec.json",
    ]
    return [
        PFListPrimitivesTool(repo_root),
        PFGetPrimitiveSchemaTool(repo_root),
        PFFileReadTool(repo_root, [repo_root]),
        PFFileWriteTool(repo_root, writable),
        PFFileEditTool(repo_root, writable),
        PFSpecSchemaCheckTool(repo_root),
    ]


def vuln_creator_tools(repo_root: Path, lab_id: str) -> list[BaseTool]:
    """vuln_creator: queries catalog/primitives/ and writes primitive vulnerability recipes into generated/<lab_id>/spec.*."""
    writable = [
        repo_root / f"generated/{lab_id}/spec.yml",
        repo_root / f"generated/{lab_id}/spec.json",
    ]
    return [
        PFListPrimitivesTool(repo_root),
        PFGetPrimitiveSchemaTool(repo_root),
        PFFileReadTool(repo_root, [repo_root]),
        PFFileWriteTool(repo_root, writable),
        PFFileEditTool(repo_root, writable),
        PFSpecSchemaCheckTool(repo_root),
    ]


# --------------------------------------------------------------------------- 3. validation_crew


def lab_monitor_tools(
    repo_root: Path,
    spec_rel: str,
    *,
    environ: Mapping[str, str] | None = None,
    approval_gate: ApprovalGate | None = None,
    deploy_preapproved: bool = False,
    emitter: EventEmitter | None = None,
    event_loop: asyncio.AbstractEventLoop | None = None,
) -> list[BaseTool]:
    """lab_monitor: executes initial deploy behind fail-closed ApprovalGate and diagnoses logs/errors."""
    approval_subs = (
        FORGE_INFRA_SUBCOMMANDS - {"deploy"} if deploy_preapproved else FORGE_INFRA_SUBCOMMANDS
    )
    return attach_tool_telemetry(
        [
            PFForgeTool(
                repo_root,
                allowed_subcommands=["generate", "deploy", "state"],
                approval_subcommands=approval_subs,
                spec_lock=spec_rel,
                forbidden_flags=["--skip-guardrail"],
                allow_cloud_credentials=True,
                environ=environ,
                approval_gate=approval_gate,
                emitter=emitter,
                event_loop=event_loop,
                agent_name="lab_monitor",
            ),
            PFBashTool(
                repo_root,
                deny_patterns=DEPLOY_BASH_DENY,
                approve_unless_readonly=READONLY_BASH,
                allow_cloud_credentials=True,
                environ=environ,
                approval_gate=approval_gate,
                emitter=emitter,
                event_loop=event_loop,
                agent_name="lab_monitor",
            ),
            PFFileReadTool(repo_root, [repo_root]),
            PFGrepTool(repo_root, [repo_root]),
            PFGlobTool(repo_root, [repo_root]),
        ],
        emitter,
        event_loop,
        agent_name="lab_monitor",
    )


def lab_validator_tools(
    repo_root: Path,
    *,
    probe_runner: ProbeRunner | None = None,
    emitter: EventEmitter | None = None,
    event_loop: asyncio.AbstractEventLoop | None = None,
) -> list[BaseTool]:
    """lab_validator: 3-level deterministic probe executor + non-mutating bash (no cloud creds)."""
    return attach_tool_telemetry(
        [
            PFValidationProbeTool(repo_root, probe_runner=probe_runner),
            PFBashTool(
                repo_root,
                deny_patterns=VALIDATOR_BASH_DENY,
                emitter=emitter,
                event_loop=event_loop,
                agent_name="lab_validator",
            ),
            PFFileReadTool(repo_root, [repo_root]),
            PFGrepTool(repo_root, [repo_root]),
            PFGlobTool(repo_root, [repo_root]),
        ],
        emitter,
        event_loop,
        agent_name="lab_validator",
    )


# --------------------------------------------------------------------------- 4. deploy_crew


def lab_manager_tools(repo_root: Path) -> list[BaseTool]:
    """lab_manager: Desired vs Actual diff + primitives inspection + read-only (NEVER executes changes)."""
    return [
        PFStateDiffTool(repo_root),
        PFListPrimitivesTool(repo_root),
        PFGetPrimitiveSchemaTool(repo_root),
        PFSpecValidateTool(repo_root),
        PFFileReadTool(repo_root, [repo_root]),
        PFGrepTool(repo_root, [repo_root]),
        PFGlobTool(repo_root, [repo_root]),
    ]


def deploy_operator_tools(
    repo_root: Path,
    spec_rel: str,
    *,
    mode: str = "deploy",
    environ: Mapping[str, str] | None = None,
    approval_gate: ApprovalGate | None = None,
    emitter: EventEmitter | None = None,
    event_loop: asyncio.AbstractEventLoop | None = None,
) -> list[BaseTool]:
    """deploy_operator: executes approved plans behind fail-closed ApprovalGate + primitive hot-change compiler."""
    allowed = ["teardown"] if mode == "teardown" else ["check", "generate", "guardrail", "deploy", "reset", "state"]
    required = {"teardown": ["--force"]} if mode == "teardown" else None
    return attach_tool_telemetry(
        [
            PFForgeTool(
                repo_root,
                allowed_subcommands=allowed,
                spec_lock=spec_rel,
                required_flags=required,
                forbidden_flags=["--skip-guardrail"],
                allow_cloud_credentials=True,
                environ=environ,
                approval_gate=approval_gate,
                emitter=emitter,
                event_loop=event_loop,
                agent_name="deploy_operator",
            ),
            PFHotChangeTool(
                repo_root,
                spec_lock=spec_rel,
                approval_gate=approval_gate,
                emitter=emitter,
                event_loop=event_loop,
            ),
            PFBashTool(
                repo_root,
                deny_patterns=DEPLOY_BASH_DENY,
                approve_unless_readonly=READONLY_BASH,
                allow_cloud_credentials=True,
                environ=environ,
                approval_gate=approval_gate,
                emitter=emitter,
                event_loop=event_loop,
                agent_name="deploy_operator",
            ),
            PFFileReadTool(repo_root, [repo_root]),
            PFGrepTool(repo_root, [repo_root]),
            PFGlobTool(repo_root, [repo_root]),
        ],
        emitter,
        event_loop,
        agent_name="deploy_operator",
    )


# --------------------------------------------------------------------------- 5. report_writer


def report_writer_tools(repo_root: Path, lab_id: str | None = None) -> list[BaseTool]:
    """report_writer: read-only over evidence/artifacts + optional write inside generated/<lab>/reports/."""
    tools: list[BaseTool] = [
        PFFileReadTool(repo_root, [repo_root]),
        PFGlobTool(repo_root, [repo_root]),
    ]
    if lab_id:
        reports_dir = repo_root / "generated" / lab_id / "reports"
        tools.append(PFFileWriteTool(repo_root, [reports_dir]))
    return tools
