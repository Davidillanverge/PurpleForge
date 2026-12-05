"""Central toolset factory for the redesigned CrewAI architecture.

Strict security lanes enforced by tool construction (never by prompt alone):
- lab-designer:     read-only repo access (no write, no shell, no cloud creds)
- ctf-designer:     read-only + allowlisted https web_fetch (no write, no shell, no cloud creds)
- spec-creator:     write confined ONLY to specs/<lab>.spec.* + spec_validate (no shell, no cloud creds)
- lab-validator:    validation_probe + VALIDATOR_BASH_DENY bash + read-only (no cloud creds, no infra mutations)
- lab-manager:      state_diff + spec_validate + read-only (NEVER executes changes, no shell, no cloud creds)
- deploy-operator:  ONLY agent with cloud creds; forge + compile_hot_change + READONLY_BASH-gated bash,
                    all infra/mutating operations behind fail-closed ApprovalGate + EventEmitter
- report-writer:    read-only over evidence/artifacts (no shell, no write outside optional report dir, no cloud creds)
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from pathlib import Path

from crewai.tools import BaseTool

from core.approvals import ApprovalGate
from core.events import EventEmitter
from crew.tools.bash_tool import PFBashTool
from crew.tools.engine_tools import (
    PFHotChangeTool,
    PFSpecValidateTool,
    PFStateDiffTool,
    PFValidationProbeTool,
)
from crew.tools.file_tools import PFFileEditTool, PFFileReadTool, PFFileWriteTool
from crew.tools.forge_tool import PFForgeTool
from crew.tools.search_tools import PFGlobTool, PFGrepTool
from crew.tools.web_fetch_tool import PFWebFetchTool
from forge.validation import ProbeRunner

REFERENCE_HOSTS = ("attack.mitre.org", "github.com", "raw.githubusercontent.com", "learn.microsoft.com")

READONLY_BASH = (
    r"^(ls|cat|head|tail|wc|stat|du|df|pwd|which|file|jq|grep)(\s|$)",
    r"^terraform(\s+-chdir=\S+)?\s+(show|output|state\s+(list|show)|validate|version|providers)(\s|$)",
    r"^az\s+account\s+show(\s|$)",
    r"^az\s+([a-z-]+\s+){1,3}(show|list)(\s|$)",
    r"^aws\s+[a-z0-9-]+\s+(describe|list|get)-[a-z0-9-]+(\s|$)",
    r"^wg\s+show(\s|$)",
    r"^ping\s+-c\s*\d+\s",
    r"^docker\s+(ps|logs|inspect)(\s|$)",
)

DEPLOY_BASH_DENY = (
    r"(^|[\s;&|(])(env|printenv|export|set)(\s|$)",
    r"\.env\b",
    r"\.aws/|\.azure/|\.kube/",
    r"credentials",
    r"get-access-token|secretsmanager|get-secret-value|ssm\s+get-parameter|keyvault\s+secret",
    r"--skip-guardrail",
    r"\bgit\s+(push|commit|reset|checkout|clean)\b",
)

VALIDATOR_BASH_DENY = (
    r"\bterraform\b",
    r"\bansible-playbook\b",
    r"(^|[\s;&|(])(az|aws|gcloud|pvesh|qm)\s",
    r"\bforge\s+(deploy|teardown|destroy|reset|stop|start|restart)\b",
    r"\b(deploy|teardown|rollback|reset|stop|start)\.sh\b",
    r"\bgit\s+(push|commit|reset|checkout|clean)\b",
)


def lab_designer_tools(repo_root: Path) -> list[BaseTool]:
    """lab-designer: read-only inspection of defense profiles, themes, and repo capabilities."""
    return [
        PFFileReadTool(repo_root, [repo_root]),
        PFGrepTool(repo_root, [repo_root]),
        PFGlobTool(repo_root, [repo_root]),
    ]


def ctf_designer_tools(repo_root: Path) -> list[BaseTool]:
    """ctf-designer: read-only + hardened https web_fetch (no mandatory vuln catalog)."""
    return [
        PFFileReadTool(repo_root, [repo_root]),
        PFGrepTool(repo_root, [repo_root]),
        PFGlobTool(repo_root, [repo_root]),
        PFWebFetchTool(REFERENCE_HOSTS),
    ]


def spec_creator_tools(repo_root: Path, lab_id: str) -> list[BaseTool]:
    """spec-creator: writes ONLY specs/<lab_id>.spec.{yml,json} and validates via SpecParser."""
    writable = [
        repo_root / f"specs/{lab_id}.spec.yml",
        repo_root / f"specs/{lab_id}.spec.json",
        repo_root / f"specs/{lab_id}.yml",
    ]
    return [
        PFFileReadTool(repo_root, [repo_root]),
        PFFileWriteTool(repo_root, writable),
        PFFileEditTool(repo_root, writable),
        PFSpecValidateTool(repo_root),
    ]


def lab_validator_tools(
    repo_root: Path,
    *,
    probe_runner: ProbeRunner | None = None,
    emitter: EventEmitter | None = None,
    event_loop: asyncio.AbstractEventLoop | None = None,
) -> list[BaseTool]:
    """lab-validator: 3-level deterministic probe executor + non-mutating bash (no cloud creds)."""
    return [
        PFValidationProbeTool(repo_root, probe_runner=probe_runner),
        PFBashTool(repo_root, deny_patterns=VALIDATOR_BASH_DENY, emitter=emitter, event_loop=event_loop),
        PFFileReadTool(repo_root, [repo_root]),
        PFGrepTool(repo_root, [repo_root]),
        PFGlobTool(repo_root, [repo_root]),
    ]


def lab_manager_tools(repo_root: Path) -> list[BaseTool]:
    """lab-manager: Desired vs Actual diff + spec validation + read-only (NEVER executes infra changes)."""
    return [
        PFStateDiffTool(repo_root),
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
    """deploy-operator: ONLY agent with cloud creds; every infra/non-readonly action is approval-gated."""
    allowed = ["teardown"] if mode == "teardown" else ["lab-spec", "generate", "guardrail", "deploy", "reset"]
    required = {"teardown": ["--force"]} if mode == "teardown" else None
    return [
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
        ),
        PFFileReadTool(repo_root, [repo_root]),
        PFGrepTool(repo_root, [repo_root]),
        PFGlobTool(repo_root, [repo_root]),
    ]


def report_writer_tools(repo_root: Path, lab_id: str | None = None) -> list[BaseTool]:
    """report-writer: read-only over evidence/artifacts + optional write inside generated/<lab>/reports/."""
    tools: list[BaseTool] = [
        PFFileReadTool(repo_root, [repo_root]),
        PFGlobTool(repo_root, [repo_root]),
    ]
    if lab_id:
        reports_dir = repo_root / "generated" / lab_id / "reports"
        tools.append(PFFileWriteTool(repo_root, [reports_dir]))
    return tools
