"""Bash tool for CrewAI agents — deny patterns, READONLY_BASH approval-by-default (fail-closed), and event emission."""

from __future__ import annotations

import asyncio
import os
import re
import time
import uuid
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from crewai.tools import BaseTool
from pydantic import BaseModel, Field, PrivateAttr

from core.approvals import ApprovalGate
from core.events import EventEmitter, EventType
from core.security import DEFAULT_MAX_OUTPUT_CHARS, run_subprocess, scrub_env, truncate

_SHELL_CHAINING = re.compile(r"[;&|`<>\n]|\$\(|\$\{")


class BashInput(BaseModel):
    command: str = Field(description="Shell command to run from the repository root.")
    timeout_seconds: int = Field(
        default=300,
        ge=1,
        le=3600,
        description="Kill the command after this many seconds.",
    )


class PFBashTool(BaseTool):
    name: str = "bash"
    description: str = (
        "Run a shell command (bash -c) from the repository root. "
        "No TTY, no stdin. Returns exit code and combined stdout/stderr."
    )
    args_schema: type[BaseModel] = BashInput

    _cwd: Path = PrivateAttr()
    _deny_patterns: list[re.Pattern[str]] = PrivateAttr(default_factory=list)
    _approve_unless_readonly: list[re.Pattern[str]] | None = PrivateAttr(default=None)
    _env: dict[str, str] = PrivateAttr(default_factory=dict)
    _max_output_chars: int = PrivateAttr(default=DEFAULT_MAX_OUTPUT_CHARS)
    _approval_gate: ApprovalGate | None = PrivateAttr(default=None)
    _emitter: EventEmitter | None = PrivateAttr(default=None)
    _event_loop: asyncio.AbstractEventLoop | None = PrivateAttr(default=None)
    _agent_name: str | None = PrivateAttr(default=None)

    def __init__(
        self,
        cwd: Path,
        *,
        deny_patterns: Iterable[str] = (),
        approve_unless_readonly: Iterable[str] | None = None,
        allow_cloud_credentials: bool = False,
        environ: Mapping[str, str] | None = None,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
        approval_gate: ApprovalGate | None = None,
        emitter: EventEmitter | None = None,
        event_loop: asyncio.AbstractEventLoop | None = None,
        agent_name: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._cwd = Path(cwd)
        self._deny_patterns = [re.compile(p) for p in deny_patterns]
        self._approve_unless_readonly = (
            None if approve_unless_readonly is None else [re.compile(p) for p in approve_unless_readonly]
        )
        self._env = scrub_env(
            os.environ if environ is None else environ,
            allow_cloud=allow_cloud_credentials,
        )
        self._max_output_chars = max_output_chars
        self._approval_gate = approval_gate
        self._emitter = emitter
        self._event_loop = event_loop
        self._agent_name = agent_name

    def _is_denied(self, command: str) -> str | None:
        for pat in self._deny_patterns:
            if pat.search(command):
                return f"refused: command matches deny rule /{pat.pattern}/"
        return None

    def _needs_approval(self, command: str) -> str | None:
        if self._approve_unless_readonly is None:
            return None
        cmd = command.strip()
        simple = not _SHELL_CHAINING.search(cmd)
        if not (simple and any(p.match(cmd) for p in self._approve_unless_readonly)):
            return "this agent holds cloud credentials: non-readonly shell command requires human approval"
        return None

    def _emit_result(
        self, call_id: str, *, is_error: bool, content: str, data: dict[str, Any], started: float
    ) -> None:
        if self._emitter is not None:
            extra = {"crew_agent": self._agent_name} if self._agent_name else {}
            self._emitter.emit_sync(
                EventType.TOOL_RESULT,
                loop=self._event_loop,
                id=call_id,
                name=self.name,
                is_error=is_error,
                content=truncate(content, 4_000),
                data=data,
                duration_ms=int((time.monotonic() - started) * 1000),
                **extra,
            )

    def _run(self, command: str, timeout_seconds: int = 300) -> str:
        call_id = f"crew-{uuid.uuid4().hex[:12]}"
        started = time.monotonic()
        arguments = {"command": command, "timeout_seconds": timeout_seconds}

        if self._emitter is not None:
            extra = {"crew_agent": self._agent_name} if self._agent_name else {}
            self._emitter.emit_sync(
                EventType.TOOL_CALL,
                loop=self._event_loop,
                id=call_id,
                name=self.name,
                arguments=arguments,
                **extra,
            )

        denial = self._is_denied(command)
        if denial:
            self._emit_result(call_id, is_error=True, content=denial, data={"refused": True}, started=started)
            return denial

        approval_reason = self._needs_approval(command)
        if approval_reason is not None:
            if self._approval_gate is None:
                msg = f"denied: {approval_reason} (no approval gate configured — fail closed)"
                self._emit_result(call_id, is_error=True, content=msg, data={"denied": True}, started=started)
                return msg
            decision = self._approval_gate.request_sync(
                call_id=call_id,
                tool_name=self.name,
                arguments=arguments,
                reason=approval_reason,
            )
            if not decision.approved:
                msg = f"denied by human approval gate: {decision.comment or 'not approved'}"
                self._emit_result(call_id, is_error=True, content=msg, data={"denied": True}, started=started)
                return msg

        loop = asyncio.new_event_loop()
        try:
            result = loop.run_until_complete(
                run_subprocess(
                    ["/bin/bash", "-c", command],
                    cwd=self._cwd,
                    env=self._env,
                    timeout=timeout_seconds,
                    max_output_chars=self._max_output_chars,
                )
            )
        finally:
            loop.close()

        self._emit_result(
            call_id, is_error=result.is_error, content=result.content, data=result.data, started=started
        )
        return result.content
