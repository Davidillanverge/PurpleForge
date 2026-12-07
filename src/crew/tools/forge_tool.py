"""Forge CLI tool for CrewAI agents — spec-locked, approval-gated (fail-closed), event-emitting."""

from __future__ import annotations

import asyncio
import os
import sys
import time
import uuid
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import yaml
from crewai.tools import BaseTool
from pydantic import BaseModel, Field, PrivateAttr

from core.approvals import ApprovalGate
from core.events import EventEmitter, EventType
from core.security import DEFAULT_MAX_OUTPUT_CHARS, forge_pythonpath, run_subprocess, scrub_env, truncate

FORGE_INFRA_SUBCOMMANDS = frozenset(
    {"deploy", "teardown", "destroy", "reset", "stop", "start", "restart"}
)
FORGE_READONLY_SUBCOMMANDS = frozenset(
    {"check", "generate", "guardrail", "validate", "state"}
)


class ForgeInput(BaseModel):
    subcommand: str = Field(description="forge subcommand, e.g. check, generate, guardrail, validate, state, deploy, teardown.")
    args: list[str] = Field(
        default_factory=list,
        description="Arguments after the subcommand, e.g. ['specs/lab.spec.yml'].",
    )
    timeout_seconds: int = Field(default=2700, ge=1, le=14_400)


class PFForgeTool(BaseTool):
    name: str = "forge"
    description: str = (
        "Run the PurpleForge deterministic CLI (forge <subcommand> <args...>). "
        "Infra-mutating subcommands require human approval."
    )
    args_schema: type[BaseModel] = ForgeInput

    _repo_root: Path = PrivateAttr()
    _allowed_subcommands: frozenset[str] = PrivateAttr()
    _approval_subcommands: frozenset[str] = PrivateAttr(default=FORGE_INFRA_SUBCOMMANDS)
    _spec_lock: str | None = PrivateAttr(default=None)
    _required_flags: dict[str, frozenset[str]] = PrivateAttr(default_factory=dict)
    _forbidden_flags: frozenset[str] = PrivateAttr(default_factory=frozenset)
    _env: dict[str, str] = PrivateAttr(default_factory=dict)
    _python: str = PrivateAttr(default=sys.executable)
    _max_output_chars: int = PrivateAttr(default=DEFAULT_MAX_OUTPUT_CHARS)
    _approval_gate: ApprovalGate | None = PrivateAttr(default=None)
    _emitter: EventEmitter | None = PrivateAttr(default=None)
    _event_loop: asyncio.AbstractEventLoop | None = PrivateAttr(default=None)
    _agent_name: str | None = PrivateAttr(default=None)

    def __init__(
        self,
        repo_root: Path,
        *,
        allowed_subcommands: Iterable[str],
        approval_subcommands: Iterable[str] = FORGE_INFRA_SUBCOMMANDS,
        spec_lock: str | None = None,
        required_flags: Mapping[str, Iterable[str]] | None = None,
        forbidden_flags: Iterable[str] = (),
        allow_cloud_credentials: bool = False,
        environ: Mapping[str, str] | None = None,
        python: str = sys.executable,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
        approval_gate: ApprovalGate | None = None,
        emitter: EventEmitter | None = None,
        event_loop: asyncio.AbstractEventLoop | None = None,
        agent_name: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._repo_root = Path(repo_root)
        self._allowed_subcommands = frozenset(allowed_subcommands)
        self._approval_subcommands = frozenset(approval_subcommands)
        self._spec_lock = spec_lock
        self._required_flags = {k: frozenset(v) for k, v in (required_flags or {}).items()}
        ff = frozenset(forbidden_flags)
        if spec_lock:
            ff = ff | {"--out-dir"}
        self._forbidden_flags = ff
        env = scrub_env(
            os.environ if environ is None else environ,
            allow_cloud=allow_cloud_credentials,
        )
        env["PYTHONPATH"] = forge_pythonpath(env)
        env["PYTHONUNBUFFERED"] = "1"
        self._env = env
        self._python = python
        self._max_output_chars = max_output_chars
        self._approval_gate = approval_gate
        self._emitter = emitter
        self._event_loop = event_loop
        self._agent_name = agent_name

    def _refusal(self, subcommand: str, args: list[str]) -> str | None:
        if subcommand not in self._allowed_subcommands:
            return (
                f"`forge {subcommand}` not allowed "
                f"(allowed: {', '.join(sorted(self._allowed_subcommands))})"
            )
        flags = {a.split("=", 1)[0] for a in args if a.startswith("--")}
        bad = sorted(flags & self._forbidden_flags)
        if bad:
            return f"flag(s) {', '.join(bad)} not allowed"
        missing = sorted(self._required_flags.get(subcommand, frozenset()) - flags)
        if missing:
            return f"`forge {subcommand}` must be called with {', '.join(missing)}"
        if self._spec_lock:
            positional = [a for a in args if not a.startswith("-")]
            target = (self._repo_root / positional[0]).resolve() if positional else None
            if target != (self._repo_root / self._spec_lock).resolve():
                got = positional[0] if positional else "no spec"
                return f"this agent may only act on `{self._spec_lock}` (got {got})"
        return None

    def _pinned_out_dir(self, subcommand: str | None = None) -> list[str]:
        if not self._spec_lock or subcommand == "check":
            return []
        spec = self._repo_root / self._spec_lock
        name = Path(self._spec_lock).stem.removesuffix(".spec")
        try:
            doc = yaml.safe_load(spec.read_text(encoding="utf-8")) or {}
            name = (doc.get("metadata") or {}).get("id") or name
        except (OSError, ValueError, AttributeError):
            pass
        return ["--out-dir", str(self._repo_root / "generated" / name)]

    def _needs_approval(self, subcommand: str, args: list[str]) -> str | None:
        if subcommand in self._approval_subcommands:
            return f"`forge {subcommand} {' '.join(args)}` acts on live infrastructure"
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
                content=truncate(content, 12_000 if is_error else 4_000),
                data=data,
                duration_ms=int((time.monotonic() - started) * 1000),
                **extra,
            )

    def _run(self, subcommand: str, args: list[str] | None = None, timeout_seconds: int = 2700) -> str:
        if subcommand in ("deploy", "teardown", "reset") and timeout_seconds < 2700:
            timeout_seconds = 2700
        args = args or []
        call_id = f"crew-{uuid.uuid4().hex[:12]}"
        started = time.monotonic()
        arguments = {"subcommand": subcommand, "args": args}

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

        refusal = self._refusal(subcommand, args)
        if refusal:
            msg = f"refused: {refusal}"
            self._emit_result(call_id, is_error=True, content=msg, data={"refused": True}, started=started)
            return msg

        approval_reason = self._needs_approval(subcommand, args)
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

        command = [self._python, "-m", "forge", subcommand, *args, *self._pinned_out_dir(subcommand)]

        def _emit_chunk(chunk: str) -> None:
            if self._emitter is not None:
                self._emitter.emit_sync(
                    EventType.TOOL_OUTPUT,
                    loop=self._event_loop,
                    id=call_id,
                    name=self.name,
                    content=chunk,
                )

        loop = asyncio.new_event_loop()
        try:
            result = loop.run_until_complete(
                run_subprocess(
                    command,
                    cwd=self._repo_root,
                    env=self._env,
                    timeout=timeout_seconds,
                    max_output_chars=self._max_output_chars,
                    on_chunk=_emit_chunk if self._emitter is not None else None,
                )
            )
        finally:
            loop.close()

        self._emit_result(
            call_id,
            is_error=result.is_error,
            content=result.content,
            data=result.data,
            started=started,
        )
        return result.content
