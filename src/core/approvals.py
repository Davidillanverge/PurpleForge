"""Shared human approval gate contracts (fail-closed) for async and sync runtimes.

Any infrastructure-mutating or destructive operation MUST pass through an
``ApprovalGate`` before executing. If no approver is configured, the gate
denies by default (fail closed).
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

from pydantic import BaseModel

from core.events import EventEmitter, EventType
from llm.provider import ToolCall


class ApprovalRequest(BaseModel):
    run_id: str
    agent: str
    tool_call: ToolCall
    reason: str


class ApprovalDecision(BaseModel):
    approved: bool
    by: str | None = None
    comment: str | None = None


Approver = Callable[[ApprovalRequest], Awaitable[ApprovalDecision]]
SyncApprover = Callable[[ApprovalRequest], ApprovalDecision]


class ApprovalGate:
    """Fail-closed approval gate usable from both async callers and sync CrewAI threads."""

    def __init__(
        self,
        *,
        run_id: str,
        agent: str,
        approver: Approver | SyncApprover | None = None,
        emitter: EventEmitter | None = None,
        loop: asyncio.AbstractEventLoop | None = None,
        timeout_seconds: float = 3600.0,
    ) -> None:
        self.run_id = run_id
        self.agent = agent
        self._approver = approver
        self._emitter = emitter
        self._loop = loop
        self._timeout = timeout_seconds

    def request_sync(
        self,
        *,
        call_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        reason: str,
        agent: str | None = None,
    ) -> ApprovalDecision:
        """Request human approval synchronously (safe inside CrewAI worker threads).

        Always fails closed when no approver is configured or if the approver raises.
        Emits ``APPROVAL_REQUESTED`` and ``APPROVAL_RESOLVED`` if an emitter is attached.
        """
        acting_agent = agent or self.agent
        tc = ToolCall(id=call_id, name=tool_name, arguments=arguments)
        req = ApprovalRequest(run_id=self.run_id, agent=acting_agent, tool_call=tc, reason=reason)
        if self._emitter is not None:
            self._emitter.emit_sync(
                EventType.APPROVAL_REQUESTED,
                loop=self._loop,
                agent=acting_agent,
                id=call_id,
                name=tool_name,
                arguments=arguments,
                reason=reason,
            )

        if self._approver is None:
            decision = ApprovalDecision(approved=False, by="system", comment="no approver configured (fail closed)")
        else:
            try:
                res = self._approver(req)
                if asyncio.iscoroutine(res) or isinstance(res, Awaitable):
                    if self._loop is not None and self._loop.is_running():
                        decision = asyncio.run_coroutine_threadsafe(res, self._loop).result(timeout=self._timeout)
                    else:
                        decision = asyncio.run(res)  # type: ignore[arg-type]
                else:
                    decision = res
            except Exception as exc:  # noqa: BLE001 - fail closed on approval error/timeout
                decision = ApprovalDecision(
                    approved=False,
                    by="system",
                    comment=f"approval failed ({type(exc).__name__}: {exc})",
                )

        if self._emitter is not None:
            self._emitter.emit_sync(
                EventType.APPROVAL_RESOLVED,
                loop=self._loop,
                agent=acting_agent,
                id=call_id,
                approved=decision.approved,
                by=decision.by,
                comment=decision.comment,
            )
        return decision
