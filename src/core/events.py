"""Shared agent event types and emitter — engine-agnostic (CrewAI, CLI brains, MCP, forge jobs).

Both async runtimes (FastAPI/AgentRunner/CLI brains) and sync worker threads
(CrewAI crews/tools running via ``asyncio.to_thread``) emit the exact same
``AgentEvent`` stream, so DB persistence, SSE live streaming, and deterministic
``core.outcomes`` work uniformly across every execution mode.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import threading
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from llm.provider import Message, Usage

log = logging.getLogger(__name__)


class RunStatus(str, Enum):
    COMPLETED = "completed"
    BUDGET_EXCEEDED = "budget_exceeded"
    REFUSED = "refused"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AgentResult(BaseModel):
    run_id: str
    agent: str
    status: RunStatus
    output: str = ""
    error: str | None = None
    turns: int = 0
    usage: Usage = Field(default_factory=Usage)
    messages: list[Message] = Field(default_factory=list)


class EventType(str, Enum):
    RUN_STARTED = "run_started"
    ASSISTANT_MESSAGE = "assistant_message"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    #: a chunk of a long-running tool's live output (no-AI forge runs / deploy.sh etc.)
    TOOL_OUTPUT = "tool_output"
    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_RESOLVED = "approval_resolved"
    PROVIDER_FAILOVER = "provider_failover"
    BUDGET_EXCEEDED = "budget_exceeded"
    RUN_COMPLETED = "run_completed"
    RUN_FAILED = "run_failed"
    RUN_CANCELLED = "run_cancelled"


class AgentEvent(BaseModel):
    run_id: str
    agent: str
    seq: int
    type: EventType
    ts: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    data: dict[str, Any] = Field(default_factory=dict)


EventCallback = Callable[[AgentEvent], Awaitable[None] | None]


class RunCancelled(BaseException):
    """Raised inside a run's worker thread once the run is cancelled. A BaseException so the broad
    ``except Exception`` handlers in flows/tools don't swallow it and the thread unwinds at its next event."""


class EventEmitter:
    """Numbers events per run and shields the run from a failing listener (a
    dropped SSE client must never abort a deploy half-way)."""

    def __init__(self, run_id: str, agent: str, callback: EventCallback | None) -> None:
        self.run_id = run_id
        self.agent = agent
        self._callback = callback
        self._seq = 0
        self._lock = threading.Lock()
        self.history: list[AgentEvent] = []
        self.cancelled = threading.Event()

    def cancel(self) -> None:
        """Mark the run cancelled: its worker thread stops at the next emitted event (tool call, step, phase)."""
        self.cancelled.set()

    def _next_event(self, type_: EventType, data: dict[str, Any], *, agent: str | None = None) -> AgentEvent:
        with self._lock:
            self._seq += 1
            event = AgentEvent(
                run_id=self.run_id,
                agent=agent or self.agent,
                seq=self._seq,
                type=type_,
                data=data,
            )
            self.history.append(event)
            return event

    async def emit(self, type_: EventType, *, agent: str | None = None, **data: Any) -> AgentEvent:
        event = self._next_event(type_, data, agent=agent)
        if self._callback is not None:
            try:
                result = self._callback(event)
                if inspect.isawaitable(result):
                    await result
            except Exception:  # noqa: BLE001 - listener bugs must not kill the run
                log.exception("agent event listener failed on %s #%d", type_.value, event.seq)
        return event

    def emit_sync(
        self,
        type_: EventType,
        *,
        loop: asyncio.AbstractEventLoop | None = None,
        agent: str | None = None,
        timeout: float = 10.0,
        **data: Any,
    ) -> AgentEvent:
        """Thread-safe sync emit for CrewAI tools running inside ``asyncio.to_thread``.

        If ``loop`` is provided (the parent FastAPI/runner event loop), async
        callbacks are scheduled onto it via ``run_coroutine_threadsafe`` and
        awaited up to ``timeout`` seconds so DB persistence happens in order.
        """
        if self.cancelled.is_set():
            raise RunCancelled(self.run_id)
        event = self._next_event(type_, data, agent=agent)
        if self._callback is None:
            return event
        try:
            result = self._callback(event)
            if inspect.isawaitable(result):
                if loop is not None and loop.is_running():
                    fut = asyncio.run_coroutine_threadsafe(result, loop)
                    fut.result(timeout=timeout)
                else:
                    asyncio.run(result)
        except Exception:  # noqa: BLE001 - listener bugs must not kill the run
            log.exception("sync agent event listener failed on %s #%d", type_.value, event.seq)
        return event
