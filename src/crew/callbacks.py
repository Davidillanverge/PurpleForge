"""CrewAI step_callback / task_callback helpers that forward live progress to EventEmitter."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

from core.events import EventEmitter, EventType


def _truncate(text: str, limit: int = 400) -> str:
    s = " ".join(text.split())
    return s if len(s) <= limit else s[: limit - 1] + "…"


def make_step_callback(
    emitter: EventEmitter | None,
    event_loop: asyncio.AbstractEventLoop | None,
    *,
    phase: str,
) -> Callable[[Any], None] | None:
    """Return a CrewAI ``step_callback`` that streams each agent action/finish to the UI console."""
    if emitter is None:
        return None

    def _on_step(step: Any) -> None:
        try:
            tool = getattr(step, "tool", None)
            thought = getattr(step, "thought", None)
            output = getattr(step, "output", None)
            result = getattr(step, "result", None)
            if tool:
                tool_input = getattr(step, "tool_input", "")
                msg = f"↳ tool `{tool}`({_truncate(str(tool_input), 180)})"
                if result:
                    msg += f" → {_truncate(str(result), 180)}"
            elif output:
                msg = f"✓ step output: {_truncate(str(output), 300)}"
            elif thought:
                msg = f"… {_truncate(str(thought), 300)}"
            else:
                msg = _truncate(str(step), 300)
            if msg:
                emitter.emit_sync(
                    EventType.ASSISTANT_MESSAGE,
                    loop=event_loop,
                    content=msg,
                    phase=phase,
                    phase_status="running",
                )
        except Exception:  # noqa: BLE001 — telemetry must never crash a crew
            pass

    return _on_step


def make_task_callback(
    emitter: EventEmitter | None,
    event_loop: asyncio.AbstractEventLoop | None,
    *,
    phase: str,
) -> Callable[[Any], None] | None:
    """Return a CrewAI ``task_callback`` that streams task completion summaries to the UI console."""
    if emitter is None:
        return None

    def _on_task(task_output: Any) -> None:
        try:
            agent = getattr(task_output, "agent", None) or "agent"
            name = getattr(task_output, "name", None) or getattr(task_output, "description", "")
            raw = getattr(task_output, "raw", "") or ""
            summary = _truncate(str(name), 100)
            excerpt = _truncate(str(raw), 240)
            msg = f"✔ tarea completada ({agent}): {summary}"
            if excerpt:
                msg += f"\n{excerpt}"
            emitter.emit_sync(
                EventType.ASSISTANT_MESSAGE,
                loop=event_loop,
                content=msg,
                phase=phase,
                phase_status="running",
            )
        except Exception:  # noqa: BLE001 — telemetry must never crash a crew
            pass

    return _on_task
