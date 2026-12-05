"""CrewAI step_callback / task_callback helpers that forward rich live progress to EventEmitter."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Any

from core.events import EventEmitter, EventType


def _one_line(text: str, limit: int = 240) -> str:
    s = " ".join(text.split())
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _trim(text: str, limit: int = 3500) -> str:
    s = text.strip()
    return s if len(s) <= limit else s[: limit - 15] + "\n… (truncado)"


def _format_task_detail(task_output: Any) -> str:
    pyd = getattr(task_output, "pydantic", None)
    if pyd is not None:
        try:
            return _trim(json.dumps(pyd.model_dump(mode="json"), indent=2, ensure_ascii=False))
        except Exception:  # noqa: BLE001
            pass
    raw = getattr(task_output, "raw", "") or ""
    return _trim(str(raw))


def make_step_callback(
    emitter: EventEmitter | None,
    event_loop: asyncio.AbstractEventLoop | None,
    *,
    phase: str,
) -> Callable[[Any], None] | None:
    """Return a CrewAI ``step_callback`` that streams each agent thought, tool call, and result."""
    if emitter is None:
        return None

    def _on_step(step: Any) -> None:
        try:
            tool = getattr(step, "tool", None)
            thought = getattr(step, "thought", None)
            output = getattr(step, "output", None)
            result = getattr(step, "result", None)
            agent_role = getattr(step, "agent", None)
            crew_agent = _one_line(str(agent_role), 64) if agent_role else None

            if tool:
                tool_input = str(getattr(step, "tool_input", "") or "")
                header = f"↳ tool `{tool}`({_one_line(tool_input, 160)})"
                detail_parts: list[str] = []
                if thought:
                    detail_parts.append(f"Razonamiento:\n{_trim(str(thought), 1000)}")
                if tool_input:
                    detail_parts.append(f"Entrada ({tool}):\n{_trim(tool_input, 1000)}")
                if result:
                    detail_parts.append(f"Resultado:\n{_trim(str(result), 2000)}")
                emitter.emit_sync(
                    EventType.ASSISTANT_MESSAGE,
                    loop=event_loop,
                    content=header,
                    detail="\n\n".join(detail_parts) if detail_parts else None,
                    phase=phase,
                    phase_status="running",
                    crew_agent=crew_agent,
                    tool_name=str(tool),
                    step_kind="tool_call",
                )
            elif output:
                out_str = str(output)
                emitter.emit_sync(
                    EventType.ASSISTANT_MESSAGE,
                    loop=event_loop,
                    content=f"✓ resultado de paso: {_one_line(out_str, 220)}",
                    detail=_trim(out_str, 3000) if len(out_str) > 220 else None,
                    phase=phase,
                    phase_status="running",
                    crew_agent=crew_agent,
                    step_kind="step_output",
                )
            elif thought:
                th_str = str(thought)
                emitter.emit_sync(
                    EventType.ASSISTANT_MESSAGE,
                    loop=event_loop,
                    content=f"… {_one_line(th_str, 260)}",
                    detail=_trim(th_str, 2000) if len(th_str) > 260 else None,
                    phase=phase,
                    phase_status="running",
                    crew_agent=crew_agent,
                    step_kind="thought",
                )
            else:
                raw = str(step)
                if raw.strip():
                    emitter.emit_sync(
                        EventType.ASSISTANT_MESSAGE,
                        loop=event_loop,
                        content=_one_line(raw, 260),
                        detail=_trim(raw, 2500) if len(raw) > 260 else None,
                        phase=phase,
                        phase_status="running",
                        crew_agent=crew_agent,
                        step_kind="step",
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
    """Return a CrewAI ``task_callback`` that streams structured task completion results."""
    if emitter is None:
        return None

    def _on_task(task_output: Any) -> None:
        try:
            agent = _one_line(str(getattr(task_output, "agent", None) or "agent"), 80)
            name = _one_line(str(getattr(task_output, "name", None) or getattr(task_output, "description", "")), 100)
            detail = _format_task_detail(task_output)
            emitter.emit_sync(
                EventType.ASSISTANT_MESSAGE,
                loop=event_loop,
                content=f"✔ tarea completada: {name}",
                detail=detail or None,
                phase=phase,
                phase_status="running",
                crew_agent=agent,
                task_name=name,
                step_kind="task_done",
            )
        except Exception:  # noqa: BLE001 — telemetry must never crash a crew
            pass

    return _on_task
