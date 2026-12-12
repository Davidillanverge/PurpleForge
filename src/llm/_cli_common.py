"""Shared helpers for CLI-based LLM providers (Claude Code, Copilot, Gemini CLI).

All three CLIs work the same way from PurpleForge's perspective: pipe a prompt
into ``<binary> -p``, get text back, parse it for tool calls.  The
tool-calling contract is injected into the system/context prompt because none
of these CLIs expose the raw Messages-API tool-use round-trip.
"""

from __future__ import annotations

import json
import re
import uuid
from typing import Any

from llm.provider import ToolCall, ToolSpec

_TOOL_CALL_TAG = re.compile(
    r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.S
)
_FENCED = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.S)


TOOL_CALLING_INSTRUCTIONS = """\
## Tool use

You have access to these tools:

{tool_definitions}

When you need to call a tool, reply with ONLY a <tool_call> block — no prose before or after:

<tool_call>
{{"name": "tool_name", "arguments": {{"arg1": "value1"}}}}
</tool_call>

Call exactly ONE tool per response. Wait for the result before calling another.
If you do NOT need a tool, reply normally with text."""


def format_tools_for_prompt(tools: list[ToolSpec]) -> str:
    parts: list[str] = []
    for t in tools:
        schema_str = json.dumps(t.input_schema, indent=2)
        parts.append(f"### {t.name}\n{t.description}\nParameters: {schema_str}")
    return "\n\n".join(parts)


def build_system_prompt(system: str | None, tools: list[ToolSpec] | None) -> str:
    sections: list[str] = []
    if system:
        sections.append(system)
    if tools:
        tool_defs = format_tools_for_prompt(tools)
        sections.append(TOOL_CALLING_INSTRUCTIONS.format(tool_definitions=tool_defs))
    return "\n\n".join(sections)


def format_conversation(messages: "list[Any]", *, Role: "Any") -> str:
    """Serialize a multi-turn conversation into text for a single CLI call.

    ``messages`` and ``Role`` come from ``llm.provider`` but are passed in to
    avoid a circular import at module level.
    """
    if not messages:
        return ""
    if len(messages) == 1 and messages[0].role is Role.USER:
        return messages[0].content

    parts: list[str] = []
    for msg in messages:
        if msg.role is Role.USER:
            parts.append(f"[user]\n{msg.content}")
        elif msg.role is Role.ASSISTANT:
            text = msg.content
            if msg.tool_calls:
                for tc in msg.tool_calls:
                    text += f"\n<tool_call>\n{json.dumps({'name': tc.name, 'arguments': tc.arguments})}\n</tool_call>"
            parts.append(f"[assistant]\n{text}")
        elif msg.role is Role.TOOL:
            prefix = "ERROR: " if msg.is_error else ""
            parts.append(f"[tool_result name={msg.name}]\n{prefix}{msg.content}")

    parts.append(
        "\n[instruction]\nContinue the conversation as the assistant. "
        "If you need to call a tool, use the <tool_call> format described in your instructions."
    )
    return "\n\n".join(parts)


def parse_tool_calls(
    content: str, tool_names: set[str], *, id_prefix: str = "cli"
) -> tuple[list[ToolCall], str]:
    """Extract tool calls from response text.

    Returns ``(calls, remaining_text)``.  When calls are found the remaining
    text has the ``<tool_call>`` blocks stripped.
    """
    calls: list[ToolCall] = []
    remaining = content

    for m in _TOOL_CALL_TAG.finditer(content):
        try:
            parsed = json.loads(m.group(1))
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict) and parsed.get("name") in tool_names:
            args = parsed.get("arguments", parsed.get("parameters", {}))
            if not isinstance(args, dict):
                args = {}
            calls.append(ToolCall(
                id=f"{id_prefix}-{uuid.uuid4().hex[:12]}",
                name=parsed["name"],
                arguments=args,
            ))
            remaining = remaining.replace(m.group(0), "").strip()

    if calls:
        return calls, remaining

    # Fallback: bare JSON or fenced code block (whole message must be the call)
    text = content.strip()
    fence_m = _FENCED.match(text)
    if fence_m:
        text = fence_m.group(1).strip()
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return [], content
        if isinstance(parsed, dict) and parsed.get("name") in tool_names:
            args = parsed.get("arguments", parsed.get("parameters", {}))
            if not isinstance(args, dict):
                args = {}
            return [ToolCall(
                id=f"{id_prefix}-{uuid.uuid4().hex[:12]}",
                name=parsed["name"],
                arguments=args,
            )], ""

    return [], content
