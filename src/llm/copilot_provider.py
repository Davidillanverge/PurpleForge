"""GitHub Copilot CLI provider — routes LLM calls through ``copilot -p``.

Uses the locally-installed Copilot CLI in non-interactive mode.  Auth is
handled by the CLI itself (``copilot login``).  Output format is JSONL: one
JSON object per line; the final assistant response lives in the event with
``type: "assistant.message"`` → ``data.content``.

Tool definitions are injected into the prompt text (the CLI has no
``--system-prompt`` flag — custom instructions come from AGENTS.md, which we
skip with ``--no-custom-instructions``).
"""

from __future__ import annotations

import asyncio
import json
import shutil

from llm._cli_common import build_system_prompt, format_conversation, parse_tool_calls
from llm.provider import (
    LLMResponse,
    Message,
    ProviderConfigError,
    Role,
    StopReason,
    ToolCall,
    ToolSpec,
    TransientProviderError,
    Usage,
)

DEFAULT_MODEL = "claude-sonnet-5.5"
DEFAULT_TIMEOUT = 300.0


def _parse_copilot_jsonl(raw: bytes) -> dict:
    """Walk the JSONL stream and return the final ``assistant.message`` event.

    Copilot ``--output-format json`` emits one JSON object per line:
      session.start, session.warning, user.message, model.call_start,
      assistant.message_delta (streamed), assistant.message (final), …

    We only need the last ``assistant.message``.
    """
    last_msg: dict | None = None
    last_error: dict | None = None

    for line in raw.split(b"\n"):
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        etype = event.get("type", "")
        if etype == "assistant.message":
            last_msg = event
        elif etype in ("session.error", "error"):
            last_error = event

    if last_msg is not None:
        return last_msg
    if last_error is not None:
        return last_error
    raise TransientProviderError(
        "copilot -p returned no assistant.message event", provider="copilot"
    )


class CopilotProvider:
    """LLM provider that delegates to the ``copilot`` CLI in pipe mode.

    No API key is needed — the CLI handles auth through ``copilot login``
    (GitHub account / Copilot subscription).
    """

    def __init__(
        self,
        *,
        model: str = DEFAULT_MODEL,
        timeout: float = DEFAULT_TIMEOUT,
        copilot_bin: str | None = None,
        extra_flags: list[str] | None = None,
        name: str = "copilot",
    ) -> None:
        self.name = name
        self.model = model
        self._timeout = timeout
        self._copilot_bin = copilot_bin or shutil.which("copilot") or "copilot"
        self._extra_flags = list(extra_flags or [])
        if not shutil.which(self._copilot_bin):
            raise ProviderConfigError(
                f"copilot CLI not found at {self._copilot_bin!r}; install GitHub Copilot CLI first",
                provider=name,
            )

    async def complete(
        self,
        messages: list[Message],
        *,
        system: str | None = None,
        tools: list[ToolSpec] | None = None,
        max_tokens: int = 4096,
        temperature: float | None = None,
    ) -> LLMResponse:
        full_system = build_system_prompt(system, tools)
        prompt_text = format_conversation(messages, Role=Role)
        if full_system:
            prompt_text = f"<system>\n{full_system}\n</system>\n\n{prompt_text}"

        # Deny Copilot's built-in tools so it uses our prompt-injected tool
        # definitions instead of trying to call its own search/bash/edit.
        _DENY_TOOLS = [
            "bash", "read_bash", "stop_bash", "list_bash",
            "view", "create", "edit", "grep", "glob",
            "web_fetch", "web_search", "semantic_code_search",
            "tool_search_tool", "task", "skill",
        ]
        cmd = [
            self._copilot_bin,
            "-p", prompt_text,
            "--output-format", "json",
            "--no-custom-instructions",
            "--model", self.model,
        ]
        for t in _DENY_TOOLS:
            cmd.extend(["--deny-tool", t])
        cmd.extend(self._extra_flags)

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(),
                timeout=self._timeout,
            )
        except asyncio.TimeoutError:
            try:
                proc.kill()  # type: ignore[union-attr]
            except ProcessLookupError:
                pass
            raise TransientProviderError(
                f"copilot -p timed out after {self._timeout}s", provider=self.name
            )
        except FileNotFoundError:
            raise ProviderConfigError(
                f"copilot binary not found: {self._copilot_bin}", provider=self.name
            )
        except OSError as exc:
            raise TransientProviderError(
                f"failed to exec copilot: {exc}", provider=self.name
            ) from exc

        if proc.returncode != 0 and not stdout.strip():
            err_text = stderr.decode(errors="replace").strip()[:500]
            if "auth" in err_text.lower() or "login" in err_text.lower():
                raise ProviderConfigError(
                    f"copilot CLI auth error: {err_text}", provider=self.name
                )
            raise TransientProviderError(
                f"copilot -p exited {proc.returncode}: {err_text}", provider=self.name
            )

        try:
            event = _parse_copilot_jsonl(stdout)
        except TransientProviderError:
            raw = stdout.decode(errors="replace")[:300]
            err = stderr.decode(errors="replace")[:200]
            raise TransientProviderError(
                f"copilot -p returned no message: stdout={raw} stderr={err}",
                provider=self.name,
            )

        data = event.get("data", {})
        etype = event.get("type", "")

        if etype in ("session.error", "error"):
            err_msg = data.get("message", "") or data.get("error", str(data))
            if "auth" in str(err_msg).lower() or "login" in str(err_msg).lower():
                raise ProviderConfigError(f"copilot CLI: {err_msg}", provider=self.name)
            raise TransientProviderError(f"copilot CLI error: {err_msg}", provider=self.name)

        content = data.get("content", "") or ""
        tool_names = {t.name for t in tools} if tools else set()
        tool_calls: list[ToolCall] = []
        if tool_names:
            tool_calls, content = parse_tool_calls(content, tool_names, id_prefix="cp")

        if tool_calls:
            stop_reason = StopReason.TOOL_USE
        else:
            stop_reason = StopReason.END_TURN

        return LLMResponse(
            content=content,
            tool_calls=tool_calls,
            stop_reason=stop_reason,
            usage=Usage(
                input_tokens=0,
                output_tokens=int(data.get("outputTokens", 0)),
            ),
            model=data.get("model", self.model),
            provider=self.name,
        )

    async def aclose(self) -> None:
        pass
