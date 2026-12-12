"""Claude Code CLI provider — routes LLM calls through ``claude -p``.

Uses the locally-installed Claude Code binary in pipe mode so PurpleForge
agents can run on the user's existing Claude subscription with no API key.
Tool definitions are injected into the system prompt and the model is asked
to emit ``<tool_call>`` tags; the same ``text_tool_calls`` fallback from the
Ollama provider handles bare-JSON / fenced responses as well.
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

DEFAULT_MODEL = "sonnet"
DEFAULT_TIMEOUT = 300.0


class ClaudeCodeProvider:
    """LLM provider that delegates to the ``claude`` CLI in pipe mode.

    No API key is needed — the CLI handles authentication through the user's
    existing Claude Code login (OAuth, Max subscription, or API key configured
    in the CLI itself).
    """

    def __init__(
        self,
        *,
        model: str = DEFAULT_MODEL,
        timeout: float = DEFAULT_TIMEOUT,
        claude_bin: str | None = None,
        extra_flags: list[str] | None = None,
        name: str = "claude_code",
    ) -> None:
        self.name = name
        self.model = model
        self._timeout = timeout
        self._claude_bin = claude_bin or shutil.which("claude") or "claude"
        self._extra_flags = list(extra_flags or [])
        if not shutil.which(self._claude_bin):
            raise ProviderConfigError(
                f"claude CLI not found at {self._claude_bin!r}; install Claude Code first",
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

        cmd = [
            self._claude_bin,
            "-p",
            "--output-format", "json",
            "--no-session-persistence",
            "--tools", "",
            "--model", self.model,
        ]
        if full_system:
            cmd.extend(["--system-prompt", full_system])
        cmd.extend(["--max-budget-usd", "5"])
        cmd.extend(self._extra_flags)

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(prompt_text.encode()),
                timeout=self._timeout,
            )
        except asyncio.TimeoutError:
            try:
                proc.kill()  # type: ignore[union-attr]
            except ProcessLookupError:
                pass
            raise TransientProviderError(
                f"claude -p timed out after {self._timeout}s", provider=self.name
            )
        except FileNotFoundError:
            raise ProviderConfigError(
                f"claude binary not found: {self._claude_bin}", provider=self.name
            )
        except OSError as exc:
            raise TransientProviderError(
                f"failed to exec claude: {exc}", provider=self.name
            ) from exc

        if proc.returncode != 0 and not stdout.strip():
            err_text = stderr.decode(errors="replace").strip()[:500]
            if "not logged in" in err_text.lower() or "auth" in err_text.lower():
                raise ProviderConfigError(
                    f"claude CLI auth error: {err_text}", provider=self.name
                )
            raise TransientProviderError(
                f"claude -p exited {proc.returncode}: {err_text}", provider=self.name
            )

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            raw = stdout.decode(errors="replace")[:300]
            raise TransientProviderError(
                f"claude -p returned non-JSON: {raw}", provider=self.name
            )

        if data.get("is_error"):
            err_msg = data.get("result", "") or data.get("api_error", "")
            if "not logged in" in str(err_msg).lower():
                raise ProviderConfigError(f"claude CLI: {err_msg}", provider=self.name)
            raise TransientProviderError(f"claude CLI error: {err_msg}", provider=self.name)

        content = data.get("result", "") or ""
        tool_names = {t.name for t in tools} if tools else set()
        tool_calls: list[ToolCall] = []
        if tool_names:
            tool_calls, content = parse_tool_calls(content, tool_names, id_prefix="cc")

        if tool_calls:
            stop_reason = StopReason.TOOL_USE
        elif data.get("stop_reason") == "max_tokens":
            stop_reason = StopReason.MAX_TOKENS
        elif data.get("stop_reason") == "refusal":
            stop_reason = StopReason.REFUSAL
        else:
            stop_reason = StopReason.END_TURN

        usage_data = data.get("usage", {})
        return LLMResponse(
            content=content,
            tool_calls=tool_calls,
            stop_reason=stop_reason,
            usage=Usage(
                input_tokens=int(usage_data.get("input_tokens", 0)),
                output_tokens=int(usage_data.get("output_tokens", 0)),
            ),
            model=self.model,
            provider=self.name,
        )

    async def aclose(self) -> None:
        pass
