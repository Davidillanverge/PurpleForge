"""Antigravity (Gemini CLI) provider — routes LLM calls through ``gemini -p``.

Uses the locally-installed Gemini CLI (codename "antigravity") in
non-interactive mode.  Auth is handled by the CLI itself (``gemini`` login
flow or ``GEMINI_API_KEY``).  Output format is a single JSON object with:
  ``session_id``, ``response`` (text), ``stats``, ``error`` (on failure).

Tool definitions are injected into the prompt text (the CLI has no
``--system-prompt`` flag — context comes from GEMINI.md which we don't use).
"""

from __future__ import annotations

import asyncio
import json
import os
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

DEFAULT_MODEL = "gemini-2.5-pro"
DEFAULT_TIMEOUT = 300.0


class AntigravityProvider:
    """LLM provider that delegates to the Gemini CLI (antigravity) in pipe mode.

    No API key is needed in the PurpleForge config — the CLI handles auth
    through its own login flow or ``GEMINI_API_KEY`` / ``GOOGLE_API_KEY``.
    """

    def __init__(
        self,
        *,
        model: str = DEFAULT_MODEL,
        timeout: float = DEFAULT_TIMEOUT,
        gemini_bin: str | None = None,
        extra_flags: list[str] | None = None,
        name: str = "antigravity",
    ) -> None:
        self.name = name
        self.model = model
        self._timeout = timeout
        self._gemini_bin = gemini_bin or shutil.which("gemini") or "gemini"
        self._extra_flags = list(extra_flags or [])
        if not shutil.which(self._gemini_bin):
            raise ProviderConfigError(
                f"gemini CLI not found at {self._gemini_bin!r}; install Gemini CLI first",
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

        cmd = [
            self._gemini_bin,
            "-p", prompt_text,
            "-o", "json",
            "-m", self.model,
            "--sandbox", "false",
            "--approval-mode", "plan",
            "--skip-trust",
        ]
        cmd.extend(self._extra_flags)

        env = {**os.environ, "GEMINI_CLI_TRUST_WORKSPACE": "true"}

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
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
                f"gemini -p timed out after {self._timeout}s", provider=self.name
            )
        except FileNotFoundError:
            raise ProviderConfigError(
                f"gemini binary not found: {self._gemini_bin}", provider=self.name
            )
        except OSError as exc:
            raise TransientProviderError(
                f"failed to exec gemini: {exc}", provider=self.name
            ) from exc

        raw_out = stdout.decode(errors="replace")

        # gemini -o json writes the JSON object to stdout, but stderr may have
        # warnings/errors too.  Try to find the JSON object in stdout.
        data: dict | None = None
        # stdout may have non-JSON preamble (Ripgrep warnings, etc.); find the JSON block
        for start in (raw_out.find("{"),):
            if start < 0:
                break
            try:
                data = json.loads(raw_out[start:])
                break
            except json.JSONDecodeError:
                pass

        if data is None:
            if proc.returncode != 0:
                err_text = stderr.decode(errors="replace").strip()[:500]
                if "auth" in err_text.lower() or "api key" in err_text.lower():
                    raise ProviderConfigError(
                        f"gemini CLI auth error: {err_text}", provider=self.name
                    )
                raise TransientProviderError(
                    f"gemini -p exited {proc.returncode}: {err_text}", provider=self.name
                )
            raise TransientProviderError(
                f"gemini -p returned no JSON: {raw_out[:300]}", provider=self.name
            )

        # Check for error in response
        if "error" in data and "response" not in data:
            err_obj = data["error"]
            err_msg = err_obj.get("message", "") if isinstance(err_obj, dict) else str(err_obj)
            code = err_obj.get("code", 0) if isinstance(err_obj, dict) else 0
            if code == 401 or "auth" in str(err_msg).lower() or "api key" in str(err_msg).lower():
                raise ProviderConfigError(f"gemini CLI: {err_msg[:300]}", provider=self.name)
            raise TransientProviderError(f"gemini CLI error: {err_msg[:300]}", provider=self.name)

        content = data.get("response", "") or ""
        tool_names = {t.name for t in tools} if tools else set()
        tool_calls: list[ToolCall] = []
        if tool_names:
            tool_calls, content = parse_tool_calls(content, tool_names, id_prefix="gc")

        if tool_calls:
            stop_reason = StopReason.TOOL_USE
        else:
            stop_reason = StopReason.END_TURN

        # stats may contain token counts
        stats = data.get("stats", {}) or {}
        return LLMResponse(
            content=content,
            tool_calls=tool_calls,
            stop_reason=stop_reason,
            usage=Usage(
                input_tokens=int(stats.get("input_tokens", 0)),
                output_tokens=int(stats.get("output_tokens", 0)),
            ),
            model=self.model,
            provider=self.name,
        )

    async def aclose(self) -> None:
        pass
