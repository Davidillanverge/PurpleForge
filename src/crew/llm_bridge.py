"""LLM providers: one ``ProviderConfig`` row (configured in the UI) → one CrewAI LLM.

Every provider follows the same pattern; only the transport differs:

- API (anthropic, openai, gemini, ollama) → ``crewai.LLM("<kind>/<model>", api_key, base_url)``
- CLI (claude_code, copilot, antigravity) → ``CliLLM``: ``<bin> -p "<prompt>" [--model <model>]``

The same object serves agent runs and the UI "test" button. Tools stay in CrewAI
(text ReAct protocol for CLI LLMs), so approvals and lanes work identically.
"""

from __future__ import annotations

import json
import logging
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from crewai import LLM, BaseLLM

from db.crypto import SecretCipher
from db.models import AgentProviderMapping, ProviderConfig
from db.states import ProviderKind
from llm.provider import Usage

log = logging.getLogger(__name__)

_CLI_REACT_SYSTEM_PROMPT = (
    "You are a stateless LLM backend for CrewAI. Follow the user prompt's exact ReAct format "
    "(Thought / Action / Action Input / Final Answer) using the tools declared in the prompt; "
    "CrewAI executes those tools externally in the real project workspace and returns Observation text. "
    "Never claim tools, credentials, tunnels, or files are missing because of your local shell or /tmp cwd."
)

#: CLI providers: default binary + fixed extra args (the prompt always goes after ``-p``).
#: In the UI, ``base_url`` overrides the binary path.
CLI_COMMANDS: dict[ProviderKind, tuple[str, list[str]]] = {
    ProviderKind.CLAUDE_CODE: (
        "claude",
        ["--tools", "", "--strict-mcp-config", "--output-format", "json", "--system-prompt", _CLI_REACT_SYSTEM_PROMPT],
    ),  # pure LLM: no built-in/MCP tools and no default Claude Code workspace system prompt
    ProviderKind.COPILOT: ("copilot", ["-s", "--output-format", "json"]),
    ProviderKind.ANTIGRAVITY: ("agy", ["--output-format", "json"]),
}
DEFAULT_TIMEOUT = 600.0
DEFAULT_LLM_PARAMS: dict[str, Any] = {"temperature": 0.2, "max_tokens": 8192}
_LLM_OPTION_KEYS = frozenset({"temperature", "max_tokens", "max_retries", "top_p", "reasoning_effort", "seed"})
#: model ids that already carry a LiteLLM/CrewAI route are kept as-is (e.g. "openrouter/...")
_ROUTED = ("openai/", "anthropic/", "gemini/", "ollama/", "ollama_chat/", "openrouter/", "azure/", "bedrock/")


class TenantLLMConfigError(RuntimeError):
    """No enabled/usable LLM provider could be resolved for this tenant."""


class CliLLM(BaseLLM):
    """A CLI used as a plain text LLM: ``<binary> -p <prompt> [--model m] <extra_args>``."""

    binary: str
    extra_args: list[str] = []
    timeout: float = DEFAULT_TIMEOUT

    def supports_function_calling(self) -> bool:
        return False

    def call(self, messages: Any, *args: Any, **kwargs: Any) -> str:  # type: ignore[override]
        cmd = [self.binary, "-p", flatten_messages(messages)]
        if self.model and self.model != "default":
            cmd += ["--model", self.model]
        cmd += self.extra_args
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                stdin=subprocess.DEVNULL,
                cwd=tempfile.gettempdir(),  # never let the CLI pick up this repo as its workspace
            )
        except FileNotFoundError as exc:
            raise RuntimeError(f"{self.binary!r} not found: install it or set its path in the provider") from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"{self.binary} -p timed out after {self.timeout:.0f}s") from exc
        reply = parse_cli_output(proc.stdout, prompt=cmd[2])
        if reply.usage:
            self._track_token_usage_internal(reply.usage)
        else:
            log.warning("%s reported no token usage: this call is not counted", self.binary)
        out = reply.text
        if proc.returncode != 0 or reply.error or not out:
            detail = (reply.error or proc.stderr or proc.stdout).strip()[-500:]
            raise RuntimeError(f"{self.binary} -p exited {proc.returncode}: {detail or 'no output'}")
        for stop in self.stop or []:  # ReAct stop words ("\nObservation:")
            out = out.split(stop, 1)[0]
        return out


@dataclass
class CliReply:
    text: str = ""
    usage: dict[str, Any] | None = None
    error: str = ""


def parse_cli_output(stdout: str, *, prompt: str = "") -> CliReply:
    """Answer + token usage from a CLI's JSON output; anything else is taken as the plain-text answer."""
    raw = stdout.strip()
    try:
        doc = json.loads(raw)
    except ValueError:
        doc = None
    if isinstance(doc, dict) and isinstance(doc.get("usage"), dict) and doc.get("type") in (None, "result"):
        text = str(doc.get("result") or doc.get("response") or "").strip()  # claude | agy
        failed = bool(doc.get("is_error")) or doc.get("status", "SUCCESS") != "SUCCESS"
        error = (text or str(doc.get("error") or doc.get("subtype") or doc.get("status"))) if failed else ""
        return CliReply(text=text, usage=doc["usage"], error=error)
    return _parse_copilot_jsonl(raw, prompt) or CliReply(text=raw)


def _parse_copilot_jsonl(raw: str, prompt: str) -> CliReply | None:
    events = []
    for line in raw.splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if isinstance(ev, dict) and isinstance(ev.get("data"), dict):
            events.append((ev.get("type"), ev["data"]))
    if not events:
        return None
    messages = [d for t, d in events if t == "assistant.message"]
    calls = [d for t, d in events if t == "assistant.usage"]
    usage = None
    if calls:
        usage = {
            "input_tokens": sum(int(d.get("inputTokens") or 0) for d in calls),
            "output_tokens": sum(int(d.get("outputTokens") or 0) for d in calls),
        }
    elif messages:
        # without assistant.usage only the output is reported: estimate the input at ~4 chars per token
        usage = {
            "input_tokens": len(prompt) // 4,
            "output_tokens": sum(int(d.get("outputTokens") or 0) for d in messages),
        }
    return CliReply(
        text=next((str(d["content"]).strip() for d in reversed(messages) if d.get("content")), ""),
        usage=usage,
        error=next((str(d.get("message")) for t, d in reversed(events) if t == "session.error"), ""),
    )


def flatten_messages(messages: str | list[dict[str, Any]]) -> str:
    """Chat messages → one prompt for a single ``-p`` call."""
    if isinstance(messages, str):
        return messages
    if len(messages) == 1:
        return str(messages[0].get("content", ""))
    return "\n\n".join(f"[{m.get('role', 'user')}]\n{m.get('content', '')}" for m in messages)


def build_llm(cfg: ProviderConfig, *, cipher: SecretCipher | None = None, model: str | None = None) -> BaseLLM:
    """One provider row → its LLM. ``model`` overrides ``cfg.model`` (per-agent mapping)."""
    model = (model or cfg.model or "").strip()
    timeout = cfg.timeout_seconds or DEFAULT_TIMEOUT

    if cfg.kind in CLI_COMMANDS:
        binary, extra = CLI_COMMANDS[cfg.kind]
        return CliLLM(model=model or "default", binary=cfg.base_url or binary, extra_args=extra, timeout=timeout)

    if not model:
        raise TenantLLMConfigError(f"provider {cfg.name!r} has no model")
    kwargs: dict[str, Any] = {
        "model": model if model.lower().startswith(_ROUTED) else f"{cfg.kind.value}/{model}",
        "timeout": timeout,
    }
    if cfg.api_key_encrypted:
        if cipher is None:
            raise TenantLLMConfigError(f"provider {cfg.name!r} has a stored key but PF_SECRET_KEY is not set")
        kwargs["api_key"] = cipher.decrypt(cfg.api_key_encrypted)
    if cfg.base_url:
        kwargs["base_url"] = cfg.base_url
    if cfg.context_window:
        kwargs["context_window_size"] = cfg.context_window
    # Defaults tuned for open/free models (OpenRouter, NIM, Ollama): deterministic output, enough room for
    # reasoning + a full spec, and provider-side retries on 429/5xx. Per-provider ``options`` override them.
    kwargs.update(DEFAULT_LLM_PARAMS)
    if cfg.kind is ProviderKind.OPENAI:  # native OpenAI SDK client (OpenRouter/NIM/compatible); not every SDK takes it
        kwargs["max_retries"] = 3
    kwargs.update({k: v for k, v in (cfg.options or {}).items() if k in _LLM_OPTION_KEYS})
    return LLM(**kwargs)


@dataclass
class RunLLMs:
    """What a run needs: the default LLM (first enabled provider) + per-agent overrides."""

    llm: BaseLLM | None = None
    provider: str | None = None
    model: str | None = None
    per_agent: dict[str, BaseLLM] = field(default_factory=dict)

    def usage(self) -> tuple[int, Usage]:
        """(LLM calls, tokens) so far. The LLMs are built for one run, so their lifetime counters are the run's."""
        unique = {id(x): x for x in (self.llm, *self.per_agent.values()) if x is not None}
        totals = [x.get_token_usage_summary() for x in unique.values()]
        return sum(t.successful_requests for t in totals), Usage(
            input_tokens=sum(t.prompt_tokens for t in totals),
            output_tokens=sum(t.completion_tokens for t in totals),
        )


def resolve_run_llms(
    configs: Sequence[ProviderConfig],
    mappings: Sequence[AgentProviderMapping] = (),
    *,
    cipher: SecretCipher | None = None,
) -> RunLLMs:
    enabled = sorted((c for c in configs if c.enabled), key=lambda c: (c.priority, c.name))
    out = RunLLMs()
    if enabled:
        first = enabled[0]
        out.llm, out.provider, out.model = build_llm(first, cipher=cipher), first.name, first.model
    by_name = {c.name: c for c in enabled}
    for m in mappings:
        if m.provider_name in by_name:
            out.per_agent[m.agent_name] = build_llm(by_name[m.provider_name], cipher=cipher, model=m.model)
    return out
