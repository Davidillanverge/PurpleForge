"""LLM providers: one ``ProviderConfig`` row (configured in the UI) → one CrewAI LLM.

Every provider follows the same pattern; only the transport differs:

- API (anthropic, openai, gemini, ollama) → ``crewai.LLM("<kind>/<model>", api_key, base_url)``
- CLI (claude_code, copilot, antigravity) → ``CliLLM``: ``<bin> -p "<prompt>" [--model <model>]``

The same object serves agent runs and the UI "test" button. Tools stay in CrewAI
(text ReAct protocol for CLI LLMs), so approvals and lanes work identically.
"""

from __future__ import annotations

import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from crewai import LLM, BaseLLM

from db.crypto import SecretCipher
from db.models import AgentProviderMapping, ProviderConfig
from db.states import ProviderKind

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
        ["--tools", "", "--strict-mcp-config", "--system-prompt", _CLI_REACT_SYSTEM_PROMPT],
    ),  # pure LLM: no built-in/MCP tools and no default Claude Code workspace system prompt
    ProviderKind.COPILOT: ("copilot", ["-s"]),  # -s: print only the answer
    ProviderKind.ANTIGRAVITY: ("agy", []),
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
        out = proc.stdout.strip()
        if proc.returncode != 0 or not out:
            detail = (proc.stderr or proc.stdout).strip()[-500:]
            raise RuntimeError(f"{self.binary} -p exited {proc.returncode}: {detail or 'no output'}")
        for stop in self.stop or []:  # ReAct stop words ("\nObservation:")
            out = out.split(stop, 1)[0]
        return out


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
