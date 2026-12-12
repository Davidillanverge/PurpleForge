"""Per-tenant LLM bridge: translates PurpleForge DB ``ProviderConfig`` rows into ``crewai.LLM``.

Resolution order:
1. Explicit ``crewai.LLM`` or model string override (e.g. CLI or tests).
2. Enabled ``ProviderConfig`` rows for the tenant in PostgreSQL/SQLite (ordered
   by ``priority`` asc), decrypting API keys with ``SecretCipher``.
3. Fallback to ``llm.settings.LLMSettings`` (``.env`` / environment variables).

This ensures CrewAI agents always use the exact provider, model, base_url, and
API key configured per tenant in the PurpleForge UI/DB.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from crewai import LLM

from db.crypto import SecretCipher
from db.models import ProviderConfig
from db.states import ProviderKind
from llm.settings import LLMSettings


class TenantLLMConfigError(RuntimeError):
    """No enabled/usable LLM provider could be resolved for this tenant."""


@dataclass(frozen=True)
class ResolvedCrewLLM:
    provider: str
    model: str
    llm: LLM


_KNOWN_CREWAI_PREFIXES = (
    "openai/",
    "anthropic/",
    "claude/",
    "gemini/",
    "google/",
    "ollama/",
    "ollama_chat/",
    "openrouter/",
    "azure/",
    "azure_openai/",
    "bedrock/",
    "aws/",
    "deepseek/",
    "hosted_vllm/",
    "cerebras/",
    "dashscope/",
    "snowflake/",
    "deepinfra/",
)


def _crewai_model_id(kind: ProviderKind | str, model: str) -> str:
    k = kind.value if isinstance(kind, ProviderKind) else str(kind).lower()
    # Only keep model verbatim if it already carries a known CrewAI provider prefix;
    # org/model names (e.g. OpenRouter's "nvidia/nemotron-3-ultra-550b-a55b:free")
    # must still be prefixed with the configured provider kind ("openai/...").
    if model.lower().startswith(_KNOWN_CREWAI_PREFIXES):
        return model
    if k == "anthropic":
        return f"anthropic/{model}"
    if k == "openai":
        return f"openai/{model}"
    if k == "gemini":
        return f"gemini/{model}"
    if k == "ollama":
        return f"ollama/{model}"
    if k in ("claude_code", "copilot", "antigravity"):
        return f"anthropic/{model}"
    return f"{k}/{model}"


def build_crew_llm_from_config(
    cfg: ProviderConfig,
    *,
    cipher: SecretCipher | None = None,
    model_override: str | None = None,
) -> ResolvedCrewLLM:
    """Convert one ``ProviderConfig`` DB row into a ``crewai.LLM`` instance."""
    api_key: str | None = None
    if cfg.api_key_encrypted:
        if cipher is None:
            raise TenantLLMConfigError(f"provider '{cfg.name}' has an encrypted API key but no SecretCipher was given")
        api_key = cipher.decrypt(cfg.api_key_encrypted)

    effective_model = model_override.strip() if model_override and model_override.strip() else cfg.model
    model_id = _crewai_model_id(cfg.kind, effective_model)
    kwargs: dict[str, Any] = {"model": model_id}
    if api_key:
        kwargs["api_key"] = api_key
    if cfg.base_url:
        kwargs["base_url"] = cfg.base_url
    if cfg.timeout_seconds:
        kwargs["timeout"] = cfg.timeout_seconds
    if cfg.context_window:
        kwargs["context_window_size"] = cfg.context_window

    return ResolvedCrewLLM(provider=cfg.name, model=effective_model, llm=LLM(**kwargs))


def resolve_tenant_crew_llms(
    configs: Sequence[ProviderConfig],
    *,
    cipher: SecretCipher | None = None,
    env_fallback: LLMSettings | None = None,
) -> list[ResolvedCrewLLM]:
    """Return ordered list of usable ``ResolvedCrewLLM`` for a tenant (DB first, then .env fallback)."""
    enabled = sorted((c for c in configs if c.enabled), key=lambda c: (c.priority, c.name))
    out: list[ResolvedCrewLLM] = []
    _KEYLESS_KINDS = (ProviderKind.OLLAMA, ProviderKind.CLAUDE_CODE, ProviderKind.COPILOT, ProviderKind.ANTIGRAVITY)
    for cfg in enabled:
        # Skip cloud providers that require a key if none is stored (custom OpenAI-compatible base_url may be keyless)
        if cfg.kind in _KEYLESS_KINDS:
            pass  # CLI/local providers need no key
        elif cfg.kind in (ProviderKind.ANTHROPIC, ProviderKind.GEMINI) and not cfg.api_key_encrypted:
            continue
        elif cfg.kind is ProviderKind.OPENAI and not cfg.api_key_encrypted and not cfg.base_url:
            continue
        out.append(build_crew_llm_from_config(cfg, cipher=cipher))

    if out:
        return out

    # Fallback to .env / LLMSettings when tenant has no DB provider rows configured
    st = env_fallback or LLMSettings()
    for name in st.providers:
        if name == "anthropic" and st.anthropic_api_key:
            kwargs: dict[str, Any] = {
                "model": _crewai_model_id("anthropic", st.anthropic_model),
                "api_key": st.anthropic_api_key.get_secret_value(),
                "timeout": st.anthropic_timeout,
            }
            if st.anthropic_base_url:
                kwargs["base_url"] = st.anthropic_base_url
            out.append(ResolvedCrewLLM(provider="anthropic", model=st.anthropic_model, llm=LLM(**kwargs)))
        elif name == "openai" and st.openai_api_key:
            kwargs = {
                "model": _crewai_model_id("openai", st.openai_model),
                "api_key": st.openai_api_key.get_secret_value(),
                "timeout": st.openai_timeout,
            }
            if st.openai_base_url:
                kwargs["base_url"] = st.openai_base_url
            out.append(ResolvedCrewLLM(provider="openai", model=st.openai_model, llm=LLM(**kwargs)))
        elif name == "gemini" and st.gemini_api_key:
            kwargs = {
                "model": _crewai_model_id("gemini", st.gemini_model),
                "api_key": st.gemini_api_key.get_secret_value(),
                "timeout": st.gemini_timeout,
            }
            out.append(ResolvedCrewLLM(provider="gemini", model=st.gemini_model, llm=LLM(**kwargs)))
        elif name == "ollama":
            out.append(
                ResolvedCrewLLM(
                    provider="ollama",
                    model=st.ollama_model,
                    llm=LLM(
                        model=_crewai_model_id("ollama", st.ollama_model),
                        base_url=st.ollama_base_url,
                        timeout=st.ollama_timeout,
                    ),
                )
            )
        elif name == "claude_code":
            out.append(
                ResolvedCrewLLM(
                    provider="claude_code",
                    model=st.claude_code_model,
                    llm=LLM(model=_crewai_model_id("claude_code", st.claude_code_model), timeout=st.claude_code_timeout),
                )
            )
        elif name == "copilot":
            out.append(
                ResolvedCrewLLM(
                    provider="copilot",
                    model=st.copilot_model,
                    llm=LLM(model=_crewai_model_id("copilot", st.copilot_model), timeout=st.copilot_timeout),
                )
            )
        elif name == "antigravity":
            out.append(
                ResolvedCrewLLM(
                    provider="antigravity",
                    model=st.antigravity_model,
                    llm=LLM(model=_crewai_model_id("antigravity", st.antigravity_model), timeout=st.antigravity_timeout),
                )
            )
    if not out:
        raise TenantLLMConfigError(
            "no LLM provider configured for tenant (configure one in UI/DB providers or set PF_LLM_* / API keys in .env)"
        )
    return out


def primary_tenant_crew_llm(
    configs: Sequence[ProviderConfig],
    *,
    cipher: SecretCipher | None = None,
    env_fallback: LLMSettings | None = None,
) -> ResolvedCrewLLM:
    return resolve_tenant_crew_llms(configs, cipher=cipher, env_fallback=env_fallback)[0]
