"""API configuration (pydantic-settings, ``PF_`` prefix)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Literal

from pydantic import AliasChoices, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from db.base import DEFAULT_TENANT


def load_env_file(*candidates: Path) -> list[Path]:
    """Export ``.env`` into ``os.environ`` (variables already set win).

    pydantic-settings reads ``.env`` only into its own fields; it never exports
    it. The deploy-operator's ``forge deploy`` child inherits ``os.environ``
    (via ``scrub_env``), so deploy-time vars such as ``PF_FLEET_URL`` would be
    missing unless uvicorn was launched under ``set -a; source .env``. Loading
    it here makes the UI path behave like a shell with the ``.env`` sourced.
    Returns the files actually loaded."""
    from dotenv import load_dotenv  # dependency of pydantic-settings

    loaded: list[Path] = []
    seen: set[Path] = set()
    for path in candidates or (Path(".env"),):
        resolved = path.resolve()
        if resolved in seen or not resolved.is_file():
            continue
        seen.add(resolved)
        load_dotenv(resolved, override=False)
        loaded.append(resolved)
    return loaded


def _default_repo_root() -> Path:
    from forge.core import REPO_ROOT  # reuse forge's resolution, don't re-derive it

    return Path(REPO_ROOT)


class AppSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PF_", env_file=".env", extra="ignore")

    #: Repository the agents operate on (specs/, generated/, catalog/, .claude/agents/).
    repo_root: Path = Field(default_factory=_default_repo_root)
    #: Run `alembic upgrade head` on startup (the container does; tests/dev opt in).
    auto_migrate: bool = False

    # --- auth -----------------------------------------------------------------
    #: Bearer token -> user id, as JSON: PF_API_TOKENS='{"<token>": "alice"}'.
    api_tokens: Annotated[dict[str, str], NoDecode] = Field(default_factory=dict)
    #: Local dev only: every request is user "dev". Never enable on a shared host.
    auth_disabled: bool = False
    default_tenant: str = DEFAULT_TENANT

    # --- agents ---------------------------------------------------------------
    #: A pending tool approval auto-expires (= denied) after this long.
    approval_timeout_seconds: float = 3600.0
    #: Timeout for the deterministic forge steps (compile/guardrail) run by the API.
    forge_timeout_seconds: float = 600.0

    @field_validator("api_tokens", mode="before")
    @classmethod
    def _parse_tokens(cls, value: object) -> object:
        if isinstance(value, str):
            if not value.strip():
                return {}  # empty template value: no tokens (every request → 401)
            try:
                value = json.loads(value)
            except json.JSONDecodeError as exc:
                raise ValueError('PF_API_TOKENS must be JSON: {"<long-random-token>": "<user>"}') from exc
        if isinstance(value, dict):
            short = [user for token, user in value.items() if len(str(token)) < 24]
            if short:
                raise ValueError(f"PF_API_TOKENS: tokens must be >= 24 chars (weak token for {short})")
        return value

    # --- SSE ------------------------------------------------------------------
    sse_heartbeat_seconds: float = 15.0

    # --- multi-worker -----------------------------------------------------------
    #: Redis for cross-worker events/approvals/cancels + worker liveness. Unset =
    #: in-memory broker: then run exactly ONE uvicorn worker.
    redis_url: str | None = None
    #: Heartbeat period; a worker is dead after 3 missed beats.
    worker_heartbeat_seconds: float = 10.0
    #: The periodic sweep never fails runs younger than this (heartbeat race guard).
    orphan_grace_seconds: float = 60.0
    #: Startup: wait this long for the database to accept connections.
    db_wait_seconds: float = 60.0

    #: Level for the service's own loggers (uvicorn keeps its own config).
    log_level: str = "INFO"

    # --- agent brain ------------------------------------------------------------
    #: Default brain for runs launched without an explicit choice: "crewai" (CrewAI Flows + Crews
    #: with tenant LLM providers), "claude-subscription" (headless Claude Code CLI) or
    #: "copilot-subscription" (headless GitHub Copilot CLI).
    agent_brain: Literal["crewai", "claude-subscription", "copilot-subscription"] = "crewai"
    claude_bin: str = "claude"
    #: e.g. "sonnet" / "opus" / a full model id; unset = the subscription's default
    claude_model: str | None = None
    #: Long-lived token from `claude setup-token` (headless hosts/Docker). Unset = the host's `claude` login.
    claude_oauth_token: SecretStr | None = Field(
        default=None, validation_alias=AliasChoices("PF_CLAUDE_OAUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN")
    )
    #: Wall-clock cap for one Claude-brain run (the CLI has no turn cap).
    claude_wall_seconds: float = 7200.0

    copilot_bin: str = "copilot"
    #: e.g. "claude-sonnet-4.6", "gpt-5.3-codex", "auto"; unset = the seat's default
    copilot_model: str | None = None
    #: OAuth/fine-grained token for headless hosts. Unset = the host's `copilot login`
    #: (or COPILOT_GITHUB_TOKEN / GH_TOKEN / GITHUB_TOKEN already in the environment).
    copilot_github_token: SecretStr | None = Field(
        default=None, validation_alias=AliasChoices("PF_COPILOT_GITHUB_TOKEN", "COPILOT_GITHUB_TOKEN")
    )
    copilot_wall_seconds: float = 7200.0
