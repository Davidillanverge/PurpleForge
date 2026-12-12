"""Lab use-cases shared by the JSON API and the HTML UI.

One implementation of each rule, so the UI can never be laxer than the API.
Functions raise domain exceptions; api.app maps them to HTTP (JSON for /api,
a flash message for htmx UI requests).
"""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any

from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth import Principal
from api.forge_ops import ForgeStep, SpecError, check_spec, compile_and_guardrail, generate, resolve_spec
from api.settings import AppSettings
from db import repository as repo
from db.crypto import SecretCipher
from db.models import Lab
from db.states import INFRA_STATES, LabState
from llm.provider import LLMProvider, Message, ProviderError
from llm.settings import LLMSettings, build_provider

__all__ = ["SpecError"]

#: States a human may request directly. Everything else is driven by forge
#: results or agent runs — nobody can hand-mark a lab READY without a guardrail
#: PASS, or DEPLOYED without a deploy.
USER_TRANSITIONS = frozenset({LabState.DESIGNED, LabState.APPROVED})
EDITABLE_STATES = frozenset(
    {LabState.DRAFT, LabState.DESIGNED, LabState.COMPILED, LabState.READY, LabState.APPROVED, LabState.DESTROYED}
)
#: DESTROYED too: recompiling a torn-down lab is how it gets redeployed (→ designed →
#: compiled → ready → a fresh human approval: approvals are never inherited).
COMPILABLE_STATES = frozenset(
    {LabState.DESIGNED, LabState.COMPILED, LabState.READY, LabState.APPROVED, LabState.DESTROYED}
)


class LabExists(RuntimeError):
    pass


class LabNotEditable(RuntimeError):
    pass


class ManualTransitionForbidden(PermissionError):
    pass


class CompileOutcome(BaseModel):
    steps: list[ForgeStep]
    ok: bool


async def create_lab(
    session: AsyncSession,
    principal: Principal,
    settings: AppSettings,
    *,
    name: str,
    description: str = "",
    spec_path: str | None = None,
    cloud: str | None = None,
) -> Lab:
    if await repo.get_lab_by_name(session, principal.tenant, name):
        raise LabExists(f"lab {name!r} already exists")
    explicit_spec = bool(spec_path)
    for candidate in (f"generated/{name}/spec.yml", f"generated/{name}/spec.json"):
        if not spec_path and (settings.repo_root / candidate).is_file():
            spec_path = candidate
            break
    data = None
    if spec_path:
        try:
            _, data = resolve_spec(settings.repo_root, spec_path, name)
        except SpecError:
            if explicit_spec:
                raise
            # Stale/broken auto-discovered file from a failed previous run: ignore and start as draft
            spec_path = None
            data = None
    lab = await repo.create_lab(
        session,
        principal.tenant,
        name=name,
        description=description,
        spec_path=spec_path or None,
        cloud=cloud or None,
        actor=principal.actor,
    )
    if data is not None:
        await repo.transition_lab(
            session, principal.tenant, lab, LabState.DESIGNED, actor=principal.actor, reason=f"spec {spec_path}"
        )
    return lab


async def update_lab(
    session: AsyncSession,
    principal: Principal,
    settings: AppSettings,
    lab_id: uuid.UUID,
    *,
    description: str | None = None,
    spec_path: str | None = None,
) -> Lab:
    lab = await repo.get_lab(session, principal.tenant, lab_id, for_update=True)
    if description is not None:
        lab.description = description
    if spec_path is not None and spec_path != lab.spec_path:
        if lab.state not in EDITABLE_STATES:
            raise LabNotEditable(f"can't change the spec of a lab that is {lab.state.value}")
        _, _ = resolve_spec(settings.repo_root, spec_path, lab.name)
        lab.spec_path = spec_path
        # a new spec invalidates compile / guardrail / approval
        await repo.transition_lab(
            session,
            principal.tenant,
            lab,
            LabState.DESIGNED,
            actor=principal.actor,
            reason=f"spec changed to {spec_path}",
        )
    await session.flush()
    return lab


async def user_transition(
    session: AsyncSession, principal: Principal, lab_id: uuid.UUID, target: LabState, *, reason: str = ""
) -> Lab:
    """Approve a READY lab for deploy (the human gate) or send a lab back to DESIGNED."""
    if target not in USER_TRANSITIONS:
        allowed = ", ".join(sorted(s.value for s in USER_TRANSITIONS))
        raise ManualTransitionForbidden(
            f"{target.value} is set by forge/agents, not by hand (manual targets: {allowed})"
        )
    lab = await repo.get_lab(session, principal.tenant, lab_id, for_update=True)
    await repo.transition_lab(session, principal.tenant, lab, target, actor=principal.actor, reason=reason)
    return lab


async def delete_lab(session: AsyncSession, principal: Principal, lab_id: uuid.UUID) -> None:
    lab = await repo.get_lab(session, principal.tenant, lab_id, for_update=True)
    await repo.delete_lab(session, principal.tenant, lab)


async def compile_lab(
    session: AsyncSession, principal: Principal, settings: AppSettings, lab_id: uuid.UUID
) -> tuple[Lab, CompileOutcome]:
    """``forge generate`` + ``forge guardrail``: DESIGNED → COMPILED → READY.

    Re-compiling a COMPILED/READY/APPROVED/DESTROYED lab first drops it back to
    DESIGNED, so an approval never survives a recompile (and a destroyed lab is
    redeployed through the same guardrail + human gate as a new one). A failing step leaves the lab at
    the last state it legitimately reached; forge's output is returned.
    The lab row stays locked while forge runs, serialising concurrent compiles.
    """
    lab = await repo.get_lab(session, principal.tenant, lab_id, for_update=True)
    if lab.state not in COMPILABLE_STATES:
        raise LabNotEditable(f"can't compile a lab that is {lab.state.value}")
    if not lab.spec_path:
        raise SpecError("lab has no spec_path")
    spec, _ = resolve_spec(settings.repo_root, lab.spec_path, lab.name)

    if lab.state is not LabState.DESIGNED:
        await repo.transition_lab(
            session, principal.tenant, lab, LabState.DESIGNED, actor=principal.actor, reason="recompile requested"
        )
    steps = await compile_and_guardrail(settings.repo_root, spec, lab.name, timeout=settings.forge_timeout_seconds)
    if steps[0].ok:
        manifest_file = settings.repo_root / "generated" / lab.name / "lab-manifest-v2.json"
        if manifest_file.is_file():
            try:
                m_data = json.loads(manifest_file.read_text(encoding="utf-8"))
                if m_data.get("provider"):
                    lab.cloud = str(m_data["provider"])
            except (OSError, ValueError):
                pass
        await repo.transition_lab(
            session, principal.tenant, lab, LabState.COMPILED, actor="system", reason="forge generate OK"
        )
        if len(steps) > 1 and steps[1].ok:
            await repo.transition_lab(
                session,
                principal.tenant,
                lab,
                LabState.READY,
                actor="system",
                reason="forge guardrail PASS — awaiting human approval",
            )
    return lab, CompileOutcome(steps=steps, ok=all(s.ok for s in steps))


#: An agent or a no-AI forge run owns the lab in these states (it may be rewriting
#: the spec or running deploy.sh/stop.sh/start.sh/teardown.sh): deterministic forge actions on the lab wait.
AGENT_OWNED_STATES = frozenset(
    {
        LabState.DESIGNING,
        LabState.DEPLOYING,
        LabState.VALIDATING,
        LabState.STOPPING,
        LabState.STARTING,
        LabState.DESTROYING,
    }
)


class GenerateOutcome(BaseModel):
    steps: list[ForgeStep]
    ok: bool
    files: list[str] = []
    out_dir: str | None = None


async def check_lab(
    session: AsyncSession, principal: Principal, settings: AppSettings, lab_id: uuid.UUID
) -> tuple[Lab, CompileOutcome]:
    """``forge check`` — read-only: no files written, no state change."""
    lab = await repo.get_lab(session, principal.tenant, lab_id)
    if lab.state in AGENT_OWNED_STATES:
        raise LabNotEditable(f"an agent is working on this lab ({lab.state.value}); check when it finishes")
    if not lab.spec_path:
        raise SpecError("lab has no spec_path")
    spec, _ = resolve_spec(settings.repo_root, lab.spec_path, lab.name)
    step = await check_spec(settings.repo_root, spec, timeout=settings.forge_timeout_seconds)
    return lab, CompileOutcome(steps=[step], ok=step.ok)


async def generate_lab(
    session: AsyncSession, principal: Principal, settings: AppSettings, lab_id: uuid.UUID
) -> tuple[Lab, GenerateOutcome]:
    """``forge generate`` → generated/<lab>/ (Terraform, Ansible, lifecycle scripts, secrets).

    Deterministic and cloud-free (no --plan). It does NOT move the FSM: generating
    is not a guardrail PASS nor an approval. The lab row stays locked while forge
    runs, so a deploy can't start halfway through a regeneration."""
    lab = await repo.get_lab(session, principal.tenant, lab_id, for_update=True)
    if lab.state in AGENT_OWNED_STATES:
        raise LabNotEditable(f"an agent is working on this lab ({lab.state.value}); generate when it finishes")
    if lab.state in INFRA_STATES:
        # regenerating over a live lab rewrites the deploy-resolved backend.hcl (the teardown then
        # silently skips destroy / orphans the Terraform state) — only without live infrastructure
        raise LabNotEditable(
            f"the lab is {lab.state.value} (live infrastructure): regenerating now could orphan its "
            "Terraform state — tear it down first"
        )
    if not lab.spec_path:
        raise SpecError("lab has no spec_path")
    spec, _ = resolve_spec(settings.repo_root, lab.spec_path, lab.name)
    step, files = await generate(settings.repo_root, spec, lab.name, timeout=settings.forge_timeout_seconds)
    return lab, GenerateOutcome(
        steps=[step], ok=step.ok, files=files if step.ok else [], out_dir=f"generated/{lab.name}/"
    )


class ProviderTestOutcome(BaseModel):
    ok: bool
    provider: str
    model: str | None = None
    latency_ms: int | None = None
    error: str | None = None


async def ping_provider(provider: LLMProvider, label: str) -> ProviderTestOutcome:
    """One tiny completion against a single provider (no pool, no failover); closes it.
    max_tokens leaves room for thinking models, whose reasoning counts as output."""
    started = time.monotonic()
    try:
        resp = await provider.complete([Message.user("Reply with the single word: pong")], max_tokens=256)
        return ProviderTestOutcome(
            ok=True, provider=label, model=resp.model, latency_ms=int((time.monotonic() - started) * 1000)
        )
    except ProviderError as exc:
        return ProviderTestOutcome(ok=False, provider=label, error=str(exc))
    finally:
        await provider.aclose()


async def test_provider(
    session: AsyncSession, principal: Principal, name: str, cipher: SecretCipher | None
) -> ProviderTestOutcome:
    """Test a tenant provider configured in the DB (the UI's providers table)."""
    cfg = await repo.get_provider_config(session, principal.tenant, name)
    try:
        provider = repo.provider_from_config(cfg, cipher)
    except ValueError as exc:
        return ProviderTestOutcome(ok=False, provider=name, error=str(exc))
    return await ping_provider(provider, name)


class EnvProvider(BaseModel):
    name: str
    model: str
    endpoint: str | None = None
    key_set: bool | None = None  # None: this kind needs no key (ollama)


def env_providers() -> tuple[list[EnvProvider], str | None]:
    """The PF_LLM_* / .env providers, as the fallback pool would build them.
    Returns (rows, error) — a bad env value is shown instead of crashing the page."""
    try:
        st = LLMSettings()
    except ValueError as exc:
        return [], str(exc).splitlines()[0]
    rows = []
    for name in st.providers:
        if name == "anthropic":
            rows.append(
                EnvProvider(
                    name=name,
                    model=st.anthropic_model,
                    endpoint=st.anthropic_base_url,
                    key_set=bool(st.anthropic_api_key),
                )
            )
        elif name == "openai":
            rows.append(
                EnvProvider(
                    name=name,
                    model=st.openai_model,
                    endpoint=st.openai_base_url,
                    key_set=bool(st.openai_api_key),
                )
            )
        elif name == "gemini":
            rows.append(
                EnvProvider(
                    name=name, model=st.gemini_model, endpoint=st.gemini_base_url, key_set=bool(st.gemini_api_key)
                )
            )
        elif name == "ollama":
            rows.append(EnvProvider(name=name, model=st.ollama_model, endpoint=st.ollama_base_url))
        elif name == "claude_code":
            rows.append(EnvProvider(name=name, model=st.claude_code_model, endpoint=st.claude_code_bin))
        elif name == "copilot":
            rows.append(EnvProvider(name=name, model=st.copilot_model, endpoint=st.copilot_bin))
        elif name == "antigravity":
            rows.append(EnvProvider(name=name, model=st.antigravity_model, endpoint=st.antigravity_bin))
    return rows, None


async def test_env_provider(name: str) -> ProviderTestOutcome:
    """Test one of the .env providers exactly as the fallback pool would build it."""
    st = LLMSettings()
    if name not in st.providers:
        return ProviderTestOutcome(ok=False, provider=name, error=f"{name!r} is not in PF_LLM_PROVIDERS")
    return await ping_provider(build_provider(name, st), f"{name} (.env)")


def load_manifest_summary(repo_root: Path, lab_name: str) -> dict[str, Any] | None:
    """What a human needs to see before approving a deploy: provider, isolation,
    machines, vulns, reconciliation — straight from ``lab-manifest-v2.json``."""
    path = repo_root / "generated" / lab_name / "lab-manifest-v2.json"
    try:
        m = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(m, dict) or m.get("schema_version") != "2.0" or not m.get("machines"):
        return {
            "incomplete": True,
            "path": str(path.relative_to(repo_root)) if path.is_relative_to(repo_root) else str(path),
        }
    recon = m.get("reconciliation") or {}
    machines = [x for x in m.get("machines") or [] if isinstance(x, dict)]
    provider = m.get("provider") or "aws"
    hourly_rates = {"aws": 0.10, "azure": 0.11, "proxmox": 0.0}
    hourly = round(len(machines) * hourly_rates.get(provider, 0.10), 2)
    daily = round(hourly * 8, 2)
    monthly = round(daily * 22, 2)
    budget = m.get("budget_alert_usd") or 50.0
    warning = f"estimated monthly (${monthly}) exceeds budget_alert_usd (${budget})" if monthly > budget else None
    return {
        "incomplete": False,
        "provider": provider,
        "region": m.get("region"),
        "isolation": m.get("isolation"),
        "auto_shutdown": m.get("auto_shutdown"),
        "cost": {
            "hourly_usd": hourly,
            "estimated_daily_usd": daily,
            "estimated_monthly_usd": monthly,
            "budget_alert_usd": budget,
            "warning": warning,
        },
        "machines": machines,
        "vulns": [v if isinstance(v, str) else str(v.get("id")) for v in m.get("vulnerabilities") or []],
        "reconciliation": {
            "on_conflict": recon.get("on_conflict"),
            "excluded_controls": recon.get("excluded_controls") or [],
            "warnings": recon.get("warnings") or [],
        },
    }


class BrainInfo(BaseModel):
    name: str
    label: str
    available: bool
    reason: str | None = None


async def brains(session: AsyncSession, principal: Principal, settings: AppSettings) -> list[BrainInfo]:
    """Which brains can run an agent on this install right now (shown in the launch forms)."""
    crew_reason = None
    if not await repo.list_provider_configs(session, principal.tenant, enabled_only=True):
        try:
            st = LLMSettings()
            keyed = {
                "anthropic": st.anthropic_api_key,
                "openai": st.openai_api_key,
                "gemini": st.gemini_api_key,
            }
            if not [n for n in st.providers if n not in keyed or keyed[n]]:
                crew_reason = "no LLM API provider configured (set a key in .env or add one under providers)"
        except ValueError as exc:
            crew_reason = f"invalid LLM settings: {exc}"
    from api.runner import CLI_BRAINS

    out = [BrainInfo(name="crewai", label="CrewAI (API LLM)", available=crew_reason is None, reason=crew_reason)]
    for name, cli in CLI_BRAINS.items():
        reason = cli.availability(settings)
        out.append(BrainInfo(name=name, label=cli.label, available=reason is None, reason=reason))
    return out


async def lab_state_and_drift(
    session: AsyncSession, principal: Principal, settings: AppSettings, lab_id: uuid.UUID
) -> dict[str, Any]:
    """Return Desired State summary, Actual State snapshot, and DriftReport for a lab."""
    lab = await repo.get_lab(session, principal.tenant, lab_id)
    lab_dir = settings.repo_root / "generated" / lab.name

    from forge.spec import SpecValidationError, parse_spec
    from forge.state import discover_actual_state, load_actual_state, reconcile_states

    actual = load_actual_state(lab_dir)
    desired_summary: dict[str, Any] | None = None
    drift_dict: dict[str, Any] | None = None
    spec_error: str | None = None

    if lab.spec_path:
        spec_file = settings.repo_root / lab.spec_path
        if spec_file.is_file():
            try:
                parsed = parse_spec(spec_file)
                desired_summary = {
                    "schema_version": parsed.spec.schema_version,
                    "lab_id": parsed.spec.metadata.id,
                    "spec_hash": parsed.spec_hash,
                    "machines": [m.id for m in parsed.spec.machines],
                    "vulnerabilities": [v.id for v in parsed.spec.vulnerabilities],
                    "attack_chains": [c.id for c in parsed.spec.attack_chains],
                }
                if actual is None:
                    actual = discover_actual_state(lab_dir, parsed, provider=lab.cloud)
                drift = reconcile_states(parsed, actual)
                drift_dict = drift.model_dump(mode="json")
            except SpecValidationError as exc:
                spec_error = str(exc)

    return {
        "lab_id": str(lab.id),
        "lab_name": lab.name,
        "fsm_state": lab.state.value,
        "spec_path": lab.spec_path,
        "desired": desired_summary,
        "actual": actual.model_dump(mode="json") if actual is not None else None,
        "drift": drift_dict,
        "spec_error": spec_error,
    }


async def list_lab_reports(
    session: AsyncSession, principal: Principal, settings: AppSettings, lab_id: uuid.UUID
) -> list[dict[str, Any]]:
    """List generated Markdown reports for a lab (from report-writer and forge)."""
    lab = await repo.get_lab(session, principal.tenant, lab_id)
    lab_dir = settings.repo_root / "generated" / lab.name
    out: list[dict[str, Any]] = []
    candidates: list[Path] = []
    if (lab_dir / "lab-report.md").is_file():
        candidates.append(lab_dir / "lab-report.md")
    reports_dir = lab_dir / "reports"
    if reports_dir.is_dir():
        candidates.extend(sorted(reports_dir.glob("*.md")))
    for p in candidates:
        out.append(
            {
                "name": p.stem,
                "path": str(p.relative_to(settings.repo_root)),
                "size_bytes": p.stat().st_size,
                "markdown": p.read_text(encoding="utf-8"),
            }
        )
    return out
