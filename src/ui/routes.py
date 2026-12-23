"""Server-rendered UI (Jinja2 + HTMX). Pages at /, fragments and actions under /ui/.

Every rule lives in api.services / api.runner / db.repository — the UI only
renders and calls them, so it can never be laxer than the JSON API. Mutations
are htmx POSTs carrying the CSRF header (see api.auth).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import AsyncIterator
from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, Response, UploadFile, status
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from pydantic import ValidationError

from api import attachments, integrations, services
from api.auth import CSRF_COOKIE, Principal, authenticate, end_session, start_session, user_for_token
from api.deps import ForgeJobsDep, RunnerDep, SessionDep, SettingsDep
from api.forge_jobs import ACTIONS as FORGE_ACTIONS
from api.forge_jobs import ForgeActionError, available_actions
from api.lab_report import load_lab_report
from api.registry import _resolve_lab_spec
from api.run_steps import forge_steps
from api.sse import StreamEnd, format_sse, iter_run_events
from core.outcomes import load_validation_summary
from db import repository as repo
from db.states import LabState, ProviderKind
from ui import lab_flow
from ui.templating import build_templates

router = APIRouter(include_in_schema=False)
templates = build_templates()


class LoginRequired(Exception):
    def __init__(self, next_url: str = "/") -> None:
        self.next_url = next_url


def ui_principal(request: Request, settings: SettingsDep) -> Principal:
    try:
        return authenticate(request, settings)
    except HTTPException as exc:
        if exc.status_code == status.HTTP_401_UNAUTHORIZED:
            raise LoginRequired(_return_to(request)) from exc
        raise


UIPrincipal = Annotated[Principal, Depends(ui_principal)]


# --------------------------------------------------------------------------- helpers


def render(
    request: Request,
    name: str,
    principal: Principal | None,
    *,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    **ctx: Any,
) -> HTMLResponse:
    ctx.update(principal=principal, csrf_token=request.cookies.get(CSRF_COOKIE, ""))
    return templates.TemplateResponse(request, name, ctx, status_code=status_code, headers=headers)


def fragment(name: str, **ctx: Any) -> str:
    return templates.get_template(name).render(**ctx)


def hx_redirect(url: str) -> Response:
    return Response(status_code=200, headers={"HX-Redirect": url})


def flash_response(message: str, *, level: str = "error", code: int | None = None) -> HTMLResponse:
    """For htmx requests: show a toast in #flash instead of swapping the target."""
    return HTMLResponse(
        fragment("partials/flash.html", message=message, level=level, code=code),
        headers={"HX-Retarget": "#flash", "HX-Reswap": "innerHTML"},
    )


def _version(ids: list[uuid.UUID]) -> str:
    return hashlib.sha256(",".join(sorted(map(str, ids))).encode()).hexdigest()[:16]


def _return_to(request: Request) -> str:
    """Where to land after login: the page itself, never a /ui/ action or fragment
    (those are POSTs/partials — landing on one after login would 405 or show a shard)."""
    path = request.url.path
    if path.startswith("/ui/"):
        current = request.headers.get("hx-current-url", "")
        path = urlsplit(current).path if current else "/"
    return _safe_next(path) if not path.startswith("/ui/") else "/"


def _safe_next(value: str | None) -> str:
    # only same-site absolute paths (no //host or scheme) — no open redirect
    if value and value.startswith("/") and not value.startswith("//") and "\\" not in value:
        return value
    return "/"


async def _lab_ctx(request: Request, session: Any, principal: Principal, lab_id: uuid.UUID) -> dict[str, Any]:
    lab = await repo.get_lab(session, principal.tenant, lab_id)
    settings = request.app.state.settings
    transitions = await repo.list_transitions(session, principal.tenant, lab_id)
    runs = await repo.list_runs(session, principal.tenant, lab_id=lab_id)
    lab_dir = settings.repo_root / "generated" / lab.name
    has_report = (lab_dir / "lab-report.md").is_file() or any((lab_dir / "reports").glob("*.md"))
    validation = (
        load_validation_summary(settings.repo_root / "generated" / lab.name)
        if lab.state in (LabState.DEPLOYED, LabState.VALIDATING, LabState.VALIDATED)
        else None
    )
    busy_run = next((r for r in runs if not r.status.is_terminal), None) if lab.state in lab_flow.BUSY_STATES else None
    busy_steps = (
        forge_steps(await repo.list_events(session, principal.tenant, busy_run.id, limit=100_000)) if busy_run else []
    )
    return {
        "lab": lab,
        "transitions": transitions,
        "runs": runs,
        "agents": list(request.app.state.runner.registry.values()),
        "manifest": services.load_manifest_summary(settings.repo_root, lab.name) if lab.spec_path else None,
        "lab_usage": await repo.usage_total(session, principal.tenant, lab_id=lab_id),
        "lab_usage_by_agent": await repo.usage_by_agent(session, principal.tenant, lab_id=lab_id),
        "forge_actions": {a.name: a for a in available_actions(lab.state)},
        "has_report": has_report,
        "has_deploy_script": bool(lab.spec_path and (settings.repo_root / "generated" / lab.name / "deploy.sh").is_file()),
        "stages": lab_flow.stages(lab.state, transitions),
        "next": lab_flow.next_step(
            lab.state,
            has_spec=bool(lab.spec_path),
            has_report=has_report,
            validation_ok=validation.all_ok if validation else None,
        ),
        "validation": validation,
        "busy": lab.state in lab_flow.BUSY_STATES,
        "busy_run": busy_run,
        "busy_steps": busy_steps,
        "can_generate": lab_flow.can_generate(lab.state),
    }


# --------------------------------------------------------------------------- auth


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, settings: SettingsDep, next: str = "/"):
    if settings.auth_disabled:
        return RedirectResponse("/", status_code=303)
    return render(request, "login.html", None, next=_safe_next(next), error=None)


@router.post("/login", response_class=HTMLResponse)
async def login(
    request: Request, settings: SettingsDep, token: Annotated[str, Form()], next: Annotated[str, Form()] = "/"
):
    if user_for_token(token, settings) is None:
        return render(request, "login.html", None, status_code=401, next=_safe_next(next), error="invalid token")
    response = RedirectResponse(_safe_next(next), status_code=303)
    start_session(response, token, secure=request.url.scheme == "https")
    return response


@router.post("/logout")
async def logout(principal: UIPrincipal) -> Response:
    response = hx_redirect("/login")
    end_session(response)
    return response


# --------------------------------------------------------------------------- dashboard + labs


@router.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, session: SessionDep, principal: UIPrincipal, settings: SettingsDep):
    specs_dir = settings.repo_root / "specs"
    specs = sorted(f"specs/{p.name}" for p in specs_dir.glob("*.yml")) if specs_dir.is_dir() else []
    has_provider = bool(await repo.list_provider_configs(session, principal.tenant, enabled_only=True))
    labs_list = await repo.list_labs(session, principal.tenant)
    deploy_ready_labs = {
        lab.id
        for lab in labs_list
        if lab.state is LabState.DESTROYED
        and lab.spec_path
        and (settings.repo_root / "generated" / lab.name / "deploy.sh").is_file()
    }
    return render(
        request,
        "dashboard.html",
        principal,
        nav_active="labs",
        labs=labs_list,
        deploy_ready_labs=deploy_ready_labs,
        pending_count=len(await repo.list_pending_approvals(session, principal.tenant)),
        active_runs=await repo.count_active_runs(session, principal.tenant),
        specs=specs,
        lab_free_agents=[a for a in request.app.state.runner.registry.values() if not a.requires_lab],
        has_provider=has_provider,
        usage_total=await repo.usage_total(session, principal.tenant),
        usage_by_lab=await repo.usage_by_lab(session, principal.tenant),
    )


@router.get("/ui/partials/labs", response_class=HTMLResponse)
async def lab_rows(request: Request, session: SessionDep, principal: UIPrincipal, settings: SettingsDep):
    labs_list = await repo.list_labs(session, principal.tenant)
    deploy_ready_labs = {
        lab.id
        for lab in labs_list
        if lab.state is LabState.DESTROYED
        and lab.spec_path
        and (settings.repo_root / "generated" / lab.name / "deploy.sh").is_file()
    }
    return render(
        request,
        "partials/lab_rows.html",
        principal,
        labs=labs_list,
        deploy_ready_labs=deploy_ready_labs,
        usage_by_lab=await repo.usage_by_lab(session, principal.tenant),
    )


@router.post("/ui/labs")
async def create_lab(
    session: SessionDep,
    principal: UIPrincipal,
    settings: SettingsDep,
    name: Annotated[str, Form()],
    spec_path: Annotated[str, Form()] = "",
    description: Annotated[str, Form()] = "",
    cloud: Annotated[str, Form()] = "",
) -> Response:
    from api.schemas import LabCreate  # same name validation as the API

    try:
        body = LabCreate(name=name.strip(), description=description.strip(), spec_path=spec_path.strip() or None)
    except ValidationError as exc:
        return flash_response("; ".join(e["msg"].removeprefix("Value error, ") for e in exc.errors()))
    chosen_cloud = cloud.strip().lower() if cloud.strip().lower() in ("aws", "azure", "proxmox") else None
    lab = await services.create_lab(
        session,
        principal,
        settings,
        name=body.name,
        description=body.description,
        spec_path=body.spec_path,
        cloud=chosen_cloud,
    )
    return hx_redirect(f"/labs/{lab.id}")


# --------------------------------------------------------------------------- lab creation (5 phases)


def _cloud_defaults(repo_root: Any) -> dict[str, dict[str, Any]]:
    """Default region / auto_shutdown / budget per cloud provider from profiles/."""
    import yaml

    defaults: dict[str, dict[str, Any]] = {
        "aws": {"region": "eu-west-1", "auto_shutdown": "20:00 Europe/Madrid", "budget_alert_usd": 50.0},
        "azure": {"region": "westeurope", "auto_shutdown": "20:00 Europe/Madrid", "budget_alert_usd": 50.0},
        "proxmox": {"region": "local", "auto_shutdown": "20:00 Europe/Madrid", "budget_alert_usd": 1.0},
    }
    for cloud in ("aws", "azure", "proxmox"):
        p = repo_root / "profiles" / f"{cloud}-default.yml"
        if p.is_file():
            try:
                loaded = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
                if isinstance(loaded, dict):
                    defaults[cloud].update({k: v for k, v in loaded.items() if k in defaults[cloud]})
            except (OSError, yaml.YAMLError):
                pass
    return defaults


@router.get("/labs/new", response_class=HTMLResponse)
async def lab_create_page(request: Request, session: SessionDep, principal: UIPrincipal, settings: SettingsDep):
    specs_dir = settings.repo_root / "specs"
    specs = sorted(f"specs/{p.name}" for p in specs_dir.glob("*.yml")) if specs_dir.is_dir() else []
    has_provider = bool(await repo.list_provider_configs(session, principal.tenant, enabled_only=True))
    return render(
        request,
        "lab_create.html",
        principal,
        nav_active="labs",
        lab=None,
        run=None,
        events=[],
        last_seq=0,
        active=False,
        phases=lab_flow.creation_phases([]),
        approvals=[],
        version=_version([]),
        lab_names={},
        has_report=False,
        checkpoint=None,
        resumable={},
        specs=specs,
        cloud_defaults=_cloud_defaults(settings.repo_root),
        has_provider=has_provider,
    )


@router.post("/ui/labs/create")
async def start_lab_creation(
    session: SessionDep,
    principal: UIPrincipal,
    settings: SettingsDep,
    runner: RunnerDep,
    name: Annotated[str, Form()],
    creation_mode: Annotated[str, Form()] = "prompt",
    description: Annotated[str, Form()] = "",
    cloud: Annotated[str, Form()] = "aws",
    region: Annotated[str, Form()] = "",
    auto_shutdown: Annotated[str, Form()] = "",
    budget_alert_usd: Annotated[str, Form()] = "",
    spec_path: Annotated[str, Form()] = "",
    instructions: Annotated[str, Form()] = "",
    enable_elastic: Annotated[str, Form()] = "",
    enable_wazuh: Annotated[str, Form()] = "",
    enable_zeek: Annotated[str, Form()] = "",
    enable_suricata: Annotated[str, Form()] = "",
    enable_caldera: Annotated[str, Form()] = "",
    enable_mde: Annotated[str, Form()] = "",
    enable_warp: Annotated[str, Form()] = "",
    spec_file: UploadFile | None = File(default=None),
) -> Response:
    import yaml
    from forge.models import DeploymentProfile
    from forge.translator import translate_lab

    from api.schemas import LabCreate
    from core.checkpoints import save_build_checkpoint

    provider = cloud.strip().lower()
    if provider not in ("aws", "azure", "gcp", "proxmox"):
        return flash_response("invalid cloud provider (choose aws, gcp, azure, or proxmox)")
    budget_val: float | None = None
    if budget_alert_usd.strip():
        try:
            budget_val = float(budget_alert_usd.strip())
            if budget_val <= 0:
                return flash_response("budget alert must be greater than 0")
        except ValueError:
            return flash_response("invalid budget")

    is_upload = creation_mode.strip().lower() == "upload" or (
        spec_file is not None and bool(spec_file.filename)
    )

    profile_hdr: dict[str, Any] = {"provider": provider}
    if region.strip():
        profile_hdr["region"] = region.strip()
    if auto_shutdown.strip():
        profile_hdr["auto_shutdown"] = auto_shutdown.strip()
    if budget_val is not None:
        profile_hdr["budget_alert_usd"] = budget_val
    tel_cfg: dict[str, Any] = {}
    if enable_elastic:
        tel_cfg["siem"] = {"provider": "elastic", "enabled": True}
    if enable_wazuh:
        tel_cfg["xdr"] = {"provider": "wazuh", "enabled": True}
    if enable_zeek:
        tel_cfg["network"] = {"provider": "zeek", "enabled": True}
    if enable_suricata:
        tel_cfg["ids"] = {"provider": "suricata", "enabled": True}
    if enable_mde:
        tel_cfg["edr"] = {"provider": "microsoft-defender", "enabled": True}
    if enable_warp:
        tel_cfg["swg"] = {"provider": "cloudflare", "enabled": True}
    if tel_cfg:
        profile_hdr["telemetry"] = tel_cfg
    if enable_caldera:
        profile_hdr["bas"] = {"caldera": {"enabled": True}}

    effective_desc = description.strip()
    effective_spec_path = spec_path.strip() or None

    if is_upload:
        if spec_file is None or not spec_file.filename:
            return flash_response("please select a spec.yml or spec.json file to upload")
        raw_bytes = await spec_file.read(1024 * 1024 + 1)
        if not raw_bytes:
            return flash_response("uploaded spec file is empty")
        if len(raw_bytes) > 1024 * 1024:
            return flash_response("uploaded spec file exceeds 1 MB limit")
        try:
            doc = yaml.safe_load(raw_bytes.decode("utf-8"))
        except Exception as exc:
            return flash_response(f"invalid YAML/JSON in uploaded spec: {exc}")
        if not isinstance(doc, dict):
            return flash_response("uploaded spec must be a YAML/JSON mapping")

        # Validate lab name before writing to generated/<name>/
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        if not effective_desc:
            effective_desc = str(meta.get("summary") or meta.get("title") or f"Imported from {spec_file.filename}")
        try:
            body = LabCreate(name=name.strip(), description=effective_desc, spec_path=None)
        except ValidationError as exc:
            return flash_response("; ".join(e["msg"].removeprefix("Value error, ") for e in exc.errors()))

        # Rewrite metadata.id to match the new lab name so it never collides with the source lab
        doc.setdefault("metadata", {})
        if isinstance(doc["metadata"], dict):
            doc["metadata"]["id"] = body.name

        # Build full DeploymentProfile from provider default + form overrides
        prof_data: dict[str, Any] = {"provider": provider}
        prof_path = settings.repo_root / "profiles" / f"{provider}-default.yml"
        if prof_path.is_file():
            try:
                loaded_prof = yaml.safe_load(prof_path.read_text(encoding="utf-8")) or {}
                if isinstance(loaded_prof, dict):
                    prof_data.update(loaded_prof)
            except (OSError, yaml.YAMLError):
                pass
        prof_data.update(profile_hdr)
        prof_data["provider"] = provider
        try:
            profile_obj = DeploymentProfile.model_validate(prof_data)
        except Exception as exc:
            return flash_response(f"invalid deployment profile: {exc}")

        out_dir = settings.repo_root / "generated" / body.name
        out_dir.mkdir(parents=True, exist_ok=True)
        spec_dest = out_dir / "spec.yml"
        spec_dest.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8")

        try:
            translated = translate_lab(spec_dest, profile_obj, out_dir=out_dir)
        except Exception as exc:
            return flash_response(f"spec validation/compilation failed: {exc}")

        effective_spec_path = f"generated/{body.name}/spec.yml"
        save_build_checkpoint(
            settings.repo_root,
            body.name,
            {
                "lab_id": body.name,
                "request": effective_desc,
                "profile": profile_obj.model_dump(mode="json"),
                "completed_phases": ["design", "architecture"],
                "spec_path": effective_spec_path,
                "spec_hash": translated.parsed.spec_hash,
                "generated_dir": f"generated/{body.name}",
                "terraform_dir": f"generated/{body.name}/terraform/{provider}",
                "ansible_dir": f"generated/{body.name}/ansible",
                "artifacts": [a.model_dump(mode="json") for a in translated.artifacts],
            },
        )
        profile_hdr["start_from_phase"] = "deploy"
    else:
        if not effective_desc:
            return flash_response("description is required when designing with AI")
        try:
            body = LabCreate(name=name.strip(), description=effective_desc, spec_path=effective_spec_path)
        except ValidationError as exc:
            return flash_response("; ".join(e["msg"].removeprefix("Value error, ") for e in exc.errors()))

    lab = await services.create_lab(
        session,
        principal,
        settings,
        name=body.name,
        description=body.description,
        spec_path=effective_spec_path,
        cloud=provider,
    )
    if is_upload:
        lab.state = LabState.DESIGNED
    await session.commit()

    full_instructions = f"[PROFILE]{json.dumps(profile_hdr, ensure_ascii=False)}\n{instructions.strip()}"

    run = await runner.start(
        principal,
        "lab-creator",
        lab_id=lab.id,
        instructions=full_instructions[:10_000],
    )
    return hx_redirect(f"/labs/{lab.id}/create?run={run.id}")


@router.post("/ui/labs/{lab_id}/create/resume")
async def resume_lab_creation(
    lab_id: uuid.UUID,
    session: SessionDep,
    principal: UIPrincipal,
    settings: SettingsDep,
    runner: RunnerDep,
    start_from_phase: Annotated[str, Form()],
) -> Response:
    """Resume or restart a lab creation run from a chosen phase using saved checkpoints."""
    from core.checkpoints import BUILD_PHASES, load_build_checkpoint, resumable_phases

    phase = start_from_phase.strip().lower()
    if phase not in BUILD_PHASES:
        return flash_response(f"unknown phase: {phase}")
    lab = await repo.get_lab(session, principal.tenant, lab_id)
    avail = resumable_phases(settings.repo_root, lab.name, lab_state=lab.state.value)
    if not avail.get(phase):
        return flash_response(f"no saved checkpoint to resume from phase '{phase}'")

    # On an already deployed/validated lab, dispatch validation/reporting to their dedicated agents,
    # and allow re-running deploy idempotently via lab-creator (still behind human deploy approval).
    if lab.state in (LabState.DEPLOYED, LabState.VALIDATED):
        if phase == "validation":
            run = await runner.start(principal, "purple-validator", lab_id=lab.id)
            return hx_redirect(f"/labs/{lab.id}/create?run={run.id}")
        if phase == "reporting":
            run = await runner.start(principal, "report-writer", lab_id=lab.id, instructions="current_state")
            return hx_redirect(f"/labs/{lab.id}/create?run={run.id}")
        if phase != "deploy":
            return flash_response(
                f"lab is in state '{lab.state.value}': you can resume Deploy, Validation, or Reporting (or use Hot Modification)"
            )

    ck = load_build_checkpoint(settings.repo_root, lab.name) or {}
    prof = ck.get("profile") if isinstance(ck.get("profile"), dict) else {}
    profile_hdr: dict[str, Any] = {
        "provider": prof.get("provider") or lab.cloud or "aws",
        "start_from_phase": phase,
    }
    for key in ("region", "auto_shutdown", "budget_alert_usd", "telemetry", "bas"):
        if prof.get(key) not in (None, "", {}):
            profile_hdr[key] = prof[key]
    full_instructions = f"[PROFILE]{json.dumps(profile_hdr, ensure_ascii=False)}\n"

    run = await runner.start(
        principal,
        "lab-creator",
        lab_id=lab.id,
        instructions=full_instructions,
    )
    return hx_redirect(f"/labs/{lab.id}/create?run={run.id}")


@router.get("/labs/{lab_id}/create", response_class=HTMLResponse)
async def lab_creation_status_page(
    lab_id: uuid.UUID,
    request: Request,
    session: SessionDep,
    principal: UIPrincipal,
    settings: SettingsDep,
    run: uuid.UUID | None = None,
):
    from core.checkpoints import load_build_checkpoint, resumable_phases

    lab = await repo.get_lab(session, principal.tenant, lab_id)
    runs = await repo.list_runs(session, principal.tenant, lab_id=lab_id)
    selected_run = None
    if run is not None:
        selected_run = next((r for r in runs if r.id == run), None)
    if selected_run is None:
        selected_run = next((r for r in runs if r.agent in ("lab-creator", "lab-designer")), runs[0] if runs else None)

    events = await repo.list_events(session, principal.tenant, selected_run.id, limit=100_000) if selected_run else []
    approvals = await repo.list_run_approvals(session, principal.tenant, selected_run.id) if selected_run else []
    pending = [a.id for a in approvals if a.status.value == "pending"]
    active = bool(selected_run and not selected_run.status.is_terminal)
    lab_dir = settings.repo_root / "generated" / lab.name
    has_report = (lab_dir / "lab-report.md").is_file() or any((lab_dir / "reports").glob("*.md"))
    checkpoint = load_build_checkpoint(settings.repo_root, lab.name)
    resumable = resumable_phases(settings.repo_root, lab.name, lab_state=lab.state.value)
    has_provider = bool(await repo.list_provider_configs(session, principal.tenant, enabled_only=True))
    return render(
        request,
        "lab_create.html",
        principal,
        nav_active="labs",
        lab=lab,
        run=selected_run,
        events=events,
        last_seq=events[-1].seq if events else 0,
        active=active,
        phases=lab_flow.creation_phases(events, run_status=selected_run.status.value if selected_run else None),
        approvals=approvals,
        version=_version(pending),
        lab_names={lab.id: lab.name},
        has_report=has_report,
        checkpoint=checkpoint,
        resumable=resumable,
        specs=[],
        cloud_defaults=_cloud_defaults(settings.repo_root),
        has_provider=has_provider,
    )


@router.get("/ui/partials/labs/{lab_id}/creation-phases", response_class=HTMLResponse)
async def lab_creation_phases_partial(
    lab_id: uuid.UUID,
    run_id: uuid.UUID,
    request: Request,
    session: SessionDep,
    principal: UIPrincipal,
    settings: SettingsDep,
):
    from core.checkpoints import load_build_checkpoint, resumable_phases

    lab = await repo.get_lab(session, principal.tenant, lab_id)
    run = await repo.get_run(session, principal.tenant, run_id)
    events = await repo.list_events(session, principal.tenant, run_id, limit=100_000)
    lab_dir = settings.repo_root / "generated" / lab.name
    has_report = (lab_dir / "lab-report.md").is_file() or any((lab_dir / "reports").glob("*.md"))
    return render(
        request,
        "partials/creation_phases.html",
        principal,
        lab=lab,
        run=run,
        phases=lab_flow.creation_phases(events, run_status=run.status.value),
        active=not run.status.is_terminal,
        has_report=has_report,
        checkpoint=load_build_checkpoint(settings.repo_root, lab.name),
        resumable=resumable_phases(settings.repo_root, lab.name, lab_state=lab.state.value),
    )


# --------------------------------------------------------------------------- hot modification


@router.get("/labs/{lab_id}/modify", response_class=HTMLResponse)
async def lab_modify_page(
    lab_id: uuid.UUID,
    request: Request,
    session: SessionDep,
    principal: UIPrincipal,
    settings: SettingsDep,
    run: uuid.UUID | None = None,
):
    lab = await repo.get_lab(session, principal.tenant, lab_id)
    await _gc_lab_uploads(session, principal, settings, lab)
    runs = await repo.list_runs(session, principal.tenant, lab_id=lab_id)
    mod_runs = [r for r in runs if r.agent == "lab-manager"]
    selected_run = None
    if run is not None:
        selected_run = next((r for r in mod_runs if r.id == run), None)
    if selected_run is None and mod_runs:
        selected_run = mod_runs[0]

    events = await repo.list_events(session, principal.tenant, selected_run.id, limit=100_000) if selected_run else []
    approvals = await repo.list_run_approvals(session, principal.tenant, selected_run.id) if selected_run else []
    pending = [a.id for a in approvals if a.status.value == "pending"]
    active = bool(selected_run and not selected_run.status.is_terminal)
    return render(
        request,
        "lab_modify.html",
        principal,
        nav_active="labs",
        lab=lab,
        run=selected_run,
        mod_runs=mod_runs,
        events=events,
        last_seq=events[-1].seq if events else 0,
        active=active,
        approvals=approvals,
        version=_version(pending),
        lab_names={lab.id: lab.name},
        can_modify=lab.state in (LabState.DEPLOYED, LabState.VALIDATED),
        max_files=attachments.MAX_FILES,
        max_file_mb=attachments.MAX_FILE_BYTES // (1024 * 1024),
    )


@router.post("/ui/labs/{lab_id}/modify")
async def start_lab_modify(
    lab_id: uuid.UUID,
    session: SessionDep,
    settings: SettingsDep,
    runner: RunnerDep,
    principal: UIPrincipal,
    instructions: Annotated[str, Form()] = "",
    files: Annotated[list[UploadFile] | None, File()] = None,
) -> Response:
    if not instructions.strip():
        return flash_response("describe the changes you want to apply to the lab")
    lab = await repo.get_lab(session, principal.tenant, lab_id)  # 404s before anything touches the disk
    # uploads live next to the artifacts the hot-change compiler writes: generated/<metadata.id>/
    lab_dir_name = lab.name
    if files and lab.spec_path:
        _, lab_dir_name, _ = _resolve_lab_spec(settings.repo_root, lab.spec_path)
    try:
        batch, saved = await attachments.save_attachments(settings.repo_root, lab_dir_name, files or [])
    except attachments.AttachmentError as exc:
        return flash_response(str(exc))
    await _gc_lab_uploads(session, principal, settings, lab)  # sweep prior cancelled/refused attempts
    note = attachments.describe_attachments(saved)
    try:
        run = await runner.start(
            principal,
            "lab-manager",
            lab_id=lab_id,
            instructions=instructions.strip()[: 10_000 - len(note)] + note,
        )
    except BaseException:
        attachments.discard_attachments(batch)
        raise
    attachments.link_run(batch, run.id)  # tie the batch to its run so it's swept once that run ends
    return hx_redirect(f"/labs/{lab_id}/modify?run={run.id}")


async def _gc_lab_uploads(session: Any, principal: Principal, settings: Any, lab: Any) -> None:
    """Best-effort sweep of a lab's orphaned upload batches (never fails the request)."""
    if not lab.spec_path:
        return
    try:
        _, lab_dir_name, _ = _resolve_lab_spec(settings.repo_root, lab.spec_path)
    except Exception:
        lab_dir_name = lab.name

    async def is_live(run_id: str) -> bool:
        try:
            run = await repo.get_run(session, principal.tenant, run_id)
        except Exception:
            return False
        return not run.status.is_terminal

    try:
        await attachments.gc_uploads(settings.repo_root, lab_dir_name, is_live)
    except Exception:
        pass


@router.get("/labs/{lab_id}", response_class=HTMLResponse)
async def lab_detail(lab_id: uuid.UUID, request: Request, session: SessionDep, principal: UIPrincipal):
    return render(
        request, "lab_detail.html", principal, nav_active="labs", **await _lab_ctx(request, session, principal, lab_id)
    )


@router.get("/ui/partials/labs/{lab_id}/panel", response_class=HTMLResponse)
async def lab_panel(lab_id: uuid.UUID, request: Request, session: SessionDep, principal: UIPrincipal):
    return render(
        request, "partials/panel_fragment.html", principal, **await _lab_ctx(request, session, principal, lab_id)
    )


@router.post("/ui/labs/{lab_id}/compile", response_class=HTMLResponse)
async def compile_lab(
    lab_id: uuid.UUID, request: Request, session: SessionDep, principal: UIPrincipal, settings: SettingsDep
):
    _, outcome = await services.compile_lab(session, principal, settings, lab_id)
    await session.flush()
    return render(
        request,
        "partials/compile_result.html",
        principal,
        outcome=outcome,
        **await _lab_ctx(request, session, principal, lab_id),
    )


@router.post("/ui/labs/{lab_id}/check", response_class=HTMLResponse)
async def check_lab(
    lab_id: uuid.UUID, request: Request, session: SessionDep, principal: UIPrincipal, settings: SettingsDep
):
    _, outcome = await services.check_lab(session, principal, settings, lab_id)
    return render(
        request,
        "partials/forge_result.html",
        principal,
        outcome=outcome,
        title_ok="✓ check OK — spec is valid (nothing was written)",
        title_fail="✗ check: spec has errors",
    )


@router.post("/ui/labs/{lab_id}/generate", response_class=HTMLResponse)
async def generate_lab(
    lab_id: uuid.UUID, request: Request, session: SessionDep, principal: UIPrincipal, settings: SettingsDep
):
    _, outcome = await services.generate_lab(session, principal, settings, lab_id)
    return render(
        request,
        "partials/forge_result.html",
        principal,
        outcome=outcome,
        title_ok=f"✓ generated in {outcome.out_dir} ({len(outcome.files)} files)",
        title_fail="✗ forge generate failed",
    )


@router.post("/ui/labs/{lab_id}/approve", response_class=HTMLResponse)
async def approve_lab(
    lab_id: uuid.UUID,
    request: Request,
    session: SessionDep,
    principal: UIPrincipal,
    authorized: Annotated[str, Form()] = "",
    reason: Annotated[str, Form()] = "",
):
    if authorized != "yes":
        return flash_response("check the authorized-use confirmation (invariant #6) to approve")
    note = "authorized-use confirmed (#6)" + (f" — {reason.strip()}" if reason.strip() else "")
    await services.user_transition(session, principal, lab_id, LabState.APPROVED, reason=note)
    return render(
        request, "partials/panel_fragment.html", principal, **await _lab_ctx(request, session, principal, lab_id)
    )


@router.post("/ui/labs/{lab_id}/redesign", response_class=HTMLResponse)
async def redesign_lab(lab_id: uuid.UUID, request: Request, session: SessionDep, principal: UIPrincipal):
    await services.user_transition(session, principal, lab_id, LabState.DESIGNED, reason="sent back to designed")
    return render(
        request, "partials/panel_fragment.html", principal, **await _lab_ctx(request, session, principal, lab_id)
    )


@router.post("/ui/labs/{lab_id}/delete")
async def delete_lab(lab_id: uuid.UUID, session: SessionDep, principal: UIPrincipal) -> Response:
    await services.delete_lab(session, principal, lab_id)
    return hx_redirect("/")


@router.post("/ui/labs/{lab_id}/runs")
async def start_run(
    lab_id: uuid.UUID,
    runner: RunnerDep,
    principal: UIPrincipal,
    agent: Annotated[str, Form()],
    instructions: Annotated[str, Form()] = "",
) -> Response:
    run = await runner.start(principal, agent, lab_id=lab_id, instructions=instructions.strip()[:10_000])
    return hx_redirect(f"/runs/{run.id}")


@router.post("/ui/runs")
async def start_lab_free_run(
    runner: RunnerDep,
    principal: UIPrincipal,
    agent: Annotated[str, Form()],
    instructions: Annotated[str, Form()] = "",
) -> Response:
    """Agents that work outside any lab lifecycle (catalog-author)."""
    run = await runner.start(principal, agent, lab_id=None, instructions=instructions.strip()[:10_000])
    return hx_redirect(f"/runs/{run.id}")


@router.post("/ui/labs/{lab_id}/forge/{action}")
async def forge_action(
    lab_id: uuid.UUID,
    action: str,
    session: SessionDep,
    principal: UIPrincipal,
    jobs: ForgeJobsDep,
    confirm_name: Annotated[str, Form()] = "",
) -> Response:
    """No-AI lab operation (validate/deploy/stop/start/teardown) → its live run console."""
    if action not in FORGE_ACTIONS:
        return flash_response(f"unknown action: {action}")
    if action == "teardown":
        lab = await repo.get_lab(session, principal.tenant, lab_id)
        if confirm_name.strip() != lab.name:
            return flash_response(f"type the lab name ({lab.name}) to confirm teardown")
    run = await jobs.start(principal, lab_id, action)
    return hx_redirect(f"/runs/{run.id}")


def _tunnel_fragment(request: Request, principal: Principal, lab_id: uuid.UUID, code: int, output: str) -> HTMLResponse:
    """Render the tunnel-status partial from a `forge tunnel` exit code + output."""
    verdict = {0: "up", 3: "down", 4: "other"}.get(code, "error")
    detail = next(
        (ln.strip() for ln in reversed(output.splitlines()) if ln.strip().startswith(("UP", "DOWN", "OTHER"))),
        next((ln.strip() for ln in reversed(output.splitlines()) if ln.strip()), ""),
    )
    return render(
        request,
        "partials/tunnel_status.html",
        principal,
        lab_id=lab_id,
        tunnel={"verdict": verdict, "detail": detail or "no output"},
    )


@router.get("/ui/labs/{lab_id}/tunnel", response_class=HTMLResponse)
async def tunnel_status(lab_id: uuid.UUID, request: Request, principal: UIPrincipal, jobs: ForgeJobsDep) -> Response:
    """Report whether the lab's WireGuard tunnel is up (read-only, no network to the lab)."""
    try:
        code, output = await jobs.tunnel(principal, lab_id, bring_up=False)
    except ForgeActionError as exc:
        return flash_response(str(exc))
    return _tunnel_fragment(request, principal, lab_id, code, output)


@router.post("/ui/labs/{lab_id}/tunnel/up", response_class=HTMLResponse)
async def tunnel_up(lab_id: uuid.UUID, request: Request, principal: UIPrincipal, jobs: ForgeJobsDep) -> Response:
    """Bring the lab's WireGuard tunnel up (local session state; no infrastructure changes)."""
    try:
        code, output = await jobs.tunnel(principal, lab_id, bring_up=True)
    except ForgeActionError as exc:
        return flash_response(str(exc))
    return _tunnel_fragment(request, principal, lab_id, code, output)


@router.get("/labs/{lab_id}/export")
async def export_lab(
    lab_id: uuid.UUID, session: SessionDep, principal: UIPrincipal, settings: SettingsDep
) -> Response:
    """Download the lab as a package anyone can deploy (a plain link: htmx can't save files)."""
    return await services.export_lab(session, principal, settings, lab_id)


@router.get("/labs/{lab_id}/report", response_class=HTMLResponse)
async def lab_report(
    lab_id: uuid.UUID, request: Request, session: SessionDep, principal: UIPrincipal, settings: SettingsDep
):
    """Everything needed to operate the lab (hosts, access, credentials, population,
    defense stack, vulns), from forge's own reports. Holds lab secrets: never cached."""
    lab = await repo.get_lab(session, principal.tenant, lab_id)
    return render(
        request,
        "lab_report.html",
        principal,
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
        nav_active="labs",
        lab=lab,
        rep=load_lab_report(settings.repo_root, lab.name, lab.cloud),
    )


# --------------------------------------------------------------------------- runs / console


@router.get("/runs/{run_id}", response_class=HTMLResponse)
async def run_console(
    run_id: uuid.UUID, request: Request, session: SessionDep, principal: UIPrincipal, runner: RunnerDep
):
    run = await repo.get_run(session, principal.tenant, run_id)
    if run.lab_id and run.agent in ("lab-creator", "lab-designer"):
        return RedirectResponse(f"/labs/{run.lab_id}/create?run={run.id}", status_code=303)
    if run.lab_id and run.agent == "lab-manager":
        return RedirectResponse(f"/labs/{run.lab_id}/modify?run={run.id}", status_code=303)
    events = await repo.list_events(session, principal.tenant, run_id, limit=100_000)
    approvals = await repo.list_run_approvals(session, principal.tenant, run_id)
    pending = [a.id for a in approvals if a.status.value == "pending"]
    return render(
        request,
        "run_console.html",
        principal,
        nav_active="labs",
        run=run,
        lab=await repo.get_lab(session, principal.tenant, run.lab_id) if run.lab_id else None,
        events=events,
        steps=forge_steps(events),
        last_seq=events[-1].seq if events else 0,
        active=not run.status.is_terminal,
        approvals=approvals,
        version=_version(pending),
        lab_names={},
    )


@router.get("/ui/partials/runs/{run_id}/steps", response_class=HTMLResponse)
async def run_steps(run_id: uuid.UUID, request: Request, session: SessionDep, principal: UIPrincipal):
    """Phases / current Ansible task of the run's forge operations, polled while it runs."""
    run = await repo.get_run(session, principal.tenant, run_id)
    events = await repo.list_events(session, principal.tenant, run_id, limit=100_000)
    return render(
        request,
        "partials/run_steps.html",
        principal,
        run=run,
        steps=forge_steps(events),
        active=not run.status.is_terminal,
    )


@router.get("/ui/partials/runs/{run_id}/approvals", response_class=HTMLResponse)
async def run_approvals(run_id: uuid.UUID, request: Request, session: SessionDep, principal: UIPrincipal, v: str = ""):
    run = await repo.get_run(session, principal.tenant, run_id)
    approvals = await repo.list_run_approvals(session, principal.tenant, run_id)
    pending = [a.id for a in approvals if a.status.value == "pending"]
    version = _version(pending)
    if run.status.is_terminal and not pending:
        return HTMLResponse("")  # run over: drop the poller
    if v == version:
        return Response(status_code=status.HTTP_204_NO_CONTENT)  # unchanged: htmx keeps the DOM as is
    return render(
        request, "partials/run_approvals.html", principal, run=run, approvals=approvals, version=version, lab_names={}
    )


@router.post("/ui/runs/{run_id}/cancel", response_class=HTMLResponse)
async def cancel_run(run_id: uuid.UUID, request: Request, principal: UIPrincipal, runner: RunnerDep):
    async with request.app.state.sessionmaker() as s:
        current = await repo.get_run(s, principal.tenant, run_id)
    if current.source == "mcp":
        return flash_response(
            "MCP runs are driven by Claude Code: deny the pending approval to stop one before it touches infrastructure"
        )
    if current.source == "forge":
        return flash_response(
            "no-AI forge operations cannot be cancelled mid-run (they would leave infrastructure in an unknown state)"
        )
    if not await runner.cancel(run_id, tenant=principal.tenant):
        return flash_response("run is no longer active")
    async with request.app.state.sessionmaker() as s:
        run = await repo.get_run(s, principal.tenant, run_id)
    return render(request, "partials/run_header.html", principal, run=run, active=False)


@router.get("/ui/runs/{run_id}/console-stream")
async def console_stream(
    run_id: uuid.UUID,
    request: Request,
    principal: UIPrincipal,
    runner: RunnerDep,
    settings: SettingsDep,
    after: int = 0,
):
    """SSE of server-rendered HTML: one console line per event (+ the run header
    out-of-band), then ``event: end`` so htmx closes the EventSource."""
    last_event_id = request.headers.get("last-event-id", "")
    if last_event_id.isdigit():
        after = max(after, int(last_event_id))
    sessionmaker = request.app.state.sessionmaker
    async with sessionmaker() as s:
        await repo.get_run(s, principal.tenant, run_id)

    async def frames() -> AsyncIterator[str]:
        async for item in iter_run_events(
            sessionmaker=sessionmaker,
            broker=request.app.state.broker,
            tenant_id=principal.tenant,
            run_id=run_id,
            after_seq=after,
            heartbeat=settings.sse_heartbeat_seconds,
        ):
            if item is None:
                yield ": keep-alive\n\n"
                continue
            async with sessionmaker() as s:
                run = await repo.get_run(s, principal.tenant, run_id)
            header = (
                '<div id="run-header" hx-swap-oob="true">'
                # the task may still be finalizing after the terminal event: trust the status too
                + fragment("partials/run_header.html", run=run, active=not run.status.is_terminal)
                + "</div>"
            )
            if isinstance(item, StreamEnd):
                tail = '<div id="console-tail" hx-swap-oob="true" class="border-t border-term-line px-4 py-2 text-xs text-term-dim">run finished</div>'
                yield format_sse(data=header + tail)
                yield format_sse(event="end", data="end")
                return
            yield format_sse(id_=item.seq, data=fragment("partials/event.html", ev=item) + header)

    return StreamingResponse(
        frames(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# --------------------------------------------------------------------------- approvals


async def _approvals_ctx(session: Any, principal: Principal) -> dict[str, Any]:
    pending = await repo.list_pending_approvals(session, principal.tenant)
    return {"pending": pending, "version": _version([a.id for a in pending])}


@router.get("/approvals", response_class=HTMLResponse)
async def approvals_page(request: Request, session: SessionDep, principal: UIPrincipal, settings: SettingsDep):
    ctx = await _approvals_ctx(session, principal)
    recent = await repo.list_recent_approvals(session, principal.tenant)
    names = await repo.lab_names(session, principal.tenant, [a.lab_id for a in [*ctx["pending"], *recent]])
    return render(
        request,
        "approvals.html",
        principal,
        nav_active="approvals",
        recent=recent,
        lab_names=names,
        timeout_minutes=int(settings.approval_timeout_seconds // 60),
        **ctx,
    )


@router.get("/ui/partials/approvals", response_class=HTMLResponse)
async def pending_approvals(request: Request, session: SessionDep, principal: UIPrincipal, v: str = ""):
    ctx = await _approvals_ctx(session, principal)
    if v == ctx["version"]:
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    names = await repo.lab_names(session, principal.tenant, [a.lab_id for a in ctx["pending"]])
    return render(request, "partials/pending_approvals.html", principal, lab_names=names, **ctx)


@router.get("/ui/partials/runs/{run_id}/tokens", response_class=HTMLResponse)
async def run_tokens(run_id: uuid.UUID, request: Request, session: SessionDep, principal: UIPrincipal):
    run = await repo.get_run(session, principal.tenant, run_id)
    return render(request, "partials/run_tokens.html", principal, run=run)


@router.get("/ui/partials/nav-tokens", response_class=HTMLResponse)
async def nav_tokens(request: Request, session: SessionDep, principal: UIPrincipal):
    return render(request, "partials/nav_tokens.html", principal, u=await repo.usage_total(session, principal.tenant))


@router.get("/ui/partials/nav-approvals", response_class=HTMLResponse)
async def nav_approvals(request: Request, session: SessionDep, principal: UIPrincipal):
    count = len(await repo.list_pending_approvals(session, principal.tenant))
    return render(request, "partials/nav_approvals.html", principal, count=count)


@router.post("/ui/approvals/{approval_id}/decision", response_class=HTMLResponse)
async def decide(
    approval_id: uuid.UUID,
    request: Request,
    principal: UIPrincipal,
    runner: RunnerDep,
    approved: Annotated[str, Form()],
    comment: Annotated[str, Form()] = "",
):
    if approved not in ("true", "false"):
        return flash_response("invalid decision")
    approval = await runner.decide(principal, approval_id, approved=approved == "true", comment=comment.strip() or None)
    return render(request, "partials/approval_card.html", principal, a=approval, lab_names={})


# --------------------------------------------------------------------------- providers


@router.get("/settings/providers", response_class=HTMLResponse)
async def providers_page(request: Request, session: SessionDep, principal: UIPrincipal, edit: str | None = None):
    providers_list = await repo.list_provider_configs(session, principal.tenant)
    editing = next((p for p in providers_list if p.name == edit), None) if edit else None
    return render(
        request,
        "providers.html",
        principal,
        nav_active="providers",
        providers=providers_list,
        editing=editing,
        kinds=[k.value for k in ProviderKind],
        cipher_ready=request.app.state.cipher is not None,
    )


@router.post("/ui/providers")
async def save_provider(
    request: Request,
    session: SessionDep,
    principal: UIPrincipal,
    name: Annotated[str, Form()],
    kind: Annotated[ProviderKind, Form()],
    model: Annotated[str, Form()] = "",
    priority: Annotated[int, Form()] = 100,
    base_url: Annotated[str, Form()] = "",
    timeout_seconds: Annotated[str, Form()] = "",
    context_window: Annotated[str, Form()] = "",
    api_key: Annotated[str, Form()] = "",
    clear_api_key: Annotated[str, Form()] = "",
    enabled: Annotated[str, Form()] = "",
) -> Response:
    from api.routes.providers import PROVIDER_NAME

    if not PROVIDER_NAME.match(name):
        return flash_response("invalid provider name ([a-z][a-z0-9_-]*)")
    model_val = model.strip()
    is_cli = kind in (ProviderKind.CLAUDE_CODE, ProviderKind.COPILOT, ProviderKind.ANTIGRAVITY)
    if not model_val:
        if is_cli:
            model_val = "default"
        else:
            return flash_response("model is required for API providers")
    cipher = request.app.state.cipher
    kwargs: dict[str, Any] = {}
    if clear_api_key == "yes":
        kwargs["api_key"] = None
    elif api_key:
        if cipher is None:
            return flash_response("configure PF_SECRET_KEY on the server before saving an API key")
        kwargs["api_key"] = api_key
    try:
        timeout = float(timeout_seconds) if timeout_seconds.strip() else None
    except ValueError:
        return flash_response("invalid timeout")
    try:
        ctx_window = int(context_window) if context_window.strip() else None
    except ValueError:
        return flash_response("invalid context window")
    await repo.upsert_provider_config(
        session,
        principal.tenant,
        name=name,
        kind=kind,
        model=model_val,
        enabled=enabled == "yes",
        priority=priority,
        base_url=base_url.strip() or None,
        timeout_seconds=timeout,
        context_window=ctx_window,
        cipher=cipher,
        **kwargs,
    )
    return hx_redirect("/settings/providers")


@router.post("/ui/providers/{name}/toggle")
async def toggle_provider(name: str, session: SessionDep, principal: UIPrincipal) -> Response:
    try:
        cfg = await repo.get_provider_config(session, principal.tenant, name)
    except repo.NotFound:
        return flash_response(f"provider {name!r} not found")
    await repo.upsert_provider_config(
        session,
        principal.tenant,
        name=cfg.name,
        kind=cfg.kind,
        model=cfg.model,
        enabled=not cfg.enabled,
        priority=cfg.priority,
        base_url=cfg.base_url,
        timeout_seconds=cfg.timeout_seconds,
        context_window=cfg.context_window,
        options=cfg.options,
    )
    return hx_redirect("/settings/providers")


@router.post("/ui/providers/{name}/delete")
async def delete_provider(name: str, session: SessionDep, principal: UIPrincipal) -> Response:
    if not await repo.delete_provider_config(session, principal.tenant, name):
        return flash_response(f"provider {name!r} not found")
    return hx_redirect("/settings/providers")


@router.post("/ui/providers/{name}/test", response_class=HTMLResponse)
async def test_provider(name: str, request: Request, session: SessionDep, principal: UIPrincipal):
    result = await services.test_provider(session, principal, name, request.app.state.cipher)
    return render(request, "partials/provider_test.html", principal, result=result)


# --------------------------------------------------------------------------- agents (per-agent provider & model)


@router.get("/settings/agents", response_class=HTMLResponse)
async def agents_page(request: Request, session: SessionDep, principal: UIPrincipal):
    from core.agents_catalog import CREW_AGENTS

    providers_list = await repo.list_provider_configs(session, principal.tenant, enabled_only=True)
    provider_names = [p.name for p in providers_list]
    raw = await repo.list_agent_provider_mappings(session, principal.tenant)
    mappings = {m.agent_name: m for m in raw}
    return render(
        request,
        "agents.html",
        principal,
        nav_active="agents",
        agents=CREW_AGENTS,
        providers=providers_list,
        provider_names=provider_names,
        mappings=mappings,
    )


@router.post("/ui/agents/providers")
async def save_all_agent_providers(
    request: Request,
    session: SessionDep,
    principal: UIPrincipal,
) -> Response:
    """Save provider + optional model for all CrewAI agents in a single form submission."""
    from core.agents_catalog import CREW_AGENTS

    form = await request.form()
    cfg = await repo.list_provider_configs(session, principal.tenant, enabled_only=True)
    valid = {p.name for p in cfg}

    parsed: list[tuple[str, str, str | None]] = []
    for agent in CREW_AGENTS:
        prov = str(form.get(f"provider:{agent.name}") or "").strip()
        mod = str(form.get(f"model:{agent.name}") or "").strip() or None
        if prov and prov not in valid:
            return flash_response(f"{agent.name}: provider {prov!r} does not exist or is not enabled")
        if mod and not prov:
            return flash_response(f"{agent.name}: select a provider before specifying a model")
        parsed.append((agent.name, prov, mod))

    for agent_name, prov, mod in parsed:
        if prov:
            await repo.upsert_agent_provider_mapping(
                session, principal.tenant, agent_name=agent_name, provider_name=prov, model=mod
            )
        else:
            await repo.delete_agent_provider_mapping(session, principal.tenant, agent_name)
    return hx_redirect("/settings/agents")


@router.post("/ui/agents/{agent_name}/provider")
async def save_agent_provider(
    agent_name: str,
    request: Request,
    session: SessionDep,
    principal: UIPrincipal,
    provider_name: Annotated[str, Form()] = "",
    model: Annotated[str, Form()] = "",
) -> Response:
    from core.agents_catalog import CREW_AGENTS_BY_NAME

    if agent_name not in CREW_AGENTS_BY_NAME:
        return flash_response(f"unknown agent: {agent_name}")
    provider_name = provider_name.strip()
    model_val = model.strip() or None
    if provider_name:
        cfg = await repo.list_provider_configs(session, principal.tenant, enabled_only=True)
        valid = {p.name for p in cfg}
        if provider_name not in valid:
            return flash_response(f"provider {provider_name!r} does not exist or is not enabled")
        await repo.upsert_agent_provider_mapping(
            session, principal.tenant, agent_name=agent_name, provider_name=provider_name, model=model_val
        )
    elif model_val:
        return flash_response("select a provider before specifying a model for this agent")
    else:
        await repo.delete_agent_provider_mapping(session, principal.tenant, agent_name)
    return hx_redirect("/settings/agents")


@router.post("/ui/agents/{agent_name}/provider/clear")
async def clear_agent_provider(agent_name: str, session: SessionDep, principal: UIPrincipal) -> Response:
    await repo.delete_agent_provider_mapping(session, principal.tenant, agent_name)
    return hx_redirect("/settings/agents")


# --------------------------------------------------------------------------- integrations


@router.get("/settings/integrations", response_class=HTMLResponse)
async def integrations_page(request: Request, session: SessionDep, principal: UIPrincipal):
    rows = integrations.status(await repo.list_integration_configs(session, principal.tenant))
    groups = [
        (g, label, [r for r in rows if r.integration.group == g]) for g, label in integrations.GROUP_LABELS.items()
    ]
    return render(
        request,
        "integrations.html",
        principal,
        nav_active="integrations",
        groups=[g for g in groups if g[2]],
        cipher_ready=request.app.state.cipher is not None,
    )


@router.post("/ui/integrations/{name}")
async def save_integration(name: str, request: Request, session: SessionDep, principal: UIPrincipal) -> Response:
    """Dynamic form from the catalog: ``v:<ENV>`` values, ``s:<ENV>`` secrets (text or an
    uploaded file), ``clear:<ENV>`` to drop a stored secret, ``enabled``."""
    integ = integrations.BY_NAME.get(name)
    if integ is None:
        return flash_response(f"unknown integration: {name}")
    form = await request.form()
    values: dict[str, str] = {}
    secrets: dict[str, str] = {}
    clear: list[str] = []
    for f in integ.fields:
        if f.secret:
            raw = form.get(f"s:{f.env}")
            if hasattr(raw, "read"):  # UploadFile
                data = await raw.read(integrations.MAX_FILE_BYTES + 1)  # type: ignore[union-attr]
                if len(data) > integrations.MAX_FILE_BYTES:
                    return flash_response(f"{f.label}: file exceeds {integrations.MAX_FILE_BYTES // 1024} KB")
                text = data.decode("utf-8", errors="replace") if data else ""
            else:
                text = str(raw or "")
            if text:
                secrets[f.env] = text
            if form.get(f"clear:{f.env}") == "yes":
                clear.append(f.env)
        else:
            values[f.env] = str(form.get(f"v:{f.env}") or "")
    try:
        await integrations.save(
            session,
            principal.tenant,
            name,
            enabled=form.get("enabled") == "yes",
            values=values,
            secrets=secrets,
            clear_secrets=clear,
            cipher=request.app.state.cipher,
        )
    except integrations.IntegrationInputError as exc:
        return flash_response(str(exc))
    redirect = "/settings/providers" if integ.group == "agents" else f"/settings/integrations#int-{name}"
    return hx_redirect(redirect)


@router.post("/ui/integrations/{name}/test", response_class=HTMLResponse)
async def test_integration(name: str, request: Request, session: SessionDep, principal: UIPrincipal):
    if name not in integrations.BY_NAME:
        return flash_response(f"unknown integration: {name}")
    result = await integrations.run_test(session, principal.tenant, name, request.app.state.cipher)
    return render(request, "partials/integration_test.html", principal, result=result)


@router.post("/ui/integrations/{name}/delete")
async def delete_integration(name: str, session: SessionDep, principal: UIPrincipal) -> Response:
    if not await repo.delete_integration_config(session, principal.tenant, name):
        return flash_response(f"{name}: nothing saved")
    integ = integrations.BY_NAME.get(name)
    redirect = "/settings/providers" if integ and integ.group == "agents" else "/settings/integrations"
    return hx_redirect(redirect)
