"""Shared app-level test kit: a tmp repo, a scripted-LLM queue, the app factory,
a gated test agent (needs human approval) and a few async helpers."""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path

import httpx
import pytest
from _fakes import ScriptedLLM
from pydantic import BaseModel

from agents import Tool, ToolResult
from agents.engine import AgentEngine
from agents.tools import FileReadTool, ForgeTool, GlobTool, GrepTool
from api.app import create_app
from api.registry import AgentSpec, PreparedRun
from api.registry import VALIDATOR as PROD_VALIDATOR
from api.settings import AppSettings
from db import repository as repo
from db.session import transaction
from db.settings import DatabaseSettings
from db.states import LabState

from api.registry import (
    CATALOG as PROD_CATALOG,
    DEPLOYER as PROD_DEPLOYER,
    DESIGNER as PROD_DESIGNER,
    TEARDOWN as PROD_TEARDOWN,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
ALICE = {"Authorization": "Bearer tok-alice-0123456789abcdefghij"}
KEY = "s" * 40


# --------------------------------------------------------------------------- fixtures


class GateIn(BaseModel):
    action: str


class GatedTool(Tool):
    name = "gated"
    description = "a tool that needs a human OK"
    Input = GateIn

    def needs_approval(self, args):
        return f"{args.action} touches live infra"

    async def run(self, args):
        return ToolResult(content=f"did {args.action}")


def _gated_prepare(ctx):
    engine = AgentEngine(
        ctx.llm,
        [GatedTool()],
        system_prompt="s",
        agent_name="gated-agent",
        on_event=ctx.on_event,
        approver=ctx.approver,
    )
    return PreparedRun(task="gated test", execute=lambda run_id: engine.run("do it", run_id=run_id))


GATED = AgentSpec(name="gated-agent", description="test", prepare=_gated_prepare, requires_lab=False)


def _test_validator_prepare(ctx):
    """Engine-based validator for testing runner FSM/outcome plumbing with scripted LLMs."""
    from api.registry import AgentPreconditionError, _resolve_lab_spec

    assert ctx.lab is not None
    if not ctx.lab.spec_path:
        raise AgentPreconditionError("lab has no spec_path")
    spec_rel, lab_name, _ = _resolve_lab_spec(ctx.repo_root, ctx.lab.spec_path)
    lab_dir = ctx.repo_root / "generated" / lab_name
    if not (lab_dir / "lab-manifest.json").is_file():
        raise AgentPreconditionError(
            f"{lab_dir / 'lab-manifest.json'} not found — run `forge generate` and deploy the lab first"
        )
    engine = AgentEngine(
        ctx.llm,
        [
            ForgeTool(ctx.repo_root, allowed_subcommands={"validate"}, spec_lock=spec_rel),
            FileReadTool(ctx.repo_root),
            GrepTool(ctx.repo_root),
            GlobTool(ctx.repo_root),
        ],
        system_prompt="validate the lab",
        agent_name="purple-validator",
        on_event=ctx.on_event,
        approver=ctx.approver,
    )
    task = f"validate lab {lab_name} ({spec_rel})"
    return PreparedRun(
        task=task,
        execute=lambda run_id: engine.run(f"forge validate {spec_rel} --run", run_id=run_id),
        lab_name=lab_name,
        spec_path=spec_rel,
    )


VALIDATOR = AgentSpec(
    **{
        **{f.name: getattr(PROD_VALIDATOR, f.name) for f in PROD_VALIDATOR.__dataclass_fields__.values()},
        "prepare": _test_validator_prepare,
    }
)


class LLMQueue:
    """Each run takes the next ScriptedLLM."""

    def __init__(self):
        self.items: list[ScriptedLLM] = []

    async def __call__(self, session, tenant):
        return self.items.pop(0)


@pytest.fixture
def repo_root(tmp_path):
    root = tmp_path / "repo"
    (root / ".claude" / "agents").mkdir(parents=True)
    for md in ("purple-validator", "lab-designer", "deploy-operator", "catalog-author"):
        shutil.copy(REPO_ROOT / ".claude" / "agents" / f"{md}.md", root / ".claude" / "agents")
    shutil.copytree(REPO_ROOT / "catalog", root / "catalog")
    (root / "specs").mkdir()
    shutil.copy(REPO_ROOT / "specs" / "winrm-validate-lab.yml", root / "specs")
    (root / "specs" / "bare-lab.yml").write_text("lab:\n  name: bare-lab\n  provider: aws\n")
    return root


@pytest.fixture
def llms():
    return LLMQueue()


@pytest.fixture
def make_app(tmp_path, repo_root, llms):
    def _make(**overrides):
        extra = dict(overrides.pop("settings", {}))
        settings = AppSettings(
            _env_file=None,
            repo_root=repo_root,
            auto_migrate=True,
            api_tokens=extra.pop(
                "api_tokens", {"tok-alice-0123456789abcdefghij": "alice", "tok-bob-0123456789abcdefghijkl": "bob"}
            ),
            approval_timeout_seconds=overrides.pop("approval_timeout_seconds", 5),
            sse_heartbeat_seconds=0.05,
            **extra,
        )
        db = DatabaseSettings(_env_file=None, database_url=f"sqlite+aiosqlite:///{tmp_path / 'api.db'}", secret_key=KEY)
        registry = overrides.pop("registry", None) or {VALIDATOR.name: VALIDATOR, GATED.name: GATED}
        return create_app(settings, db, registry=registry, llm_factory=llms)

    return _make


@pytest.fixture
async def client(make_app):
    app = make_app()
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t", headers=ALICE) as c:
            c.app = app
            yield c


def _engine_spec(prod_spec, prepare_fn):
    """Clone a production AgentSpec but with an engine-based prepare for testing."""
    return AgentSpec(
        **{
            **{f.name: getattr(prod_spec, f.name) for f in prod_spec.__dataclass_fields__.values()},
            "prepare": prepare_fn,
        }
    )


def _engine_deploy_prepare(mode):
    def prepare(ctx):
        from agents.background import make_forge_wait_tool
        from agents.deploy_operator import DEPLOY_BASH_DENY, FORGE_BY_MODE, READONLY_BASH
        from agents.tools import BashTool

        assert ctx.lab is not None
        from api.registry import AgentPreconditionError, _resolve_lab_spec

        if not ctx.lab.spec_path:
            raise AgentPreconditionError("lab has no spec_path")
        from agents.deploy_operator import Mode, missing_prerequisites

        m = Mode(mode)
        spec_rel, lab_name, provider = _resolve_lab_spec(ctx.repo_root, ctx.lab.spec_path)
        missing = missing_prerequisites(provider, m)
        if missing:
            raise AgentPreconditionError(
                f"this host can't {mode} a {provider or '?'} lab — missing on PATH: {', '.join(missing)}"
            )
        if m is Mode.TEARDOWN and not (ctx.repo_root / "generated" / lab_name).is_dir():
            raise AgentPreconditionError(f"generated/{lab_name}/ not found")

        tools = [
            ForgeTool(
                ctx.repo_root,
                allowed_subcommands=FORGE_BY_MODE[m],
                spec_lock=spec_rel,
                forbidden_flags={"--skip-guardrail"},
                required_flags={"teardown": {"--force"}},
                allow_cloud_credentials=True,
            ),
            BashTool(
                ctx.repo_root,
                deny_patterns=DEPLOY_BASH_DENY,
                approve_unless_readonly=READONLY_BASH,
                allow_cloud_credentials=True,
            ),
            FileReadTool(ctx.repo_root),
            GrepTool(ctx.repo_root),
            GlobTool(ctx.repo_root),
            make_forge_wait_tool(),
        ]
        engine = AgentEngine(
            ctx.llm,
            tools,
            system_prompt=f"{mode} lab {lab_name}",
            agent_name="deploy-operator" if mode == "deploy" else "deploy-operator-teardown",
            on_event=ctx.on_event,
            approver=ctx.approver,
        )
        task = f"forge {mode} {spec_rel}"
        return PreparedRun(
            task=task,
            execute=lambda run_id: engine.run(task, run_id=run_id),
            lab_name=lab_name,
            spec_path=spec_rel,
        )

    return prepare


DEPLOYER = _engine_spec(PROD_DEPLOYER, _engine_deploy_prepare("deploy"))
TEARDOWN = _engine_spec(PROD_TEARDOWN, _engine_deploy_prepare("teardown"))
def _engine_designer_prepare(ctx):
    from agents.tools import FileEditTool, FileWriteTool

    assert ctx.lab is not None
    from api.registry import AgentPreconditionError

    lab = ctx.lab
    expected = f"specs/{lab.name}.yml"
    if lab.spec_path and lab.spec_path != expected:
        raise AgentPreconditionError(f"the designer writes {expected}; this lab uses {lab.spec_path}")
    request = "\n\n".join(x for x in (lab.description, ctx.instructions) if x and x.strip())
    existing = (ctx.repo_root / expected).is_file()
    verb = "Revise the existing" if existing else "Write the"
    spec_file = ctx.repo_root / expected
    tools = [
        ForgeTool(ctx.repo_root, allowed_subcommands={"lab-spec"}, required_flags={"lab-spec": {"--check-only"}}, spec_lock=expected),
        FileReadTool(ctx.repo_root),
        FileWriteTool(ctx.repo_root, roots=[spec_file]),
        FileEditTool(ctx.repo_root, roots=[spec_file]),
        GrepTool(ctx.repo_root),
        GlobTool(ctx.repo_root),
    ]
    engine = AgentEngine(ctx.llm, tools, system_prompt="design lab", agent_name="lab-designer", on_event=ctx.on_event, approver=ctx.approver)
    task = f"{verb} spec `{expected}` for the lab `{lab.name}`.\n\nRequest:\n{request.strip() or '(design a sensible small purple-team AD lab)'}"
    return PreparedRun(task=f"design lab {lab.name} → {expected}", execute=lambda run_id: engine.run(task, run_id=run_id), lab_name=lab.name, spec_path=expected)


def _engine_catalog_prepare(ctx):
    from agents.catalog_author import CatalogCheckTool
    from agents.tools import FileEditTool, FileWriteTool
    from api.registry import AgentPreconditionError

    if not ctx.instructions.strip():
        raise AgentPreconditionError("catalog-author needs a request")
    roots = [ctx.repo_root / "catalog", ctx.repo_root / "templates" / "ansible" / "vulns"]
    tools = [
        FileReadTool(ctx.repo_root),
        FileWriteTool(ctx.repo_root, roots=roots),
        FileEditTool(ctx.repo_root, roots=roots),
        GrepTool(ctx.repo_root),
        GlobTool(ctx.repo_root),
        CatalogCheckTool(ctx.repo_root),
    ]
    engine = AgentEngine(ctx.llm, tools, system_prompt="catalog author", agent_name="catalog-author", on_event=ctx.on_event, approver=ctx.approver)
    return PreparedRun(task=f"catalog: {ctx.instructions.strip().splitlines()[0][:120]}", execute=lambda run_id: engine.run(ctx.instructions, run_id=run_id))


DESIGNER = _engine_spec(PROD_DESIGNER, _engine_designer_prepare)
CATALOG = _engine_spec(PROD_CATALOG, _engine_catalog_prepare)


def engine_registry():
    """Full engine-based registry for testing FSM/outcome contracts with scripted LLMs."""
    return {s.name: s for s in (DESIGNER, DEPLOYER, VALIDATOR, TEARDOWN, CATALOG)}


async def wait_for(predicate, timeout=5.0):
    async def loop():
        while not await predicate():
            await asyncio.sleep(0.01)

    await asyncio.wait_for(loop(), timeout)


async def seed_lab(app, name, state, *, spec="specs/winrm-validate-lab.yml"):
    """Put a lab directly into a forge/agent-driven state (as a deploy would)."""
    path = [
        LabState.DESIGNED,
        LabState.COMPILED,
        LabState.READY,
        LabState.APPROVED,
        LabState.DEPLOYING,
        LabState.DEPLOYED,
    ]
    async with transaction(app.state.sessionmaker) as s:
        lab = await repo.create_lab(s, "default", name=name, spec_path=spec)
        for st in path[: path.index(state) + 1]:
            await repo.transition_lab(
                s, "default", lab, st, actor="user:alice" if st is LabState.APPROVED else "system"
            )
    return lab
