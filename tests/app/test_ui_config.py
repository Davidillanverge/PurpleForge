"""Configuration from the UI: API & CLI providers, edit/toggle, per-agent mappings,
and agent settings stored as integrations (never leaked into deploy envs)."""

from __future__ import annotations

import pytest
from test_ui import hx, login

from api import integrations
from api.settings import AppSettings
from crew.llm_bridge import CliLLM, build_llm
from db import repository as repo
from db.crypto import SecretCipher
from db.session import transaction
from db.states import ProviderKind

KEY = "s" * 40
CIPHER = SecretCipher(KEY)


@pytest.fixture
async def ui(client):
    c = await login(client.app)
    yield c
    await c.aclose()


# --------------------------------------------------------------------------- providers UI


async def test_ui_add_edit_toggle_api_and_cli_providers(client, ui):
    form = {
        "name": "openai-main",
        "kind": "openai",
        "model": "gpt-4o",
        "priority": "5",
        "api_key": "sk-proj-SECRET",
        "enabled": "yes",
    }
    r = await ui.post("/ui/providers", data=form, headers=hx(ui))
    assert r.headers["HX-Redirect"] == "/settings/providers"
    page = (await ui.get("/settings/providers")).text
    assert "openai-main" in page and "✓ encrypted" in page and "sk-proj-SECRET" not in page

    edit = (await ui.get("/settings/providers?edit=openai-main")).text
    assert "edit: openai-main" in edit and 'value="gpt-4o"' in edit and "sk-proj-SECRET" not in edit

    await ui.post("/ui/providers/openai-main/toggle", headers=hx(ui))
    async with transaction(client.app.state.sessionmaker) as s:
        cfg = await repo.get_provider_config(s, "default", "openai-main")
    assert cfg.enabled is False and cfg.api_key_encrypted  # toggling keeps the key

    # CLI provider without model defaults to "default" and builds a CliLLM
    r = await ui.post(
        "/ui/providers",
        data={"name": "my-agy", "kind": "antigravity", "model": "", "priority": "10", "enabled": "yes"},
        headers=hx(ui),
    )
    assert r.headers["HX-Redirect"] == "/settings/providers"
    async with transaction(client.app.state.sessionmaker) as s:
        cli_cfg = await repo.get_provider_config(s, "default", "my-agy")
    llm = build_llm(cli_cfg, cipher=CIPHER)
    assert isinstance(llm, CliLLM) and llm.binary == "agy" and llm.model == "default"

    r = await ui.post("/ui/providers/missing/toggle", headers=hx(ui))
    assert r.headers["HX-Retarget"] == "#flash"


async def test_dashboard_prompts_to_configure_llm_when_none(ui):
    page = (await ui.get("/")).text
    assert "Configure an LLM provider" in page
    assert 'href="/settings/providers"' in page


# --------------------------------------------------------------------------- agent settings as integrations


async def _save(app, name, *, values=None, secrets=None, enabled=True):
    async with transaction(app.state.sessionmaker) as s:
        return await integrations.save(
            s, "default", name, enabled=enabled, values=values or {}, secrets=secrets or {}, cipher=CIPHER
        )


async def test_agent_settings_overlay_and_never_leak_into_deploy_env(client):
    app = client.app
    await _save(app, "agent_defaults", values={"PF_APPROVAL_TIMEOUT_SECONDS": "120"})
    await _save(app, "aws", values={"AWS_REGION": "eu-west-1"})

    deploy_env = await integrations.load_tenant_env(app.state.sessionmaker, "default", CIPHER)
    assert deploy_env["AWS_REGION"] == "eu-west-1"
    assert "PF_APPROVAL_TIMEOUT_SECONDS" not in deploy_env

    base = AppSettings(_env_file=None, api_tokens={})
    async with transaction(app.state.sessionmaker) as s:
        eff = await integrations.tenant_agent_settings(s, "default", CIPHER, base)
    assert eff.approval_timeout_seconds == 120.0
    assert base.approval_timeout_seconds == 3600.0  # process-wide settings are untouched


@pytest.mark.parametrize(
    ("values", "error"),
    [
        ({"PF_APPROVAL_TIMEOUT_SECONDS": "abc"}, "positive number"),
        ({"PF_APPROVAL_TIMEOUT_SECONDS": "-5"}, "greater than 0"),
    ],
)
async def test_agent_settings_validation(client, values, error):
    with pytest.raises(integrations.IntegrationInputError, match=error):
        await _save(client.app, "agent_defaults", values=values)


async def test_providers_page_lists_all_api_and_cli_kinds(ui):
    page = (await ui.get("/settings/providers")).text
    for kind in ("anthropic", "openai", "gemini", "ollama", "claude_code", "copilot", "antigravity"):
        assert f'value="{kind}"' in page


async def test_agents_page_shows_all_agents_and_provider_dropdown(ui):
    page = (await ui.get("/settings/agents")).text
    assert "agents --providers" in page
    for agent_name in (
        "lab_designer",
        "ctf_designer",
        "design_validator",
        "spec_creator",
        "vuln_creator",
        "lab_monitor",
        "lab_validator",
        "lab_manager",
        "deploy_operator",
        "report_writer",
    ):
        assert agent_name in page
    assert "(pool global)" in page
    assert 'name="model:lab_designer"' in page
    assert 'hx-post="/ui/agents/providers"' in page


async def test_agent_provider_bulk_save(client, ui):
    app = client.app
    async with transaction(app.state.sessionmaker) as s:
        await repo.upsert_provider_config(
            s, "default", name="prov-a", kind=ProviderKind.OLLAMA, model="qwen3:8b"
        )
        await repo.upsert_provider_config(
            s, "default", name="prov-b", kind=ProviderKind.OLLAMA, model="llama3:8b"
        )

    r = await ui.post(
        "/ui/agents/providers",
        data={
            "provider:lab_designer": "prov-a",
            "model:lab_designer": "qwen3:32b",
            "provider:lab_validator": "prov-b",
            "model:lab_validator": "",
        },
        headers=hx(ui),
    )
    assert r.headers["HX-Redirect"] == "/settings/agents"

    async with transaction(app.state.sessionmaker) as s:
        m1 = await repo.get_agent_provider_mapping(s, "default", "lab_designer")
        m2 = await repo.get_agent_provider_mapping(s, "default", "lab_validator")
        m3 = await repo.get_agent_provider_mapping(s, "default", "ctf_designer")
    assert m1 is not None and m1.provider_name == "prov-a" and m1.model == "qwen3:32b"
    assert m2 is not None and m2.provider_name == "prov-b" and m2.model is None
    assert m3 is None

    # Model without provider in bulk save is rejected with toast
    r = await ui.post(
        "/ui/agents/providers",
        data={"provider:ctf_designer": "", "model:ctf_designer": "qwen3:14b"},
        headers=hx(ui),
    )
    assert r.headers["HX-Retarget"] == "#flash"


async def test_agent_provider_mapping_crud(client, ui):
    app = client.app
    async with transaction(app.state.sessionmaker) as s:
        await repo.upsert_provider_config(
            s, "default", name="test-prov", kind=ProviderKind.OLLAMA, model="qwen3:8b"
        )

    r = await ui.post(
        "/ui/agents/lab_validator/provider",
        data={"provider_name": "test-prov", "model": "qwen3:14b"},
        headers=hx(ui),
    )
    assert r.headers["HX-Redirect"] == "/settings/agents"

    async with transaction(app.state.sessionmaker) as s:
        m = await repo.get_agent_provider_mapping(s, "default", "lab_validator")
    assert m is not None and m.provider_name == "test-prov" and m.model == "qwen3:14b"

    # Model without provider is rejected with a toast
    r = await ui.post(
        "/ui/agents/lab_designer/provider",
        data={"provider_name": "", "model": "qwen3:14b"},
        headers=hx(ui),
    )
    assert r.headers["HX-Retarget"] == "#flash"

    await ui.post("/ui/agents/lab_validator/provider/clear", headers=hx(ui))
    async with transaction(app.state.sessionmaker) as s:
        m = await repo.get_agent_provider_mapping(s, "default", "lab_validator")
    assert m is None

    r = await ui.post("/ui/agents/lab_validator/provider", data={"provider_name": ""}, headers=hx(ui))
    assert r.headers["HX-Redirect"] == "/settings/agents"
