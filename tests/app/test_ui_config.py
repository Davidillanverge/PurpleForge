"""Configuration from the UI: OpenAI/compatible providers, edit/toggle, agent and
subscription settings stored as integrations (never leaked into deploy envs)."""

from __future__ import annotations

import json

import httpx
import pytest
from test_ui import hx, login

from api import integrations
from api.settings import AppSettings
from db import repository as repo
from db.crypto import SecretCipher
from db.session import transaction
from db.states import ProviderKind
from llm.openai_provider import OpenAIProvider
from llm.provider import InvalidRequestError, Message, ProviderConfigError, StopReason, TransientProviderError

KEY = "s" * 40
CIPHER = SecretCipher(KEY)


@pytest.fixture
async def ui(client):
    c = await login(client.app)
    yield c
    await c.aclose()


# --------------------------------------------------------------------------- OpenAI provider


def _provider(handler, **kw) -> OpenAIProvider:
    client = httpx.AsyncClient(base_url="https://api.openai.com/v1", transport=httpx.MockTransport(handler))
    return OpenAIProvider(api_key="sk-test", client=client, **kw)


async def test_openai_provider_parses_text_and_tool_calls():
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(json.loads(request.content))
        return httpx.Response(
            200,
            json={
                "model": "gpt-4o-2026",
                "choices": [
                    {
                        "finish_reason": "tool_calls",
                        "message": {
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {"name": "pf_list_primitives", "arguments": '{"category": "ad"}'},
                                }
                            ],
                        },
                    }
                ],
                "usage": {"prompt_tokens": 12, "completion_tokens": 3},
            },
        )

    p = _provider(handler)
    resp = await p.complete([Message.user("hola")], system="sys")
    assert seen["messages"][0] == {"role": "system", "content": "sys"}
    assert "temperature" not in seen
    assert resp.stop_reason is StopReason.TOOL_USE
    assert resp.tool_calls[0].name == "pf_list_primitives" and resp.tool_calls[0].arguments == {"category": "ad"}
    assert resp.usage.input_tokens == 12 and resp.usage.output_tokens == 3
    assert resp.model == "gpt-4o-2026"


@pytest.mark.parametrize(
    ("status", "exc"),
    [
        (401, ProviderConfigError),
        (429, TransientProviderError),
        (503, TransientProviderError),
        (400, InvalidRequestError),
    ],
)
async def test_openai_provider_maps_errors(status, exc):
    p = _provider(lambda r: httpx.Response(status, json={"error": {"message": "boom"}}))
    with pytest.raises(exc, match="boom"):
        await p.complete([Message.user("x")])


def test_openai_requires_key_only_for_default_endpoint():
    with pytest.raises(ProviderConfigError):
        OpenAIProvider(api_key=None)
    OpenAIProvider(api_key=None, base_url="http://127.0.0.1:1234/v1")  # LM Studio / vLLM: keyless is fine


async def test_openai_provider_from_ui_config_is_buildable(client):
    async with transaction(client.app.state.sessionmaker) as s:
        cfg = await repo.upsert_provider_config(
            s,
            "default",
            name="openrouter",
            kind=ProviderKind.OPENAI,
            model="meta-llama/llama-3.3-70b",
            base_url="https://openrouter.ai/api/v1",
            api_key="sk-or-SECRET",
            cipher=CIPHER,
        )
        provider = repo.provider_from_config(cfg, CIPHER)
    assert isinstance(provider, OpenAIProvider) and provider.model == "meta-llama/llama-3.3-70b"
    await provider.aclose()


# --------------------------------------------------------------------------- providers UI


async def test_ui_add_edit_toggle_openai_provider(client, ui):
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
    assert "openai-main" in page and "✓ cifrada" in page and "sk-proj-SECRET" not in page

    edit = (await ui.get("/settings/providers?edit=openai-main")).text
    assert "editar: openai-main" in edit and 'value="gpt-4o"' in edit and "sk-proj-SECRET" not in edit

    await ui.post("/ui/providers/openai-main/toggle", headers=hx(ui))
    async with transaction(client.app.state.sessionmaker) as s:
        cfg = await repo.get_provider_config(s, "default", "openai-main")
    assert cfg.enabled is False and cfg.api_key_encrypted  # toggling keeps the key

    r = await ui.post("/ui/providers/missing/toggle", headers=hx(ui))
    assert r.headers["HX-Retarget"] == "#flash"


async def test_dashboard_prompts_to_configure_llm_when_none(ui, monkeypatch):
    monkeypatch.setenv("PF_LLM_PROVIDERS", "anthropic")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("PF_LLM_ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("PF_CLAUDE_BIN", "/nonexistent/claude")
    monkeypatch.setenv("PF_COPILOT_BIN", "/nonexistent/copilot")
    page = (await ui.get("/")).text
    if "Configura un proveedor LLM" not in page:
        pytest.skip("a CLI brain is available on this host")
    assert 'href="/settings/providers"' in page


# --------------------------------------------------------------------------- agent settings as integrations


async def _save(app, name, *, values=None, secrets=None, enabled=True):
    async with transaction(app.state.sessionmaker) as s:
        return await integrations.save(
            s, "default", name, enabled=enabled, values=values or {}, secrets=secrets or {}, cipher=CIPHER
        )


async def test_agent_settings_overlay_and_never_leak_into_deploy_env(client):
    app = client.app
    await _save(
        app, "agent_defaults", values={"PF_AGENT_BRAIN": "claude-subscription", "PF_APPROVAL_TIMEOUT_SECONDS": "120"}
    )
    await _save(
        app, "claude_cli", values={"PF_CLAUDE_MODEL": "opus"}, secrets={"CLAUDE_CODE_OAUTH_TOKEN": "oat-SECRET"}
    )
    await _save(app, "copilot_cli", secrets={"COPILOT_GITHUB_TOKEN": "ghp-SECRET"})
    await _save(app, "aws", values={"AWS_REGION": "eu-west-1"})

    deploy_env = await integrations.load_tenant_env(app.state.sessionmaker, "default", CIPHER)
    assert deploy_env["AWS_REGION"] == "eu-west-1"
    assert "CLAUDE_CODE_OAUTH_TOKEN" not in deploy_env and "COPILOT_GITHUB_TOKEN" not in deploy_env
    assert "PF_AGENT_BRAIN" not in deploy_env

    base = AppSettings(_env_file=None, api_tokens={}, agent_brain="crewai")
    async with transaction(app.state.sessionmaker) as s:
        eff = await integrations.tenant_agent_settings(s, "default", CIPHER, base)
    assert eff.agent_brain == "claude-subscription"
    assert eff.approval_timeout_seconds == 120.0
    assert eff.claude_model == "opus" and eff.claude_oauth_token.get_secret_value() == "oat-SECRET"
    assert eff.copilot_github_token.get_secret_value() == "ghp-SECRET"
    assert base.agent_brain == "crewai"  # the process-wide settings are untouched

    await _save(app, "agent_defaults", enabled=False, values={"PF_AGENT_BRAIN": "copilot-subscription"})
    async with transaction(app.state.sessionmaker) as s:
        eff = await integrations.tenant_agent_settings(s, "default", CIPHER, base)
    assert eff.agent_brain == "crewai"


@pytest.mark.parametrize(
    ("values", "error"),
    [
        ({"PF_AGENT_BRAIN": "gpt"}, "crewai"),
        ({"PF_APPROVAL_TIMEOUT_SECONDS": "abc"}, "número"),
        ({"PF_APPROVAL_TIMEOUT_SECONDS": "-5"}, "mayor que 0"),
    ],
)
async def test_agent_settings_validation(client, values, error):
    with pytest.raises(integrations.IntegrationInputError, match=error):
        await _save(client.app, "agent_defaults", values=values)


async def test_providers_page_lists_agent_group(ui):
    page = (await ui.get("/settings/providers")).text
    assert "agentes y suscripciones" in page
    assert "CLAUDE_CODE_OAUTH_TOKEN" in page and "COPILOT_GITHUB_TOKEN" in page and "PF_AGENT_BRAIN" in page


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
