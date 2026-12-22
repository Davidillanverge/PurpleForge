"""Live token metering through the production path: provider row → API → real CrewAI crew → CLI LLM."""

from __future__ import annotations

import asyncio
import json
import threading
import uuid
from types import SimpleNamespace

import pytest

pytest.importorskip("crewai")

from test_crew_api_integration import crew_client  # noqa: E402, F401

from crew.llm_bridge import parse_cli_output  # noqa: E402

CLAUDE = {
    "type": "result",
    "is_error": False,
    "result": "Thought: done\nFinal Answer: ok",
    "usage": {"input_tokens": 2, "cache_creation_input_tokens": 600, "cache_read_input_tokens": 398, "output_tokens": 50},
}


async def _start(client, tmp_path, monkeypatch, *, crash: bool = False):
    cli = tmp_path / "claude"
    cli.write_text(f"#!/bin/sh\ncat <<'EOF'\n{json.dumps(CLAUDE)}\nEOF\n", encoding="utf-8")
    cli.chmod(0o755)
    r = await client.put(
        "/api/providers/cli", json={"kind": "claude_code", "model": "sonnet", "base_url": str(cli), "enabled": True}
    )
    assert r.status_code == 200, r.text
    release = threading.Event()

    def flow(_root, _name, _request, *, llm=None, **_kw):
        from crewai import Agent, Crew, Task

        def kickoff():
            agent = Agent(role="r", goal="g", backstory="b", llm=llm)
            Crew(agents=[agent], tasks=[Task(description="d", expected_output="o", agent=agent)]).kickoff()

        kickoff()
        assert release.wait(30)
        kickoff()
        if crash:
            raise RuntimeError("boom")
        return SimpleNamespace(status="completed", report={"markdown": "ok"}, spec_path="", error="")

    monkeypatch.setattr("crew.adapter.run_design_flow", flow)
    monkeypatch.setattr("api.runner.USAGE_POLL_SECONDS", 0.05)
    lab = (await client.post("/api/labs", json={"name": "usage-lab", "description": "x"})).json()
    run = (await client.post("/api/runs", json={"agent": "lab-designer", "lab_id": lab["id"]})).json()
    return run["id"], lab["id"], release


@pytest.mark.parametrize("crash", [False, True])
async def test_tokens_are_live_per_run_and_in_total(crew_client, tmp_path, monkeypatch, crash):  # noqa: F811
    client = crew_client
    run_id, lab_id, release = await _start(client, tmp_path, monkeypatch, crash=crash)
    try:
        run = {}
        for _ in range(400):
            run = (await client.get(f"/api/runs/{run_id}")).json()
            if run["input_tokens"]:
                break
            await asyncio.sleep(0.05)
        # still running: cached prompt tokens count as input
        assert (run["input_tokens"], run["output_tokens"], run["turns"]) == (1000, 50, 1)
        assert client.app.state.runner.is_active(uuid.UUID(run_id))
        assert (await client.get("/api/usage")).json()["total"]["total_tokens"] == 1050
        live = (await client.get(f"/ui/partials/runs/{run_id}/tokens")).text
        assert "in 1,000 · out 50" in live and "hx-get" in live
    finally:
        release.set()
    await client.app.state.runner.wait(uuid.UUID(run_id))

    run = (await client.get(f"/api/runs/{run_id}")).json()
    assert run["status"] == ("failed" if crash else "completed")
    assert (run["input_tokens"], run["output_tokens"], run["turns"]) == (2000, 100, 2)
    assert (await client.get("/api/usage")).json()["total"]["total_tokens"] == 2100
    assert (await client.get(f"/api/labs/{lab_id}")).json()["usage"]["total_tokens"] == 2100
    assert "hx-get" not in (await client.get(f"/ui/partials/runs/{run_id}/tokens")).text  # polling stops
    assert "out 100" in (await client.get(f"/labs/{lab_id}")).text


async def test_cancelled_run_keeps_its_tokens(crew_client, tmp_path, monkeypatch):  # noqa: F811
    client = crew_client
    run_id, _lab, release = await _start(client, tmp_path, monkeypatch)
    try:
        for _ in range(400):
            if (await client.get(f"/api/runs/{run_id}")).json()["input_tokens"]:
                break
            await asyncio.sleep(0.05)
        await client.post(f"/api/runs/{run_id}/cancel")
        run = (await client.get(f"/api/runs/{run_id}")).json()
        assert run["status"] == "cancelled" and run["input_tokens"] == 1000
    finally:
        release.set()


def test_parse_cli_output():
    agy = parse_cli_output(json.dumps({"status": "SUCCESS", "response": "hi\n", "usage": {"input_tokens": 9}}))
    assert (agy.text, agy.usage, agy.error) == ("hi", {"input_tokens": 9}, "")
    failed = parse_cli_output(json.dumps({**CLAUDE, "is_error": True, "result": "429 overloaded"}))
    assert failed.error == "429 overloaded" and failed.usage

    def jsonl(*events):
        return "\n".join(json.dumps({"type": t, "data": d}) for t, d in events)

    msg = ("assistant.message", {"content": "hi", "outputTokens": 7})
    assert parse_cli_output(jsonl(msg), prompt="x" * 40).usage == {"input_tokens": 10, "output_tokens": 7}
    exact = parse_cli_output(jsonl(("assistant.usage", {"inputTokens": 99, "outputTokens": 8}), msg))
    assert exact.text == "hi" and exact.usage == {"input_tokens": 99, "output_tokens": 8}
    assert parse_cli_output(jsonl(("session.error", {"message": "quota"}))).error == "quota"

    for plain in ("just text", '{"result": "model JSON answer"}'):
        reply = parse_cli_output(plain)
        assert reply.text == plain and reply.usage is None
