"""Phase 5 E2E tests: CrewAI Flows + per-tenant DB LLM + ApprovalGate + SSE + State/Drift + Reports
wired directly into the FastAPI API using the real ``default_registry()``."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import httpx
import pytest
import yaml
from _appkit import ALICE, wait_for

from api.registry import default_registry
from crew.flows import BuildLabFlow, OperateLabFlow
from crew.schemas import (
    ChangePlan,
    ChangeStep,
    ExecutionEvidence,
    ExecutionStepResult,
    SpecCreationResult,
)
from db import repository as repo
from db.session import transaction
from db.states import LabState
from forge.validation import ProbeEvidence, ValidationExecutor


def _sample_hybrid_spec(lab_id: str = "citadel-hybrid") -> dict:
    return {
        "schema_version": "2.0",
        "metadata": {"id": lab_id, "name": "Citadel Hybrid CTF", "difficulty": "medium", "seed": 4242},
        "network": {
            "isolation": "vpn-only",
            "supernet": "10.42.0.0/16",
            "segments": [
                {"id": "dmz", "cidr": "10.42.10.0/24", "vlan_id": 100},
                {"id": "corp", "cidr": "10.42.20.0/24", "vlan_id": 110},
            ],
        },
        "active_directory": {
            "domains": [{"fqdn": "citadel.local", "netbios": "CITADEL", "functional_level": "2016"}],
            "principals": {
                "users": [
                    {"username": "j.vance", "domain": "citadel.local", "password_policy": "generated_strong"}
                ]
            },
        },
        "machines": [
            {
                "id": "web01",
                "os": {"family": "linux", "distro": "ubuntu-24.04"},
                "role": "app-server",
                "segment": "dmz",
                "ip": "10.42.10.10",
                "services": [{"name": "portal-app", "type": "web-app", "ports": [8080]}],
            },
            {
                "id": "dc01",
                "os": {"family": "windows", "distro": "windows-server-2022"},
                "role": "domain-controller",
                "domain": "citadel.local",
                "segment": "corp",
                "ip": "10.42.20.10",
                "services": [{"name": "ad-ds", "type": "builtin", "ports": [88, 389]}],
            },
        ],
        "defense": {"profile": "realistic", "on_conflict": "exclude-control"},
        "vulnerabilities": [
            {
                "id": "custom-ssti-leak",
                "name": "SSTI cred leak",
                "severity": "high",
                "mitre_attack": ["T1190"],
                "targets": ["web01"],
                "depends_on": ["machine:web01", "service:web01:portal-app", "ad_user:j.vance"],
                "change_scope": "hot_change",
                "mitigate": {"summary": "Do not render untrusted templates"},
                "steps": [
                    {
                        "primitive": "create_file",
                        "target": "web01",
                        "params": {"path": "/etc/portal.env", "content": "ok\n"},
                    }
                ],
                "validation": {
                    "scenario_checks": [
                        {
                            "id": "scn-ssti-eval",
                            "target": "web01",
                            "driver": "http_probe",
                            "url": "http://10.42.10.10:8080/",
                            "expect_status": 200,
                        }
                    ]
                },
            }
        ],
        "attack_chains": [
            {
                "id": "main",
                "name": "Web to AD",
                "initial_access": "HTTP web01",
                "objective": "Domain Admin",
                "stages": [{"id": "s1", "order": 1, "title": "SSTI", "vulnerability_ref": "custom-ssti-leak"}],
            }
        ],
    }


@pytest.fixture
async def crew_client(make_app):
    app = make_app(registry=default_registry())
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://t", headers=ALICE
        ) as c:
            c.app = app
            yield c


def _write_v2_spec(repo_root: Path, lab_id: str = "citadel-hybrid") -> str:
    rel = f"generated/{lab_id}/spec.yml"
    doc = _sample_hybrid_spec(lab_id)
    target = repo_root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return rel


async def test_brains_and_agents_endpoints_expose_crewai_architecture(crew_client):
    brains = {b["name"]: b for b in (await crew_client.get("/api/brains")).json()}
    assert "crewai" in brains
    assert "engine" not in brains
    assert "claude-subscription" in brains
    assert "copilot-subscription" in brains

    agents = {a["name"]: a for a in (await crew_client.get("/api/agents")).json()}
    assert {
        "lab-creator",
        "lab-designer",
        "deploy-operator",
        "lab-manager",
        "purple-validator",
        "deploy-operator-teardown",
        "report-writer",
    } <= set(agents)


async def test_labspec_v2_check_compile_and_state_drift_endpoints(crew_client, repo_root):
    spec_rel = _write_v2_spec(repo_root, "citadel-hybrid")
    r = await crew_client.post("/api/labs", json={"name": "citadel-hybrid", "spec_path": spec_rel})
    assert r.status_code == 201, r.text
    lab_id = r.json()["id"]
    assert r.json()["state"] == "designed"

    chk = await crew_client.post(f"/api/labs/{lab_id}/check")
    assert chk.status_code == 200 and chk.json()["ok"]

    comp = await crew_client.post(f"/api/labs/{lab_id}/compile")
    assert comp.status_code == 200 and comp.json()["ok"]
    assert comp.json()["lab"]["state"] == "ready"
    assert (repo_root / "generated" / "citadel-hybrid" / "lab-manifest-v2.json").is_file()

    st = (await crew_client.get(f"/api/labs/{lab_id}/state")).json()
    assert st["fsm_state"] == "ready"
    assert st["desired"]["schema_version"] == "2.0"
    assert st["drift"]["deployed"] is False
    assert st["drift"]["requires_infra_change"] is True


async def test_design_flow_via_api_uses_tenant_db_llm_and_emits_events(crew_client, repo_root, monkeypatch):
    # Configure a per-tenant LLM provider in the DB via the providers API
    r_prov = await crew_client.put(
        "/api/providers/tenant-anthropic",
        json={
            "kind": "anthropic",
            "model": "claude-sonnet-4-5",
            "api_key": "sk-ant-tenant-secret-123",
            "priority": 5,
            "enabled": True,
        },
    )
    assert r_prov.status_code == 200, r_prov.text

    # Create DRAFT lab
    lab = (await crew_client.post("/api/labs", json={"name": "citadel-hybrid", "description": "Hybrid CTF"})).json()
    lab_id = lab["id"]

    seen_llm = {}

    def fake_run_design_flow(root, name, request, *, profile=None, llm=None, agent_llms=None, emitter=None, event_loop=None, **_kw):
        from crew.schemas import CTFDesign, DesignValidationReport, InfraDesign, VulnCreationResult
        from forge.models import MachineSpec, NetworkSegment, NetworkSpec, OSSpec

        seen_llm["llm"] = llm

        def fake_design(lid, _req, _fb):
            return (
                InfraDesign(
                    lab_id=lid,
                    lab_name=lid,
                    summary="Hybrid",
                    network=NetworkSpec(supernet="10.42.0.0/16", segments=[NetworkSegment(id="dmz", cidr="10.42.10.0/24")]),
                    machines=[MachineSpec(id="web01", os=OSSpec(family="linux", distro="ubuntu-24.04"), role="app-server", segment="dmz")],
                ),
                CTFDesign(scenario_name="Hybrid CTF", narrative="Test"),
            )

        def fake_spec(_i, _c, _f):
            rel = _write_v2_spec(root, name)
            return SpecCreationResult(lab_id=name, spec_path=rel, summary="designed via crew")

        flow = BuildLabFlow(
            root,
            name,
            request,
            profile=profile,
            llm=llm,
            emitter=emitter,
            event_loop=event_loop,
            design_runner=fake_design,
            design_validator_runner=lambda _i, _c: DesignValidationReport(lab_id=name, compatible=True),
            spec_creator_runner=fake_spec,
            vuln_creator_runner=lambda _c, _f: VulnCreationResult(lab_id=name, spec_path=f"generated/{name}/spec.yml"),
        )
        flow.kickoff()
        return flow.state

    monkeypatch.setattr("crew.adapter.run_design_flow", fake_run_design_flow)

    r_run = await crew_client.post(
        "/api/runs",
        json={"agent": "lab-designer", "lab_id": lab_id, "brain": "crewai", "instructions": "Linux + AD"},
    )
    assert r_run.status_code == 202, r_run.text
    run_id = uuid.UUID(r_run.json()["id"])
    assert r_run.json()["source"] == "crewai"

    await crew_client.app.state.runner.wait(run_id)

    # Tenant DB ProviderConfig was decrypted and passed into BuildLabFlow!
    assert seen_llm["llm"] is not None
    assert seen_llm["llm"].provider == "anthropic"
    assert seen_llm["llm"].api_key == "sk-ant-tenant-secret-123"

    # Run completed + events persisted + lab moved to DESIGNED with v2 spec_path
    run_out = (await crew_client.get(f"/api/runs/{run_id}")).json()
    assert run_out["status"] == "completed", run_out["error"]

    events = (await crew_client.get(f"/api/runs/{run_id}/events")).json()
    ev_types = [e["type"] for e in events]
    assert ev_types[0] == "run_started" and ev_types[-1] == "run_completed"

    lab_after = (await crew_client.get(f"/api/labs/{lab_id}")).json()
    assert lab_after["state"] == "designed"
    assert lab_after["spec_path"] == "generated/citadel-hybrid/spec.yml"


async def test_lab_manager_hot_change_with_human_approval_gate_end_to_end(crew_client, repo_root, monkeypatch):
    spec_rel = _write_v2_spec(repo_root, "citadel-hybrid")
    lab_dir = repo_root / "generated" / "citadel-hybrid"
    lab_dir.mkdir(parents=True, exist_ok=True)
    (lab_dir / "terraform-outputs.json").write_text(
        json.dumps({"hosts": {"web01": "10.42.10.10", "dc01": "10.42.20.10"}}), encoding="utf-8"
    )

    # Seed lab into DEPLOYED state
    async with transaction(crew_client.app.state.sessionmaker) as s:
        lab = await repo.create_lab(s, "default", name="citadel-hybrid", spec_path=spec_rel)
        for st in (LabState.DESIGNED, LabState.COMPILED, LabState.READY, LabState.APPROVED, LabState.DEPLOYING, LabState.DEPLOYED):
            await repo.transition_lab(
                s, "default", lab, st, actor="user:alice" if st is LabState.APPROVED else "system"
            )
        lab_uuid = lab.id

    hot_applied = False

    def fake_run_deploy_flow(
        root, spec_path, *, change_request="", mode="deploy", provider=None, environ=None, llm=None,
        agent_llms=None, approval_gate=None, emitter=None, event_loop=None, **_kw
    ):
        def probe(p, _parsed, _dir):
            status = "passed" if (hot_applied or p.id != "scn-ssti-eval") else "failed"
            return ProbeEvidence(probe_id=p.id, level=p.level, target=p.target, driver=p.driver, status=status, summary=status)

        def fake_val(_spec_rel, phase):
            from forge.translator import load_spec_unvalidated

            parsed = load_spec_unvalidated(root / spec_path)
            ex = ValidationExecutor(root / "generated" / parsed.spec.metadata.id, parsed, probe_runner=probe)
            rep = ex.run(phase=phase)
            ex.save(rep)
            return rep

        def fake_mgr(ctx):
            return ChangePlan(
                plan_id="hc-api-1",
                lab_id=ctx["lab_id"],
                request_summary=ctx["change_request"],
                feasible=True,
                change_kind="hot_only",
                steps=[
                    ChangeStep(
                        id="patch-ssti",
                        scope="hot_change",
                        target="web01",
                        action="primitive_action",
                        primitive="create_file",
                        params={"path": "/opt/portal/fixed.conf", "content": "ok\n"},
                        description="Fix SSTI config",
                        requires_approval=True,
                    )
                ],
                requires_human_approval=True,
            )

        def fake_op(plan):
            nonlocal hot_applied
            hot_applied = True
            return ExecutionEvidence(
                plan_id=plan.plan_id,
                lab_id=plan.lab_id,
                overall_status="succeeded",
                step_results=[
                    ExecutionStepResult(step_id="patch-ssti", scope="hot_change", action="primitive_action", status="succeeded", exit_code=0)
                ],
                summary="hot change applied",
            )

        flow = OperateLabFlow(
            root,
            spec_path,
            change_request=change_request,
            mode=mode,
            provider=provider,
            environ=environ,
            llm=llm,
            approval_gate=approval_gate,
            emitter=emitter,
            event_loop=event_loop,
            validator_runner=fake_val,
            manager_runner=fake_mgr,
            operator_runner=fake_op,
        )
        flow.kickoff()
        return flow.state

    monkeypatch.setattr("crew.adapter.run_deploy_flow", fake_run_deploy_flow)

    r_run = await crew_client.post(
        "/api/runs",
        json={"agent": "lab-manager", "lab_id": str(lab_uuid), "brain": "crewai", "instructions": "Repair SSTI"},
    )
    assert r_run.status_code == 202, r_run.text
    run_id = uuid.UUID(r_run.json()["id"])

    # Wait until the CrewAI ApprovalGate creates a real PENDING approval in the DB
    async def has_pending():
        return len((await crew_client.get("/api/approvals")).json()) > 0

    await wait_for(has_pending, timeout=5.0)
    lab_mid = (await crew_client.get(f"/api/labs/{lab_uuid}")).json()
    assert lab_mid["state"] == "modifying"

    approval = (await crew_client.get("/api/approvals")).json()[0]
    assert approval["tool_name"] == "change_plan"

    # Human approves via HTTP API
    r_dec = await crew_client.post(
        f"/api/approvals/{approval['id']}/decision",
        json={"approved": True, "comment": "go ahead"},
    )
    assert r_dec.status_code == 200

    await crew_client.app.state.runner.wait(run_id)

    run_after = (await crew_client.get(f"/api/runs/{run_id}")).json()
    assert run_after["status"] == "completed", run_after["error"]

    # Lab transitioned MODIFYING -> VALIDATED after post-change 3-level validation passed
    lab_after = (await crew_client.get(f"/api/labs/{lab_uuid}")).json()
    assert lab_after["state"] == "validated"

    # Actual state & drift show converged lab, and report-writer report is listed!
    st = (await crew_client.get(f"/api/labs/{lab_uuid}/state")).json()
    assert st["drift"]["in_sync"] is True

    reports = (await crew_client.get(f"/api/labs/{lab_uuid}/reports")).json()
    assert any(r["name"] == "configuration_change" for r in reports)


async def test_independent_report_writer_via_api(crew_client, repo_root, monkeypatch):
    from crew.agents.report_writer import render_deterministic_report

    monkeypatch.setattr(
        "crew.adapter.run_report",
        lambda _root, *, report_type, lab_id, evidence, llm=None, use_llm=True: render_deterministic_report(
            report_type, lab_id, evidence
        ),
    )
    spec_rel = _write_v2_spec(repo_root, "citadel-hybrid")
    lab = (await crew_client.post("/api/labs", json={"name": "citadel-hybrid", "spec_path": spec_rel})).json()
    r = await crew_client.post(
        "/api/runs",
        json={"agent": "report-writer", "lab_id": lab["id"], "brain": "crewai", "instructions": "current_state"},
    )
    assert r.status_code == 202, r.text
    run_id = uuid.UUID(r.json()["id"])
    await crew_client.app.state.runner.wait(run_id)

    run_out = (await crew_client.get(f"/api/runs/{run_id}")).json()
    assert run_out["status"] == "completed", run_out["error"]
    assert "not invented" in run_out["output"]

    events = (await crew_client.get(f"/api/runs/{run_id}/events")).json()
    assert [e["type"] for e in events] == ["run_started", "run_completed"]

    reports = (await crew_client.get(f"/api/labs/{lab['id']}/reports")).json()
    assert any(rep["name"] == "current_state" for rep in reports)
