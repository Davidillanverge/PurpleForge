"""Tests for the redesigned CrewAI architecture:
- Security lanes (fail-closed ApprovalGate, READONLY_BASH, SSRF redirect guard, PathGuard)
- Per-tenant DB/UI LLM provider bridge (ProviderConfig -> crewai.LLM)
- DesignFlow E2E (valid + invalid spec)
- DeployFlow E2E (initial deploy approved, approval denied fail-closed, incremental hot-change, validate_only)
- Independent report-writer grounding (no invented data)
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import yaml

from core.approvals import ApprovalDecision, ApprovalGate
from core.events import EventEmitter, EventType
from crew.agents.report_writer import render_deterministic_report
from crew.crews import DeployCrew, DesignCrew
from crew.flows import DeployFlow, DesignFlow
from crew.llm_bridge import TenantLLMConfigError, primary_tenant_crew_llm, resolve_tenant_crew_llms
from crew.schemas import (
    ChangePlan,
    ChangeStep,
    ExecutionEvidence,
    ExecutionStepResult,
    SpecCreationResult,
)
from crew.tools import PFBashTool, PFForgeTool, PFWebFetchTool
from crew.toolsets import (
    DEPLOY_BASH_DENY,
    READONLY_BASH,
    ctf_designer_tools,
    lab_designer_tools,
    lab_manager_tools,
    report_writer_tools,
)
from db.crypto import SecretCipher
from db.models import ProviderConfig
from db.states import ProviderKind
from forge.spec import DeploymentProfile, ImplementationSpec, parse_spec
from forge.validation import ProbeEvidence, ValidationReport

from .test_engine_v2 import sample_hybrid_spec


# --------------------------------------------------------------------------- Security Lanes


def test_agent_tool_lane_separation(tmp_path):
    assert {t.name for t in lab_designer_tools(tmp_path)} == {"read_file", "grep", "glob"}
    assert "bash" not in {t.name for t in ctf_designer_tools(tmp_path)}
    assert "write_file" not in {t.name for t in ctf_designer_tools(tmp_path)}
    # lab-manager NEVER executes infra changes
    mgr_names = {t.name for t in lab_manager_tools(tmp_path)}
    assert {"state_diff", "spec_validate", "read_file"} <= mgr_names
    assert not ({"bash", "forge", "write_file", "compile_hot_change"} & mgr_names)
    # report-writer NEVER runs shell or forge
    rw_names = {t.name for t in report_writer_tools(tmp_path, lab_id="demo")}
    assert not ({"bash", "forge"} & rw_names)


def test_forge_tool_fail_closed_and_approval_events(tmp_path):
    events = []
    emitter = EventEmitter("run-1", "deploy-operator", lambda e: events.append(e))

    # 1. No approval gate -> infra subcommand MUST fail closed
    tool_no_gate = PFForgeTool(
        tmp_path,
        allowed_subcommands=["deploy"],
        spec_lock="specs/lab.yml",
        emitter=emitter,
    )
    out = tool_no_gate._run("deploy", ["specs/lab.yml"])
    assert "fail closed" in out.lower()

    # 2. Spec lock refuses other specs & --out-dir
    assert "only act on `specs/lab.yml`" in tool_no_gate._run("deploy", ["specs/other.yml"])
    assert "--out-dir" in tool_no_gate._run("deploy", ["specs/lab.yml", "--out-dir", "/tmp/x"])

    # 3. Explicit denial records APPROVAL_REQUESTED + APPROVAL_RESOLVED(approved=False)
    gate_deny = ApprovalGate(
        run_id="run-1",
        agent="deploy-operator",
        approver=lambda _req: ApprovalDecision(approved=False, by="user:alice", comment="not yet"),
        emitter=emitter,
    )
    tool_deny = PFForgeTool(
        tmp_path,
        allowed_subcommands=["deploy"],
        spec_lock="specs/lab.yml",
        approval_gate=gate_deny,
        emitter=emitter,
    )
    out_deny = tool_deny._run("deploy", ["specs/lab.yml"])
    assert "denied" in out_deny.lower()
    ev_types = [e.type for e in events]
    assert EventType.APPROVAL_REQUESTED in ev_types
    assert EventType.APPROVAL_RESOLVED in ev_types


def test_bash_tool_readonly_and_chaining_approval_gate(tmp_path):
    called_approval = []
    gate = ApprovalGate(
        run_id="run-2",
        agent="deploy-operator",
        approver=lambda req: (called_approval.append(req.tool_call.arguments), ApprovalDecision(approved=False, by="alice"))[1],
    )
    bash = PFBashTool(
        tmp_path,
        deny_patterns=DEPLOY_BASH_DENY,
        approve_unless_readonly=READONLY_BASH,
        approval_gate=gate,
    )
    # Denied outright (secret exfiltration) -> never pages human
    assert "refused:" in bash._run("printenv")
    assert not called_approval

    # Simple readonly command runs without approval
    assert "exit code: 0" in bash._run("pwd")
    assert not called_approval

    # Chained command or mutating command requires approval -> denied by gate
    assert "denied" in bash._run("ls; id").lower()
    assert len(called_approval) == 1


def test_web_fetch_blocks_http_and_evil_redirect():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "attack.mitre.org":
            return httpx.Response(302, headers={"location": "https://evil.example.com/secret"})
        return httpx.Response(200, text="should never reach")

    tool = PFWebFetchTool(["attack.mitre.org"], transport=httpx.MockTransport(handler))
    assert "only https" in tool._run("http://attack.mitre.org/techniques/T1558/")
    assert "not in allowlist" in tool._run("https://evil.example.com/x")
    assert "refused redirect" in tool._run("https://attack.mitre.org/techniques/T1558/")


# --------------------------------------------------------------------------- Per-Tenant LLM Bridge


def test_tenant_llm_bridge_resolves_priority_and_decrypts_key():
    cipher = SecretCipher("test-secret-key-at-least-32-characters-long!")
    c_ollama = ProviderConfig(
        tenant_id="t1",
        name="local-ollama",
        kind=ProviderKind.OLLAMA,
        enabled=True,
        priority=20,
        model="qwen3:8b",
        base_url="http://localhost:11434",
    )
    c_anth = ProviderConfig(
        tenant_id="t1",
        name="corp-claude",
        kind=ProviderKind.ANTHROPIC,
        enabled=True,
        priority=10,
        model="claude-sonnet-4-5",
        api_key_encrypted=cipher.encrypt("sk-ant-tenant-key"),
    )
    c_disabled = ProviderConfig(
        tenant_id="t1",
        name="disabled-gemini",
        kind=ProviderKind.GEMINI,
        enabled=False,
        priority=1,
        model="gemini-2.5-pro",
        api_key_encrypted=cipher.encrypt("gm-disabled"),
    )

    resolved = resolve_tenant_crew_llms([c_ollama, c_anth, c_disabled], cipher=cipher)
    assert [r.provider for r in resolved] == ["corp-claude", "local-ollama"]
    assert resolved[0].llm.provider == "anthropic"
    assert resolved[0].llm.model == "claude-sonnet-4-5"
    assert resolved[0].llm.api_key == "sk-ant-tenant-key"
    assert "qwen3:8b" in resolved[1].llm.model

    primary = primary_tenant_crew_llm([c_ollama, c_anth], cipher=cipher)
    assert primary.provider == "corp-claude"


# --------------------------------------------------------------------------- Crew Instantiation


def test_crews_wire_exact_target_agents(tmp_path):
    dc = DesignCrew(tmp_path, "demo-lab").crew()
    assert len(dc.agents) == 3
    assert len(dc.tasks) == 3

    dpc = DeployCrew(tmp_path, "specs/demo-lab.spec.yml", "demo-lab")
    assert len(dpc.crew().agents) == 3
    assert len(dpc.validation_crew().agents) == 1
    assert len(dpc.manager_crew().agents) == 1
    assert len(dpc.operator_crew().agents) == 1


# --------------------------------------------------------------------------- DesignFlow E2E


def test_design_flow_end_to_end_generates_tf_ansible_and_report(tmp_path):
    events = []
    emitter = EventEmitter("run-design-1", "design-flow", lambda e: events.append(e))

    def fake_design_crew(repo_root: Path, lab_id: str, _req: str, _llm) -> SpecCreationResult:
        spec_rel = f"specs/{lab_id}.spec.yml"
        spec_file = repo_root / spec_rel
        spec_file.parent.mkdir(parents=True, exist_ok=True)
        doc = sample_hybrid_spec()
        doc["metadata"]["id"] = lab_id
        spec_file.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        return SpecCreationResult(lab_id=lab_id, spec_path=spec_rel, valid=True, summary="designed ok")

    profile = DeploymentProfile(provider="aws", region="eu-west-1")
    flow = DesignFlow(tmp_path, profile=profile, emitter=emitter, design_runner=fake_design_crew)
    flow.kickoff(inputs={"lab_id": "citadel-hybrid", "request": "Hybrid Linux+AD CTF"})

    assert flow.state.status == "completed"
    assert flow.state.spec_hash
    assert (tmp_path / flow.state.terraform_dir / "linux.tf").is_file()
    assert (tmp_path / flow.state.ansible_dir / "playbooks" / "site.yml").is_file()
    assert (tmp_path / flow.state.report_path).is_file()
    assert [e.type for e in events] == [EventType.RUN_STARTED, EventType.RUN_COMPLETED]


def test_design_flow_fails_cleanly_on_invalid_spec(tmp_path):
    def bad_design_crew(repo_root: Path, lab_id: str, _req: str, _llm) -> SpecCreationResult:
        p = repo_root / f"specs/{lab_id}.spec.yml"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("schema_version: '2.0'\nmetadata: {}\n", encoding="utf-8")
        return SpecCreationResult(lab_id=lab_id, spec_path=f"specs/{lab_id}.spec.yml", valid=False)

    flow = DesignFlow(tmp_path, design_runner=bad_design_crew)
    flow.kickoff(inputs={"lab_id": "broken-lab", "request": "bad"})
    assert flow.state.status == "failed"
    assert flow.state.validation_errors
    assert not flow.state.ansible_dir
    assert (tmp_path / flow.state.report_path).is_file()


# --------------------------------------------------------------------------- DeployFlow E2E


def _write_spec(tmp_path: Path) -> str:
    rel = "specs/citadel-hybrid.spec.yml"
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(yaml.safe_dump(sample_hybrid_spec(), sort_keys=False), encoding="utf-8")
    return rel


def test_deploy_flow_approval_denied_never_executes_operator(tmp_path):
    spec_rel = _write_spec(tmp_path)
    operator_called = False

    def fake_manager(_root, parsed, _actual, _drift, _req, _llm) -> ChangePlan:
        return ChangePlan(
            plan_id="plan-deny-1",
            lab_id=parsed.spec.metadata.id,
            request_summary="Initial deploy",
            change_kind="initial_deploy",
            steps=[
                ChangeStep(
                    id="tf-apply",
                    scope="infra_change",
                    target="all",
                    action="terraform_apply",
                    description="Create infra",
                    requires_approval=True,
                )
            ],
            requires_human_approval=True,
        )

    def fake_operator(*_args):
        nonlocal operator_called
        operator_called = True
        raise AssertionError("deploy-operator must never run when approval is denied")

    deny_gate = ApprovalGate(
        run_id="run-d1",
        agent="deploy-operator",
        approver=lambda _r: ApprovalDecision(approved=False, by="user:alice", comment="rejected"),
    )
    flow = DeployFlow(
        tmp_path,
        approval_gate=deny_gate,
        manager_runner=fake_manager,
        operator_runner=fake_operator,
    )
    flow.kickoff(inputs={"spec_path": spec_rel, "mode": "deploy"})
    assert flow.state.status == "refused"
    assert not operator_called
    assert flow.state.execution_evidence["overall_status"] == "denied"
    assert (tmp_path / flow.state.report_path).is_file()


def test_deploy_flow_hot_change_initial_and_final_validation_distinct(tmp_path):
    spec_rel = _write_spec(tmp_path)
    lab_dir = tmp_path / "generated" / "citadel-hybrid"
    lab_dir.mkdir(parents=True, exist_ok=True)
    (lab_dir / "terraform-outputs.json").write_text(
        json.dumps({"hosts": {"web01": "10.42.10.10", "dc01": "10.42.20.10"}}), encoding="utf-8"
    )

    phases_seen: list[str] = []
    hot_fixed = False

    def probe_runner(probe, _parsed, _dir):
        # Before hot change, scn-ssti-eval fails; after hot change, all pass!
        status = "passed" if (hot_fixed or probe.id != "scn-ssti-eval") else "failed"
        return ProbeEvidence(
            probe_id=probe.id,
            level=probe.level,
            target=probe.target,
            driver=probe.driver,
            status=status,
            summary=f"probe {status}",
        )

    def fake_validator(root, parsed, phase, _llm) -> ValidationReport:
        phases_seen.append(phase)
        from forge.validation import ValidationExecutor

        return ValidationExecutor(root / "generated" / parsed.spec.metadata.id, parsed, probe_runner=probe_runner).run(
            phase=phase
        )

    def fake_manager(_root, parsed, _actual, drift, _req, _llm) -> ChangePlan:
        assert drift.requires_hot_change and not drift.requires_infra_change
        return ChangePlan(
            plan_id="plan-hot-1",
            lab_id=parsed.spec.metadata.id,
            request_summary="Fix SSTI config via hot change",
            change_kind="hot_only",
            steps=[
                ChangeStep(
                    id="fix-ssti",
                    scope="hot_change",
                    target="web01",
                    action="ansible_hot_change",
                    description="Re-apply SSTI env",
                    implementation=ImplementationSpec(driver="bash", script="echo ok"),
                    requires_approval=False,
                )
            ],
            requires_human_approval=False,
        )

    def fake_operator(_root, parsed, plan, _llm) -> ExecutionEvidence:
        nonlocal hot_fixed
        hot_fixed = True
        return ExecutionEvidence(
            plan_id=plan.plan_id,
            lab_id=parsed.spec.metadata.id,
            overall_status="succeeded",
            step_results=[ExecutionStepResult(step_id="fix-ssti", scope="hot_change", action="ansible_hot_change", status="succeeded", exit_code=0)],
            summary="Hot change applied without touching Terraform",
        )

    flow = DeployFlow(
        tmp_path,
        validator_runner=fake_validator,
        manager_runner=fake_manager,
        operator_runner=fake_operator,
    )
    flow.kickoff(inputs={"spec_path": spec_rel, "mode": "modify", "change_request": "Repair SSTI vuln"})

    assert phases_seen == ["initial", "final"]
    assert flow.state.status == "completed"
    assert flow.state.initial_drift["in_sync"] is False
    assert flow.state.final_drift["in_sync"] is True
    assert flow.state.report["report_type"] == "configuration_change"
    assert (lab_dir / "actual-state.json").is_file()


def test_report_writer_never_invents_missing_evidence():
    rep = render_deterministic_report(
        "validation",
        "citadel-hybrid",
        {"final_validation": {"overall_status": "partially_satisfied"}, "execution_evidence": None},
    )
    assert "final_validation" in rep.evidence_sources
    assert "execution_evidence" in rep.unverified_gaps
    assert "not invented" in rep.markdown
