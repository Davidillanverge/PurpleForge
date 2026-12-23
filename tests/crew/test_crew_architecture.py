"""Tests for the 4-Crew + Primitives Catalog + Pure Translator CrewAI architecture:
- Security lanes for all 9 crew agents + report_writer (fail-closed ApprovalGate, READONLY_BASH, SSRF redirect guard)
- Per-tenant DB/UI LLM provider bridge (ProviderConfig -> crewai.LLM)
- Exact 4-Crew wiring: design_crew (2), architect_crew (3), validation_crew (2), deploy_crew (2)
- Primitives catalog & tools (PFListPrimitivesTool, PFGetPrimitiveSchemaTool)
- BuildLabFlow E2E:
  * design_crew -> design_validator conflict retry -> spec_creator -> vuln_creator -> pure translator
  * lab_monitor bounded remediation loops: spec_error -> spec_creator, vulnerability_error -> vuln_creator
  * lab_monitor translator_error -> immediate stop + deployment_diagnosis report
- OperateLabFlow E2E:
  * initial deploy via validation_crew (lab_monitor -> lab_validator)
  * modify via deploy_crew (lab_manager feasibility + primitive hot_change -> deploy_operator -> lab_validator)
  * infeasible request refused before deploy_operator ever runs
- Independent report_writer grounding (no invented data)
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import yaml
from forge.models import DeploymentProfile, MachineSpec, NetworkSegment, NetworkSpec, OSSpec
from forge.validation import ProbeEvidence, ValidationReport

from core.approvals import ApprovalDecision, ApprovalGate
from core.events import EventEmitter, EventType
from crew.agents.report_writer import render_deterministic_report
from crew.crews import ArchitectCrew, DeployCrew, DesignCrew, ValidationCrew
from crew.flows import BuildLabFlow, OperateLabFlow
from crew.llm_bridge import CliLLM, build_llm, resolve_run_llms
from crew.schemas import (
    ChangePlan,
    ChangeStep,
    CTFDesign,
    DesignConflict,
    DesignValidationReport,
    ExecutionEvidence,
    ExecutionStepResult,
    InfraDesign,
    MonitorDiagnosis,
    SpecCreationResult,
    VulnCreationResult,
)
from crew.tools import PFBashTool, PFForgeTool, PFWebFetchTool
from crew.tools.primitive_tools import PFGetPrimitiveSchemaTool, PFListPrimitivesTool
from crew.toolsets import (
    DEPLOY_BASH_DENY,
    READONLY_BASH,
    ctf_designer_tools,
    design_validator_tools,
    lab_designer_tools,
    lab_manager_tools,
    lab_monitor_tools,
    report_writer_tools,
    spec_creator_tools,
    vuln_creator_tools,
)
from db.crypto import SecretCipher
from db.models import ProviderConfig
from db.states import ProviderKind

from .test_engine_v2 import sample_hybrid_spec

# --------------------------------------------------------------------------- Security Lanes & Primitives Tools


def test_agent_tool_lane_separation(tmp_path):
    assert {t.name for t in lab_designer_tools(tmp_path)} == {"read_file", "grep", "glob"}
    assert "bash" not in {t.name for t in ctf_designer_tools(tmp_path)}
    assert "write_file" not in {t.name for t in ctf_designer_tools(tmp_path)}

    # architect_crew lanes
    dv_names = {t.name for t in design_validator_tools(tmp_path)}
    assert {"list_primitives", "get_primitive_schema", "read_file"} <= dv_names
    assert not ({"write_file", "bash", "forge"} & dv_names)

    sc_names = {t.name for t in spec_creator_tools(tmp_path, "demo")}
    assert {"read_file", "write_file", "edit_file", "spec_schema_check"} == sc_names
    assert "spec_validate" not in sc_names  # no static blocking validation in translator path

    vc_names = {t.name for t in vuln_creator_tools(tmp_path, "demo")}
    assert {"list_primitives", "get_primitive_schema", "write_file", "edit_file"} <= vc_names
    assert not ({"bash", "forge"} & vc_names)

    # validation_crew: lab_monitor has forge + READONLY_BASH behind ApprovalGate
    mon_names = {t.name for t in lab_monitor_tools(tmp_path, "specs/demo.spec.yml")}
    assert {"forge", "bash", "read_file"} <= mon_names
    assert "write_file" not in mon_names

    # deploy_crew: lab_manager NEVER executes infra changes
    mgr_names = {t.name for t in lab_manager_tools(tmp_path)}
    assert {"state_diff", "list_primitives", "get_primitive_schema", "read_file"} <= mgr_names
    assert not ({"bash", "forge", "write_file", "compile_hot_change"} & mgr_names)

    # report_writer NEVER runs shell or forge
    rw_names = {t.name for t in report_writer_tools(tmp_path, lab_id="demo")}
    assert not ({"bash", "forge"} & rw_names)


def test_primitives_tools_expose_generic_actions_without_vulns():
    repo_root = Path(__file__).resolve().parents[2]
    listed = json.loads(PFListPrimitivesTool(repo_root)._run())
    ids = {p["id"] for p in listed}
    expected = {
        "install_software",
        "configure_software",
        "create_user",
        "create_group",
        "set_ad_permission",
        "add_group_member",
        "configure_spn",
        "configure_trust",
        "modify_registry",
        "configure_service",
        "configure_firewall",
        "create_scheduled_task",
        "set_file_permissions",
        "create_file",
        "expose_service",
        "configure_dns",
        "exec_script",
    }
    assert expected <= ids
    # Zero legacy vulnerability IDs in primitives catalog
    assert not ({"kerberoasting", "asreproast", "dcsync-acl", "adcs-esc1"} & ids)

    schema = json.loads(PFGetPrimitiveSchemaTool(repo_root)._run("configure_spn"))
    assert schema["category"] == "ad"
    assert "spns" in schema["params"]


def test_forge_tool_fail_closed_and_approval_events(tmp_path):
    events = []
    emitter = EventEmitter("run-1", "deploy-operator", lambda e: events.append(e))

    tool_no_gate = PFForgeTool(
        tmp_path,
        allowed_subcommands=["deploy"],
        spec_lock="specs/lab.spec.yml",
        emitter=emitter,
    )
    assert "fail closed" in tool_no_gate._run("deploy", ["specs/lab.spec.yml"]).lower()
    assert "only act on `specs/lab.spec.yml`" in tool_no_gate._run("deploy", ["specs/other.spec.yml"])
    assert "--out-dir" in tool_no_gate._run("deploy", ["specs/lab.spec.yml", "--out-dir", "/tmp/x"])

    gate_deny = ApprovalGate(
        run_id="run-1",
        agent="deploy-operator",
        approver=lambda _req: ApprovalDecision(approved=False, by="user:alice", comment="not yet"),
        emitter=emitter,
    )
    tool_deny = PFForgeTool(
        tmp_path,
        allowed_subcommands=["deploy"],
        spec_lock="specs/lab.spec.yml",
        approval_gate=gate_deny,
        emitter=emitter,
    )
    assert "denied" in tool_deny._run("deploy", ["specs/lab.spec.yml"]).lower()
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
    assert "refused:" in bash._run("printenv")
    assert not called_approval
    assert "exit code: 0" in bash._run("pwd")
    assert not called_approval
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


def test_tenant_llm_bridge_resolves_priority_and_decrypts_key(tmp_path):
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

    run_llms = resolve_run_llms([c_ollama, c_anth, c_disabled], cipher=cipher)
    assert run_llms.provider == "corp-claude"
    assert run_llms.model == "claude-sonnet-4-5"
    assert run_llms.llm.provider == "anthropic"
    assert run_llms.llm.api_key == "sk-ant-tenant-key"

    # CLI providers follow the exact same build_llm path, calling <bin> -p <prompt>
    fake_cli = tmp_path / "fake-cli"
    fake_cli.write_text("#!/bin/sh\necho \"args:$*\"\n", encoding="utf-8")
    fake_cli.chmod(0o755)
    from crew.llm_bridge import CLI_COMMANDS

    for kind in (ProviderKind.CLAUDE_CODE, ProviderKind.COPILOT, ProviderKind.ANTIGRAVITY):
        expected_extra = CLI_COMMANDS[kind][1]
        cfg = ProviderConfig(
            tenant_id="t1",
            name=f"cli-{kind.value}",
            kind=kind,
            enabled=True,
            priority=1,
            model="sonnet",
            base_url=str(fake_cli),
        )
        cli_llm = build_llm(cfg)
        assert isinstance(cli_llm, CliLLM)
        assert cli_llm.extra_args == expected_extra
        assert cli_llm.supports_function_calling() is False
        out = cli_llm.call([{"role": "user", "content": "ping"}])
        assert "-p ping" in out and "--model sonnet" in out


# --------------------------------------------------------------------------- Exact 4-Crew Instantiation


def test_crews_wire_exact_target_agents(tmp_path):
    # 1. design_crew: lab_designer + ctf_designer (2 agents)
    dc = DesignCrew(tmp_path, "demo-lab").crew()
    assert len(dc.agents) == 2
    assert len(dc.tasks) == 2

    # 2. architect_crew: design_validator + spec_creator + vuln_creator (3 agents)
    ac = ArchitectCrew(tmp_path, "demo-lab")
    assert len(ac.crew().agents) == 3
    assert len(ac.validator_crew().agents) == 1
    assert len(ac.spec_crew().agents) == 1
    assert len(ac.vuln_crew().agents) == 1

    # 3. validation_crew: lab_monitor + lab_validator (2 agents)
    vc = ValidationCrew(tmp_path, "specs/demo-lab.spec.yml", "demo-lab")
    assert len(vc.crew().agents) == 2
    assert len(vc.monitor_crew().agents) == 1
    assert len(vc.validator_crew().agents) == 1

    # 4. deploy_crew: lab_manager + deploy_operator (2 agents)
    dpc = DeployCrew(tmp_path, "specs/demo-lab.spec.yml", "demo-lab")
    assert len(dpc.crew().agents) == 2
    assert len(dpc.manager_crew().agents) == 1
    assert len(dpc.operator_crew().agents) == 1


# --------------------------------------------------------------------------- BuildLabFlow E2E


def _mini_infra(lab_id: str) -> InfraDesign:
    return InfraDesign(
        lab_id=lab_id,
        lab_name=f"Lab {lab_id}",
        summary="Hybrid lab",
        network=NetworkSpec(
            supernet="10.42.0.0/16",
            segments=[NetworkSegment(id="dmz", cidr="10.42.10.0/24")],
        ),
        machines=[
            MachineSpec(id="web01", os=OSSpec(family="linux", distro="ubuntu-24.04"), role="app-server", segment="dmz")
        ],
    )


def _mini_ctf() -> CTFDesign:
    return CTFDesign(scenario_name="Demo CTF", narrative="Find config leak")


def _write_primitive_spec(root: Path, lab_id: str) -> str:
    rel = f"specs/{lab_id}.spec.yml"
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    doc = sample_hybrid_spec()
    doc["metadata"]["id"] = lab_id
    # Replace vuln implementation with atomic primitives!
    doc["vulnerabilities"][0].pop("implementation", None)
    doc["vulnerabilities"][0]["steps"] = [
        {"primitive": "create_file", "target": "web01", "params": {"path": "/opt/portal/leak.txt", "content": "ok\n"}},
        {"primitive": "expose_service", "target": "web01", "params": {"service_name": "portal", "port": 8080}},
    ]
    p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return rel


def test_build_flow_design_conflict_loop_and_monitor_vuln_remediation(tmp_path):
    """Proves full 4-Crew orchestration:
    1. design_validator rejects attempt 1 -> loops back to design_crew -> attempt 2 compatible
    2. spec_creator + vuln_creator materialize primitive-based spec -> pure translator renders TF + Ansible
    3. lab_monitor hits vulnerability_error on deploy 1 -> triggers vuln_creator + re-translate -> deploy 2 succeeds
    4. lab_validator confirms live exploitability -> report_writer emits grounded validation report.
    """
    design_calls = 0
    vuln_calls = 0
    monitor_calls = 0

    def fake_design(lab_id, _req, _fb):
        nonlocal design_calls
        design_calls += 1
        return _mini_infra(lab_id), _mini_ctf()

    def fake_design_validator(_infra, _ctf):
        if design_calls == 1:
            return DesignValidationReport(
                lab_id="citadel-hybrid",
                compatible=False,
                conflicts=[
                    DesignConflict(
                        vulnerability_id="custom-ssti-leak",
                        control_or_component="firewall",
                        detail="Port 8080 blocked by baseline",
                        recommended_resolution="Expose 8080 inside supernet",
                    )
                ],
                summary="blocking conflict on attempt 1",
            )
        return DesignValidationReport(lab_id="citadel-hybrid", compatible=True, summary="compatible")

    def fake_spec_creator(_infra, _ctf, _fix):
        rel = _write_primitive_spec(tmp_path, "citadel-hybrid")
        return SpecCreationResult(lab_id="citadel-hybrid", spec_path=rel, summary="spec written")

    def fake_vuln_creator(_ctf, _fix):
        nonlocal vuln_calls
        vuln_calls += 1
        return VulnCreationResult(
            lab_id="citadel-hybrid",
            spec_path="specs/citadel-hybrid.spec.yml",
            primitives_used=["create_file", "expose_service"],
            summary=f"vulns built #{vuln_calls}",
        )

    def fake_monitor(_spec_rel):
        nonlocal monitor_calls
        monitor_calls += 1
        if monitor_calls == 1:
            return MonitorDiagnosis(
                lab_id="citadel-hybrid",
                deployed_ok=False,
                failure_category="vulnerability_error",
                failed_phase="05-vulnerabilities.yml",
                root_cause="Missing parent dir parameter",
                target_component="custom-ssti-leak",
            )
        return MonitorDiagnosis(lab_id="citadel-hybrid", deployed_ok=True, failure_category="none")

    def fake_validator(_spec_rel):
        return ValidationReport(
            lab_id="citadel-hybrid",
            spec_hash="abc",
            phase="post_deploy",
            overall_status="passed",
            summary="all checks passed",
        )

    flow = BuildLabFlow(
        tmp_path,
        "citadel-hybrid",
        "Build hybrid CTF",
        profile=DeploymentProfile(provider="aws", region="eu-west-1"),
        auto_deploy=True,
        design_runner=fake_design,
        design_validator_runner=fake_design_validator,
        spec_creator_runner=fake_spec_creator,
        vuln_creator_runner=fake_vuln_creator,
        monitor_runner=fake_monitor,
        validator_runner=fake_validator,
    )
    flow.kickoff()

    assert flow.state.status == "completed"
    assert design_calls == 2  # conflict feedback loop worked
    assert vuln_calls == 2    # lab_monitor vulnerability_error remediation loop worked
    assert monitor_calls == 2
    assert (tmp_path / flow.state.terraform_dir / "linux.tf").is_file()
    vulns_pb = (tmp_path / flow.state.ansible_dir / "playbooks" / "05-vulnerabilities.yml").read_text()
    assert "create_file" in vulns_pb and "expose_service" in vulns_pb
    assert (tmp_path / "generated" / "citadel-hybrid" / "reports" / "validation.md").is_file()


def test_build_flow_stops_on_translator_error_and_writes_diagnosis(tmp_path):
    """When lab_monitor classifies a failure as translator_error, it stops immediately without retrying agents."""
    monitor_calls = 0

    def fake_monitor(_spec_rel):
        nonlocal monitor_calls
        monitor_calls += 1
        return MonitorDiagnosis(
            lab_id="citadel-hybrid",
            deployed_ok=False,
            failure_category="translator_error",
            failed_phase="terraform validate",
            root_cause="Invalid HCL syntax in template",
            target_component="templates/terraform/aws/linux.tf",
        )

    flow = BuildLabFlow(
        tmp_path,
        "citadel-hybrid",
        "Build lab",
        auto_deploy=True,
        design_runner=lambda lid, _r, _f: (_mini_infra(lid), _mini_ctf()),
        design_validator_runner=lambda _i, _c: DesignValidationReport(lab_id="citadel-hybrid", compatible=True),
        spec_creator_runner=lambda _i, _c, _f: SpecCreationResult(
            lab_id="citadel-hybrid", spec_path=_write_primitive_spec(tmp_path, "citadel-hybrid")
        ),
        vuln_creator_runner=lambda _c, _f: VulnCreationResult(
            lab_id="citadel-hybrid", spec_path="specs/citadel-hybrid.spec.yml"
        ),
        monitor_runner=fake_monitor,
    )
    flow.kickoff()

    assert flow.state.status == "failed"
    assert monitor_calls == 1
    assert "translator_error" in flow.state.error
    assert flow.state.report["report_type"] == "deployment_diagnosis"
    assert (tmp_path / "generated" / "citadel-hybrid" / "reports" / "deployment_diagnosis.md").is_file()


def test_build_flow_deploy_and_validation_confirmation_gates_skip_to_reporting(tmp_path):
    from core.approvals import ApprovalDecision

    class _FakeGate:
        def __init__(self, decisions: dict[str, bool]) -> None:
            self.decisions = decisions
            self.calls: list[str] = []

        def request_sync(self, *, call_id, tool_name, arguments, reason):
            self.calls.append(tool_name)
            return ApprovalDecision(approved=self.decisions.get(tool_name, False), by="user:alice", comment="test")

    # 1) Deny deploy → skips deploy & validation, completes with lab_design report
    gate_deny_deploy = _FakeGate({"phase_deploy": False})
    monitor_called = False

    def should_not_monitor(_spec):
        nonlocal monitor_called
        monitor_called = True
        return MonitorDiagnosis(lab_id="citadel-hybrid", deployed_ok=True)

    flow1 = BuildLabFlow(
        tmp_path,
        "citadel-hybrid",
        "Build lab",
        auto_deploy=True,
        approval_gate=gate_deny_deploy,
        design_runner=lambda lid, _r, _f: (_mini_infra(lid), _mini_ctf()),
        design_validator_runner=lambda _i, _c: DesignValidationReport(lab_id="citadel-hybrid", compatible=True),
        spec_creator_runner=lambda _i, _c, _f: SpecCreationResult(
            lab_id="citadel-hybrid", spec_path=_write_primitive_spec(tmp_path, "citadel-hybrid")
        ),
        vuln_creator_runner=lambda _c, _f: VulnCreationResult(
            lab_id="citadel-hybrid", spec_path="specs/citadel-hybrid.spec.yml"
        ),
        monitor_runner=should_not_monitor,
    )
    flow1.kickoff()
    assert flow1.state.status == "completed"
    assert flow1.state.deploy_skipped is True
    assert flow1.state.validation_skipped is True
    assert not monitor_called
    assert gate_deny_deploy.calls == ["phase_deploy"]
    assert flow1.state.report is not None

    # 2) Approve deploy, deny validation → runs deploy, skips validation, completes with report
    gate_deny_val = _FakeGate({"phase_deploy": True, "phase_validation": False})
    val_called = False

    def should_not_validate(_spec):
        nonlocal val_called
        val_called = True
        raise AssertionError("validator should not run when denied")

    flow2 = BuildLabFlow(
        tmp_path,
        "citadel-hybrid",
        "Build lab",
        auto_deploy=True,
        approval_gate=gate_deny_val,
        design_runner=lambda lid, _r, _f: (_mini_infra(lid), _mini_ctf()),
        design_validator_runner=lambda _i, _c: DesignValidationReport(lab_id="citadel-hybrid", compatible=True),
        spec_creator_runner=lambda _i, _c, _f: SpecCreationResult(
            lab_id="citadel-hybrid", spec_path=_write_primitive_spec(tmp_path, "citadel-hybrid")
        ),
        vuln_creator_runner=lambda _c, _f: VulnCreationResult(
            lab_id="citadel-hybrid", spec_path="specs/citadel-hybrid.spec.yml"
        ),
        monitor_runner=lambda _s: MonitorDiagnosis(lab_id="citadel-hybrid", deployed_ok=True),
        validator_runner=should_not_validate,
    )
    flow2.kickoff()
    assert flow2.state.status == "completed"
    assert flow2.state.deploy_skipped is False
    assert flow2.state.validation_skipped is True
    assert not val_called
    assert gate_deny_val.calls == ["phase_deploy", "phase_validation"]
    assert flow2.state.report is not None


def test_build_flow_repairs_invalid_spec_schema_via_bounded_retry(tmp_path):
    from types import SimpleNamespace

    from core.events import EventEmitter
    from crew.callbacks import make_step_callback, make_task_callback

    seen_events = []
    emitter = EventEmitter("run-test", "lab-creator", lambda ev: seen_events.append(ev))
    attempts = 0

    def flaky_spec_creator(_infra, _ctf, fix_ctx):
        nonlocal attempts
        attempts += 1
        spec_dir = tmp_path / "specs"
        spec_dir.mkdir(parents=True, exist_ok=True)
        if attempts == 1:
            (spec_dir / "citadel-hybrid.spec.yml").write_text("scenario:\n  name: wrong-schema\n", encoding="utf-8")
            return SpecCreationResult(lab_id="citadel-hybrid", spec_path="specs/citadel-hybrid.spec.yml")
        assert "schema_validation_error" in fix_ctx
        return SpecCreationResult(
            lab_id="citadel-hybrid", spec_path=_write_primitive_spec(tmp_path, "citadel-hybrid")
        )

    flow = BuildLabFlow(
        tmp_path,
        "citadel-hybrid",
        "Build lab",
        auto_deploy=False,
        emitter=emitter,
        design_runner=lambda lid, _r, _f: (_mini_infra(lid), _mini_ctf()),
        design_validator_runner=lambda _i, _c: DesignValidationReport(lab_id="citadel-hybrid", compatible=True),
        spec_creator_runner=flaky_spec_creator,
        vuln_creator_runner=lambda _c, _f: VulnCreationResult(
            lab_id="citadel-hybrid", spec_path="specs/citadel-hybrid.spec.yml"
        ),
    )
    flow.kickoff()

    assert flow.state.status == "completed"
    assert attempts == 2
    assert flow.state.translate_attempt == 2
    assert flow.state.error == ""

    # Callbacks emit assistant_message events cleanly
    step_cb = make_step_callback(emitter, None, phase="design")
    task_cb = make_task_callback(emitter, None, phase="design")
    assert step_cb is not None and task_cb is not None
    step_cb(SimpleNamespace(tool="read_file", tool_input="specs/schema/lab-spec-v2.schema.json", result="ok"))
    task_cb(SimpleNamespace(agent="lab_designer", name="design_infrastructure", raw="done"))
    assert any("read_file" in (e.data.get("content") or "") for e in seen_events)
    assert any(
        e.data.get("crew_agent") == "lab_designer" and e.data.get("task_name") == "design_infrastructure"
        for e in seen_events
    )


def test_build_flow_saves_checkpoints_and_resumes_from_architecture(tmp_path):
    from core.checkpoints import load_build_checkpoint, resumable_phases

    design_calls = 0

    def counting_design(lid, _r, _f):
        nonlocal design_calls
        design_calls += 1
        return _mini_infra(lid), _mini_ctf()

    # Run 1: design succeeds (saves checkpoint), spec_creator crashes -> stops in architecture
    def broken_spec(_i, _c, _f):
        raise RuntimeError("simulated spec_creator failure")

    flow1 = BuildLabFlow(
        tmp_path,
        "citadel-hybrid",
        "Build lab",
        auto_deploy=False,
        design_runner=counting_design,
        design_validator_runner=lambda _i, _c: DesignValidationReport(lab_id="citadel-hybrid", compatible=True),
        spec_creator_runner=broken_spec,
    )
    flow1.kickoff()
    assert flow1.state.status == "failed"
    assert design_calls == 1

    ck = load_build_checkpoint(tmp_path, "citadel-hybrid")
    assert ck is not None and "design" in ck["completed_phases"]
    avail = resumable_phases(tmp_path, "citadel-hybrid")
    assert avail["design"] is True and avail["architecture"] is True and avail["deploy"] is False

    # Run 2: resume from architecture -> MUST NOT re-run design_crew!
    flow2 = BuildLabFlow(
        tmp_path,
        "citadel-hybrid",
        "",
        start_from_phase="architecture",
        auto_deploy=False,
        design_runner=counting_design,
        spec_creator_runner=lambda _i, _c, _f: SpecCreationResult(
            lab_id="citadel-hybrid", spec_path=_write_primitive_spec(tmp_path, "citadel-hybrid")
        ),
        vuln_creator_runner=lambda _c, _f: VulnCreationResult(
            lab_id="citadel-hybrid", spec_path="specs/citadel-hybrid.spec.yml"
        ),
    )
    flow2.kickoff()
    assert flow2.state.status == "completed"
    assert design_calls == 1  # design was restored from checkpoint, NOT re-run!
    ck2 = load_build_checkpoint(tmp_path, "citadel-hybrid")
    assert ck2 is not None and "architecture" in ck2["completed_phases"]
    assert resumable_phases(tmp_path, "citadel-hybrid")["deploy"] is True


# --------------------------------------------------------------------------- OperateLabFlow E2E


def test_operate_flow_infeasible_change_never_calls_deploy_operator(tmp_path):
    spec_rel = _write_primitive_spec(tmp_path, "citadel-hybrid")
    operator_called = False

    def fake_manager(_ctx):
        return ChangePlan(
            plan_id="plan-inf-1",
            lab_id="citadel-hybrid",
            request_summary="Expose RDP to 0.0.0.0/0",
            feasible=False,
            infeasibility_reason="Violates vpn-only isolation invariant",
            change_kind="noop",
            conflicts_and_risks=["Direct internet exposure forbidden"],
        )

    def fake_operator(_plan):
        nonlocal operator_called
        operator_called = True
        raise AssertionError("deploy_operator must never run on an infeasible ChangePlan")

    flow = OperateLabFlow(
        tmp_path,
        spec_rel,
        mode="modify",
        change_request="Expose RDP publicly",
        manager_runner=fake_manager,
        operator_runner=fake_operator,
    )
    flow.kickoff()

    assert flow.state.status == "refused"
    assert not operator_called
    assert "vpn-only" in flow.state.error


def test_operate_flow_primitive_hot_change_and_revalidation(tmp_path):
    spec_rel = _write_primitive_spec(tmp_path, "citadel-hybrid")
    lab_dir = tmp_path / "generated" / "citadel-hybrid"
    lab_dir.mkdir(parents=True, exist_ok=True)
    (lab_dir / "terraform-outputs.json").write_text(
        json.dumps({"hosts": {"web01": "10.42.10.10", "dc01": "10.42.20.10"}}), encoding="utf-8"
    )

    def fake_manager(_ctx):
        return ChangePlan(
            plan_id="plan-prim-1",
            lab_id="citadel-hybrid",
            request_summary="Add a new debug file via create_file primitive",
            feasible=True,
            change_kind="hot_only",
            steps=[
                ChangeStep(
                    id="step-1",
                    scope="hot_change",
                    target="web01",
                    action="primitive_action",
                    primitive="create_file",
                    params={"path": "/opt/portal/debug.conf", "content": "DEBUG=1\n"},
                    description="Create debug config",
                )
            ],
            requires_human_approval=False,
        )

    def fake_operator(plan):
        return ExecutionEvidence(
            plan_id=plan.plan_id,
            lab_id="citadel-hybrid",
            overall_status="succeeded",
            step_results=[
                ExecutionStepResult(step_id="step-1", scope="hot_change", action="primitive_action", status="succeeded", exit_code=0)
            ],
            summary="Primitive hot-change applied",
        )

    def pass_probe(probe, _parsed, _dir):
        return ProbeEvidence(
            probe_id=probe.id, level=probe.level, target=probe.target, driver=probe.driver, status="passed", summary="ok"
        )

    flow = OperateLabFlow(
        tmp_path,
        spec_rel,
        mode="modify",
        change_request="Add debug file",
        probe_runner=pass_probe,
        manager_runner=fake_manager,
        operator_runner=fake_operator,
    )
    flow.kickoff()

    assert flow.state.status == "completed"
    assert flow.state.final_validation["overall_status"] == "passed"
    assert flow.state.report["report_type"] == "configuration_change"


def test_deploy_operator_is_told_the_gate_already_approved(tmp_path, monkeypatch):
    """Regression: the operator refused an APPROVED plan because it never saw the gate's
    verdict and hunted for an on-disk approval artifact. The flow must hand the decision
    (approver + 'already approved, do not seek an artifact') to the operator crew."""
    from types import SimpleNamespace

    import crew.flows.operate_flow as of

    spec_rel = _write_primitive_spec(tmp_path, "citadel-hybrid")
    lab_dir = tmp_path / "generated" / "citadel-hybrid"
    lab_dir.mkdir(parents=True, exist_ok=True)
    (lab_dir / "terraform-outputs.json").write_text(
        json.dumps({"hosts": {"web01": "10.42.10.10"}}), encoding="utf-8"
    )

    def fake_manager(ctx):
        return ChangePlan(
            plan_id="plan-appr-1",
            lab_id=ctx["lab_id"],
            request_summary="Drop a beacon on web01",
            feasible=True,
            change_kind="hot_only",
            steps=[
                ChangeStep(id="s1", scope="hot_change", target="web01", action="primitive_action",
                           primitive="create_file", params={"path": "/opt/x", "content": "y\n"}, description="x")
            ],
            requires_human_approval=True,
        )

    captured: dict = {}

    class _FakeOperatorCrew:
        def kickoff(self, *, inputs):
            captured.update(inputs)
            return SimpleNamespace(pydantic=ExecutionEvidence(
                plan_id="plan-appr-1", lab_id="citadel-hybrid", overall_status="succeeded",
                step_results=[ExecutionStepResult(step_id="s1", scope="hot_change", action="primitive_action", status="succeeded", exit_code=0)],
                summary="done"))

    class _FakeDeployCrew:
        def __init__(self, *a, **k): ...
        def operator_crew(self): return _FakeOperatorCrew()

    monkeypatch.setattr(of, "DeployCrew", _FakeDeployCrew)

    gate = ApprovalGate(
        run_id="r1", agent="deploy_operator",
        approver=lambda _req: ApprovalDecision(approved=True, by="user:david", comment="go"),
    )
    flow = OperateLabFlow(
        tmp_path, spec_rel, mode="modify", change_request="Drop a beacon on web01",
        probe_runner=lambda p, _parsed, _dir: ProbeEvidence(
            probe_id=p.id, level=p.level, target=p.target, driver=p.driver, status="passed", summary="ok"),
        manager_runner=fake_manager, approval_gate=gate,
    )
    flow.kickoff()

    assert flow.state.status == "completed"
    note = captured.get("approval_note", "")
    assert "user:david" in note and "plan-appr-1" in note
    assert "already approved" in note.lower() and "artifact" in note.lower()


def test_report_writer_never_invents_missing_evidence():
    rep = render_deterministic_report(
        "validation",
        "citadel-hybrid",
        {"final_validation": {"overall_status": "partially_satisfied"}, "execution_evidence": None},
    )
    assert "final_validation" in rep.evidence_sources
    assert "execution_evidence" in rep.unverified_gaps
    assert "not invented" in rep.markdown
