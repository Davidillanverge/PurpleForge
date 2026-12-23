"""Tests for the refactored deterministic engine (LabSpec v2, ArtifactResolver,
Infra/Config Generators, Hot Changes, 3-Level Validation, Desired vs Actual State)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
import yaml

from forge.artifacts import ArtifactResolutionError, ArtifactResolver
from forge.config import HotChangeStep, generate_configuration, generate_hot_change_playbook
from forge.infra import generate_infrastructure
from forge.models import DeploymentProfile, LabSpecV2, PrimitiveStep
from forge.secrets import derive_secrets
from forge.spec import SpecValidationError, parse_spec
from forge.state import discover_actual_state, load_actual_state, reconcile_states, save_actual_state
from forge.validation import ProbeEvidence, ValidationExecutor


def sample_hybrid_spec() -> dict:
    """Provider-independent LabSpec v2: Linux DMZ web app + Windows AD DC + open-world vulns."""
    return {
        "schema_version": "2.0",
        "metadata": {
            "id": "citadel-hybrid",
            "name": "Citadel Hybrid Linux-to-AD CTF",
            "difficulty": "medium",
            "seed": 4242,
        },
        "network": {
            "isolation": "vpn-only",
            "supernet": "10.42.0.0/16",
            "segments": [
                {"id": "dmz", "cidr": "10.42.10.0/24", "vlan_id": 100, "purpose": "web"},
                {"id": "corp", "cidr": "10.42.20.0/24", "vlan_id": 110, "purpose": "ad"},
            ],
            "routing_rules": [
                {"from_segment": "dmz", "to_segment": "corp", "allowed_ports": [88, 389, 445], "protocol": "tcp"}
            ],
        },
        "active_directory": {
            "domains": [
                {
                    "fqdn": "citadel.local",
                    "netbios": "CITADEL",
                    "functional_level": "2016",
                    "ous": ["OU=IT,DC=citadel,DC=local"],
                }
            ],
            "principals": {
                "groups": [{"name": "WebOps", "domain": "citadel.local", "ou": "OU=IT,DC=citadel,DC=local"}],
                "users": [
                    {
                        "username": "j.vance",
                        "domain": "citadel.local",
                        "groups": ["Domain Users"],
                        "password_policy": "generated_strong",
                    },
                    {
                        "username": "svc_backup",
                        "domain": "citadel.local",
                        "groups": ["WebOps"],
                        "password_policy": "crackable_wordlist",
                        "spns": ["MSSQLSvc/dc01.citadel.local:1433"],
                    },
                ],
                "acls": [
                    {
                        "principal": "svc_backup",
                        "target": "DC=citadel,DC=local",
                        "rights": ["ExtendedRight"],
                    }
                ],
            },
        },
        "machines": [
            {
                "id": "web01",
                "os": {"family": "linux", "distro": "ubuntu-24.04"},
                "role": "app-server",
                "segment": "dmz",
                "ip": "10.42.10.10",
                "packages": ["python3", "nginx"],
                "services": [
                    {"name": "portal-app", "type": "web-app", "ports": [8080], "artifact_ref": "portal-src"}
                ],
                "local_users": [{"username": "webadmin", "groups": ["www-data"]}],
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
        "artifacts": [
            {
                "id": "portal-src",
                "kind": "inline_files",
                "target_machines": ["web01"],
                "destination": "/opt/portal",
                "files": [{"path": "app.py", "content": "print('portal')\n"}],
            }
        ],
        "defense": {
            "profile": "realistic",
            "on_conflict": "exclude-control",
            "hardening": {"baseline": "cis-l1", "controls": {"smb_signing": "enforce"}},
        },
        "vulnerabilities": [
            {
                "id": "custom-ssti-leak",
                "name": "Novel SSTI exposing AD credentials",
                "severity": "high",
                "mitre_attack": ["T1190", "T1552.001"],
                "targets": ["web01"],
                "depends_on": ["machine:web01", "service:web01:portal-app", "ad_user:j.vance"],
                "change_scope": "hot_change",
                "neutralized_by": [],
                "mitigate": {"summary": "Avoid rendering untrusted templates and remove plaintext env credentials."},
                "steps": [
                    {
                        "primitive": "exec_script",
                        "target": "web01",
                        "params": {
                            "script": "echo 'AD_USER=j.vance' > /etc/portal.env",
                            "rollback_script": "rm -f /etc/portal.env",
                            "justification": "Test script step",
                        },
                    }
                ],
                "validation": {
                    "config_checks": [
                        {
                            "id": "cfg-portal-env",
                            "target": "web01",
                            "driver": "ssh_bash",
                            "command": "test -f /etc/portal.env",
                            "expect_exit_code": 0,
                        }
                    ],
                    "scenario_checks": [
                        {
                            "id": "scn-ssti-eval",
                            "target": "web01",
                            "driver": "http_probe",
                            "url": "http://10.42.10.10:8080/?q={{7*7}}",
                            "expect_status": 200,
                            "expect_body_contains": "49",
                        }
                    ],
                },
            },
            {
                "id": "custom-ad-kerb-dcsync",
                "name": "Custom Kerberoast + DCSync escalation",
                "severity": "critical",
                "mitre_attack": ["T1558.003", "T1003.006"],
                "targets": ["dc01"],
                "depends_on": ["ad_user:svc_backup"],
                "change_scope": "hot_change",
                "neutralized_by": ["hardening.controls.smb_signing"],
                "mitigate": {"summary": "Use gMSA and remove replication ACE."},
                "steps": [
                    {
                        "primitive": "configure_spn",
                        "target": "dc01",
                        "params": {
                            "domain": "citadel.local",
                            "account": "svc_backup",
                            "spns": ["MSSQLSvc/dc01.citadel.local:1433"],
                        },
                    }
                ],
                "validation": {
                    "config_checks": [
                        {
                            "id": "cfg-spn-present",
                            "target": "dc01",
                            "driver": "winrm_ps",
                            "command": "Get-ADUser svc_backup -Properties ServicePrincipalNames",
                            "expect_output_contains": "MSSQLSvc",
                        }
                    ],
                    "scenario_checks": [
                        {
                            "id": "scn-kerb-ticket",
                            "target": "dc01",
                            "driver": "kerberoast_probe",
                            "params": {"user": "svc_backup"},
                        }
                    ],
                },
            },
        ],
        "attack_chains": [
            {
                "id": "main-chain",
                "name": "Web to DA",
                "difficulty": "medium",
                "initial_access": "HTTP on web01:8080",
                "objective": "Compromise citadel.local",
                "flags": [
                    {"id": "flag-user", "machine": "web01", "path": "/home/webadmin/user.txt", "stage": "s1"},
                    {"id": "flag-root", "machine": "dc01", "path": "C:\\root.txt", "stage": "s2"},
                ],
                "stages": [
                    {"id": "s1", "order": 1, "title": "SSTI Foothold", "vulnerability_ref": "custom-ssti-leak"},
                    {"id": "s2", "order": 2, "title": "AD Escalation", "vulnerability_ref": "custom-ad-kerb-dcsync"},
                ],
            }
        ],
    }


def test_parse_spec_v2_hybrid_and_reconciliation():
    parsed = parse_spec(sample_hybrid_spec())
    assert parsed.spec.metadata.id == "citadel-hybrid"
    assert parsed.resolved_ips == {"web01": "10.42.10.10", "dc01": "10.42.20.10"}
    assert parsed.management_cidr == "10.42.0.0/24"
    assert parsed.bastion_ip == "10.42.0.10"
    # Generic reconciliation excluded smb_signing to preserve custom-ad-kerb-dcsync
    assert parsed.reconciliation.resolved_controls["smb_signing"] == "disable"
    assert len(parsed.reconciliation.excluded_controls) == 1
    assert "custom-ssti-leak" in parsed.dependency_graph
    assert "properties" in LabSpecV2.model_json_schema()


def test_parse_spec_rejects_bad_os_driver_and_conflicts():
    bad = sample_hybrid_spec()
    bad["defense"]["on_conflict"] = "fail"
    with pytest.raises(SpecValidationError) as exc:
        parse_spec(bad)
    joined = "\n".join(exc.value.errors)
    assert "on_conflict=fail" in joined


def test_parse_spec_pure_linux_without_ad_and_auto_ip():
    raw = {
        "schema_version": "2.0",
        "metadata": {"id": "linux-only", "name": "Linux Only CTF"},
        "network": {"supernet": "10.99.0.0/16", "segments": [{"id": "apps", "cidr": "10.99.1.0/24"}]},
        "machines": [
            {"id": "box01", "os": {"family": "linux", "distro": "debian-12"}, "role": "standalone", "segment": "apps"}
        ],
    }
    parsed = parse_spec(raw)
    assert parsed.resolved_ips["box01"] == "10.99.1.50"
    assert parsed.spec.active_directory is None


def test_artifact_resolver_inline_and_security(tmp_path):
    parsed = parse_spec(sample_hybrid_spec())
    resolver = ArtifactResolver(tmp_path)
    out = tmp_path / "generated" / "citadel-hybrid"
    resolved = resolver.resolve_all(parsed.spec, out)
    assert len(resolved) == 1
    assert resolved[0].verified
    assert (out / "artifacts" / "portal-src" / "app.py").is_file()
    assert (out / "artifacts" / "manifest.json").is_file()

    # Path traversal rejected
    bad = sample_hybrid_spec()
    bad["artifacts"][0]["files"][0]["path"] = "../../etc/passwd"
    with pytest.raises(ArtifactResolutionError, match="unsafe inline file path"):
        resolver.resolve_all(parse_spec(bad).spec, out)

    # Non-HTTPS URL rejected
    bad2 = sample_hybrid_spec()
    bad2["artifacts"].append(
        {
            "id": "bad-http",
            "kind": "http_file",
            "target_machines": ["web01"],
            "destination": "/opt/x",
            "source": "http://example.com/pkg.tar.gz",
        }
    )
    with pytest.raises(ArtifactResolutionError, match="only https://"):
        resolver.resolve_all(parse_spec(bad2).spec, out, dry_run=True)


def test_deterministic_infra_and_config_generation_plus_hot_change(tmp_path):
    parsed = parse_spec(sample_hybrid_spec())
    profile = DeploymentProfile(provider="aws", region="eu-west-1", auto_shutdown="20:00 Europe/Madrid")

    # Determinism: two independent runs with the same seed produce byte-identical secrets & config
    out1 = tmp_path / "run1"
    out2 = tmp_path / "run2"
    s1 = derive_secrets(parsed.spec)
    s2 = derive_secrets(parsed.spec)
    assert s1 == s2

    a1 = ArtifactResolver(tmp_path).resolve_all(parsed.spec, out1)
    a2 = ArtifactResolver(tmp_path).resolve_all(parsed.spec, out2)
    tf1 = generate_infrastructure(parsed, profile, out1, secrets=s1)
    cfg1 = generate_configuration(parsed, a1, out1, secrets=s1)
    cfg2 = generate_configuration(parsed, a2, out2, secrets=s2)

    assert (tf1 / "linux.tf").is_file()
    tfvars = json.loads((tf1 / "terraform.tfvars.json").read_text())
    assert [m["name"] for m in tfvars["machines"]] == ["dc01"]
    assert [m["name"] for m in tfvars["linux_machines"]] == ["web01"]

    # Mandated ordering: hardening (04) before vulnerabilities (05) before flags (06)
    site = yaml.safe_load((cfg1 / "playbooks" / "site.yml").read_text())
    imports = [x["import_playbook"] for x in site]
    assert imports.index("04-defense-hardening.yml") < imports.index("05-vulnerabilities.yml") < imports.index("06-flags.yml")

    # Byte-identical site + vulnerabilities across runs (invariant #5)
    assert (cfg1 / "playbooks" / "05-vulnerabilities.yml").read_bytes() == (
        cfg2 / "playbooks" / "05-vulnerabilities.yml"
    ).read_bytes()

    # Incremental hot-change playbook + rollback generation
    apply_pb, rb_pb = generate_hot_change_playbook(
        "hc-001",
        [
            HotChangeStep(
                id="add-debug-flag",
                target_machine="web01",
                description="Write hot config",
                primitive="exec_script",
                params={
                    "script": "echo 'DEBUG=1' > /etc/portal-debug.conf",
                    "rollback_script": "rm -f /etc/portal-debug.conf",
                    "justification": "Test hot-change script",
                },
            )
        ],
        parsed,
        out1,
    )
    assert apply_pb.is_file() and rb_pb.is_file()
    assert "DEBUG=1" in apply_pb.read_text()
    assert "rm -f /etc/portal-debug.conf" in rb_pb.read_text()


def test_validation_executor_and_state_drift_reconciliation(tmp_path):
    parsed = parse_spec(sample_hybrid_spec())
    lab_dir = tmp_path / "generated" / "citadel-hybrid"

    # 1. Before deployment: drift reports infra_change required
    drift0 = reconcile_states(parsed, discover_actual_state(lab_dir, parsed))
    assert not drift0.deployed and drift0.requires_infra_change and not drift0.in_sync

    # 2. Simulate deployed lab with one failed scenario check -> hot_change drift!
    lab_dir.mkdir(parents=True, exist_ok=True)
    (lab_dir / "terraform-outputs.json").write_text(
        json.dumps({"hosts": {"web01": "10.42.10.10", "dc01": "10.42.20.10"}}), encoding="utf-8"
    )

    def mixed_probe(probe, _parsed, _dir):
        status = "failed" if probe.id == "scn-ssti-eval" else "passed"
        return ProbeEvidence(
            probe_id=probe.id,
            level=probe.level,
            target=probe.target,
            driver=probe.driver,
            status=status,
            summary=f"mock {status}",
        )

    val = ValidationExecutor(lab_dir, parsed, probe_runner=mixed_probe).run(phase="initial")
    assert val.overall_status == "partially_satisfied"
    v_ssti = next(v for v in val.vulnerabilities if v.vulnerability_id == "custom-ssti-leak")
    assert v_ssti.config_status == "passed" and v_ssti.scenario_status == "failed"
    assert v_ssti.overall_status == "partially_satisfied"

    snap = discover_actual_state(lab_dir, parsed, validation=val, provider="aws")
    save_actual_state(lab_dir, snap)
    assert load_actual_state(lab_dir) is not None

    drift1 = reconcile_states(parsed, snap, validation=val)
    assert drift1.deployed and not drift1.in_sync
    assert drift1.requires_hot_change and not drift1.requires_infra_change
    assert any(i.resource == "vulnerability:custom-ssti-leak" for i in drift1.items)


def test_v2_cli_check_generate_guardrail_and_real_defense_roles(tmp_path):
    """End-to-end pure v3 CLI: check -> generate (all 3 providers) -> guardrail -> state."""
    from types import SimpleNamespace

    from forge.cli import cmd_check, cmd_generate, cmd_guardrail, cmd_state

    spec_path = tmp_path / "citadel-hybrid.spec.yml"
    spec_path.write_text(yaml.safe_dump(sample_hybrid_spec(), sort_keys=False), encoding="utf-8")
    assert cmd_check(SimpleNamespace(spec=str(spec_path))) == 0

    for provider in ("aws", "azure", "proxmox"):
        out = tmp_path / f"out-{provider}"
        rc = cmd_generate(
            SimpleNamespace(spec=str(spec_path), profile=None, provider=provider, region=None, out_dir=str(out), plan=False)
        )
        assert rc == 0
        assert cmd_guardrail(SimpleNamespace(spec=str(spec_path), out_dir=str(out))) == 0
        assert (out / "lab-manifest-v2.json").is_file()
        assert (out / "deployment-profile.json").is_file()
        assert (out / "deploy.sh").is_file() and (out / "teardown.sh").is_file() and (out / "reset.sh").is_file()
        assert (out / "ansible" / "ansible.cfg").is_file()
        assert (out / "ansible" / "playbooks" / "00-ad-topology.yml").is_file()
        assert (out / "ansible" / "playbooks" / "02-artifacts.yml").is_file()
        defense_text = (out / "ansible" / "playbooks" / "04-defense-hardening.yml").read_text(encoding="utf-8")
        assert "pf_controls" in defense_text
        assert "pf_controls_laps: true" in defense_text
        assert cmd_state(SimpleNamespace(spec=str(spec_path), out_dir=str(out))) == 0


def test_state_discovery_merges_windows_and_linux_terraform_outputs(tmp_path):
    parsed = parse_spec(sample_hybrid_spec())
    lab_dir = tmp_path / "gen"
    lab_dir.mkdir(parents=True)
    (lab_dir / "terraform-outputs.json").write_text(
        json.dumps(
            {
                "windows_hosts": {"value": {"dc01": "10.42.20.10"}},
                "linux_hosts": {"value": {"web01": "10.42.10.10"}},
                "bastion_public_ip": {"value": "198.51.100.5"},
            }
        ),
        encoding="utf-8",
    )
    snap = discover_actual_state(lab_dir, parsed)
    assert snap.deployed is True
    assert snap.bastion_ip == "198.51.100.5"
    assert snap.machines["dc01"].ip == "10.42.20.10"
    assert snap.machines["web01"].ip == "10.42.10.10"


def test_primitives_catalog_compiles_all_generic_actions_and_hot_change(tmp_path):
    from forge.primitives import compile_primitive_rollback, compile_primitive_step, list_primitives

    prims = list_primitives()
    assert len(prims) >= 20

    # Sample compilation across every category (Windows + Linux)
    cases = [
        ("install_software", {"name": "nginx"}, "linux", "ansible.builtin.package"),
        ("configure_software", {"config_path": "/etc/app.ini", "format": "ini", "section": "s", "option": "k", "value": "v"}, "linux", "community.general.ini_file"),
        ("create_user", {"domain": "corp.local", "username": "svc-app", "dont_require_preauth": True}, "windows", "ansible.windows.win_shell"),
        ("create_group", {"domain": "corp.local", "name": "Ops"}, "windows", "ansible.windows.win_shell"),
        ("add_group_member", {"domain": "corp.local", "group": "Ops", "members": ["svc-app"]}, "windows", "ansible.windows.win_shell"),
        ("set_ad_permission", {"domain": "corp.local", "principal": "svc-app", "target_dn": "DC=corp,DC=local", "rights": ["GenericAll"]}, "windows", "ansible.windows.win_shell"),
        ("configure_spn", {"domain": "corp.local", "account": "svc-app", "spns": ["HTTP/app.corp.local"]}, "windows", "ansible.windows.win_shell"),
        ("configure_trust", {"source_domain": "a.local", "target_domain": "b.local"}, "windows", "ansible.windows.win_shell"),
        ("modify_registry", {"path": "HKLM:\\SOFTWARE\\Test", "name": "Flag", "data": 1, "type": "dword"}, "windows", "ansible.windows.win_regedit"),
        ("configure_service", {"name": "CorpSvc", "bin_path": "C:\\Corp App\\svc.exe", "state": "started"}, "windows", "ansible.windows.win_service"),
        ("configure_firewall", {"rule_name": "Allow8080", "local_port": "8080"}, "windows", "community.windows.win_firewall_rule"),
        ("create_scheduled_task", {"name": "Maint", "executable": "powershell.exe"}, "windows", "community.windows.win_scheduled_task"),
        ("set_file_permissions", {"path": "C:\\Corp App", "principal": "Authenticated Users", "rights": "Modify"}, "windows", "ansible.windows.win_acl"),
        ("create_file", {"path": "/opt/portal/test.txt", "content": "hi"}, "linux", "ansible.builtin.copy"),
        ("expose_service", {"service_name": "portal", "port": 8080}, "windows", "community.windows.win_firewall_rule"),
        ("configure_dns", {"zone": "corp.local", "record_name": "portal", "value": "10.42.10.10"}, "windows", "ansible.windows.win_shell"),
    ]
    for pid, params, os_fam, expected_mod in cases:
        tasks = compile_primitive_step(pid, params, label=f"t:{pid}", os_family=os_fam)
        assert tasks and any(expected_mod in t for t in tasks), (pid, tasks)

    # Rollback compilation for create_file
    rb = compile_primitive_rollback("create_file", {"path": "/opt/portal/test.txt"}, label="rb", os_family="linux")
    assert rb and rb[0]["ansible.builtin.file"]["state"] == "absent"

    # Primitive-based hot-change playbook generation
    parsed = parse_spec(sample_hybrid_spec())
    apply_pb, rb_pb = generate_hot_change_playbook(
        "prim-hc-1",
        [
            HotChangeStep(
                id="create-cfg",
                target_machine="web01",
                description="Write config via create_file primitive",
                primitive="create_file",
                params={"path": "/opt/portal/hot.conf", "content": "ENABLED=true\n"},
            )
        ],
        parsed,
        tmp_path,
    )
    assert "ENABLED=true" in apply_pb.read_text()
    assert "absent" in rb_pb.read_text()


def test_pure_translator_translates_without_static_validation(tmp_path):
    """Pure translator emits Terraform + Ansible directly without blocking on static semantic/conflict rules."""
    from forge.translator import translate_lab

    doc = sample_hybrid_spec()
    # Deliberately set on_conflict=fail with a conflicting control AND a custom non-ATT&CK label:
    # parse_spec (static checker) would reject this, but translate_lab MUST translate without static validation!
    doc["defense"]["on_conflict"] = "fail"
    doc["defense"]["hardening"]["controls"] = {"smb_signing": "enforce"}
    doc["vulnerabilities"][0]["neutralized_by"] = ["hardening.controls.smb_signing"]
    doc["vulnerabilities"][0]["mitre_attack"] = ["CUSTOM-TECH"]
    doc["vulnerabilities"][0].pop("implementation", None)
    doc["vulnerabilities"][0]["steps"] = [
        {"primitive": "create_file", "target": "web01", "params": {"path": "/opt/portal/x.txt", "content": "v\n"}}
    ]

    out_dir = tmp_path / "translated"
    res = translate_lab(doc, DeploymentProfile(provider="aws", region="eu-west-1"), out_dir)
    assert (res.terraform_dir / "terraform.tfvars.json").is_file()
    assert (res.ansible_dir / "playbooks" / "05-vulnerabilities.yml").is_file()
    assert "create_file" in (res.ansible_dir / "playbooks" / "05-vulnerabilities.yml").read_text()




def test_lab_report_ends_with_the_cloud_account_guide(tmp_path):
    from crew.agents.report_writer import run_report_writer
    from forge.deploy_guide import REPORT_HEADING

    lab = tmp_path / "generated" / "mini-lab"
    lab.mkdir(parents=True)
    (lab / "spec.yml").write_text(
        'schema_version: "2.0"\nmetadata: {id: mini-lab, name: Mini}\n'
        "network: {segments: [{id: app, cidr: 10.42.10.0/24}]}\n"
        "machines: [{id: web01, os: {family: linux, distro: ubuntu-24.04}, role: app-server, segment: app}]\n"
    )
    md = run_report_writer(tmp_path, report_type="lab_design", lab_id="mini-lab", evidence={}, use_llm=False).markdown
    assert md.count(REPORT_HEADING) == 1
    assert md.index("## 9. Exploitation Guide") < md.index(REPORT_HEADING)
    assert "mini-lab-lab.tar.gz" in md
