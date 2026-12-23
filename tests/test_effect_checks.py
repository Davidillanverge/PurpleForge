"""Guards against labs that deploy 'successfully' with vulnerabilities that do not work."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from forge.effects import EFFECT_MISSING, EFFECT_OK, design_findings, effect_probes
from forge.models import ProbeEvidence
from forge.primitives import ps_apply_ad_acl_lines
from forge.spec import load_spec
from forge.validation import LAB_UNREACHABLE, ValidationExecutor

REPO = Path(__file__).resolve().parents[1]
DOMAIN_DN = "DC=corp,DC=local"


def _spec(target_dn=f"CN=SRV01,CN=Computers,{DOMAIN_DN}", ldap_filter="(cn=SRV01)", scenario=None):
    return {
        "schema_version": "2.0",
        "metadata": {"id": "acl-lab", "name": "ACL lab"},
        "network": {"supernet": "10.42.0.0/16", "segments": [{"id": "corp", "cidr": "10.42.20.0/24"}]},
        "active_directory": {
            "domains": [{"fqdn": "corp.local", "netbios": "CORP", "ous": ["OU=Staff", "OU=Servers"]}],
            "principals": {
                "groups": [{"name": "Helpdesk", "domain": "corp.local", "ou": "OU=Staff"}],
                "users": [{"username": "ann", "domain": "corp.local", "ou": "OU=Team,OU=Staff", "groups": ["Helpdesk"]}],
            },
        },
        "machines": [
            {"id": "dc-01", "os": {"family": "windows", "distro": "windows-server-2022"}, "role": "domain-controller", "domain": "corp.local", "segment": "corp"},
            {"id": "srv-01", "os": {"family": "windows", "distro": "windows-server-2022"}, "role": "member-server", "domain": "corp.local", "segment": "corp"},
        ],
        "vulnerabilities": [
            {
                "id": "rbcd", "name": "RBCD", "targets": ["srv-01"], "mitigate": {"summary": "x"},
                "steps": [
                    {
                        "primitive": "set_ad_permission", "target": "dc-01",
                        "params": {"domain": "corp.local", "principal": "Helpdesk", "target_dn": target_dn, "rights": ["GenericAll"]},
                    }
                ],
                "validation": {
                    "config_checks": [
                        {"id": "cfg", "target": "dc-01", "driver": "ldap_query", "ldap_filter": ldap_filter, "expect_non_empty": True}
                    ],
                    "scenario_checks": scenario or [],
                },
            }
        ],
    }


def _findings(**kw):
    return design_findings(load_spec(_spec(**kw)).spec)


def test_sound_design_has_no_findings():
    assert _findings() == []
    assert _findings(target_dn=f"OU=Staff,{DOMAIN_DN}") == []  # users live there


def test_permission_over_an_ou_without_objects_is_reported():
    [finding] = _findings(target_dn=f"OU=Servers,{DOMAIN_DN}")
    assert "controls nothing" in finding and "CN=Computers" in finding
    assert finding in load_spec(_spec(target_dn=f"OU=Servers,{DOMAIN_DN}")).warnings


@pytest.mark.parametrize("ldap_filter", ["(objectClass=computer)", "(trustAttributes=*)", "(&(objectClass=user)(cn=*))"])
def test_probe_that_cannot_fail_is_reported(ldap_filter):
    [finding] = _findings(ldap_filter=ldap_filter)
    assert "matches any domain" in finding


@pytest.mark.parametrize("command", ["whoami /groups", "whoami /priv | Select-String Se"])
def test_whoami_is_not_accepted_as_proof(command):
    probe = {"id": "scn", "level": "scenario", "target": "dc-01", "driver": "winrm_ps", "command": command, "expect_output_contains": "x"}
    [finding] = _findings(scenario=[probe])
    assert "management account" in finding


def _run(tmp_path, spec, runner):
    return ValidationExecutor(tmp_path, load_spec(spec), probe_runner=runner).run()


def _evidence(probe, status, raw=""):
    return ProbeEvidence(probe_id=probe.id, level=probe.level, target=probe.target, driver=probe.driver, status=status, summary=status, raw_output=raw)


def test_ineffective_step_fails_even_if_the_declared_probe_passes(tmp_path):
    def runner(probe, _parsed, _dir):
        if probe.id.startswith("effect-"):
            return _evidence(probe, "failed", f"{EFFECT_MISSING}: no GenericAll ACE on X\n")
        return _evidence(probe, "passed")

    report = _run(tmp_path, _spec(), runner)
    [vuln] = report.vulnerabilities
    assert vuln.config_status == "failed"
    effect = next(e for e in report.configuration if e.probe_id == "effect-rbcd-0")
    assert effect.summary == "step had no effect: no GenericAll ACE on X"


def test_effect_probe_runs_on_the_domain_dc_and_fits_the_winrm_limit():
    parsed = load_spec(_spec())
    [probe] = effect_probes(parsed, parsed.spec.vulnerabilities[0])
    assert probe.target == "dc-01" and probe.expect_output_contains == EFFECT_OK
    assert len(probe.command) * 8 / 3 < 8000  # UTF-16 + base64 on a cmd.exe command line


def test_unreachable_lab_is_not_reported_as_broken(tmp_path):
    seen = []

    def runner(probe, _parsed, _dir):
        seen.append(probe.driver)
        return _evidence(probe, "failed")

    report = _run(tmp_path, _spec(), runner)
    assert report.overall_status == "unable_to_verify"
    assert report.summary.startswith(LAB_UNREACHABLE)
    assert {v.overall_status for v in report.vulnerabilities} == {"unable_to_verify"}
    assert set(seen) == {"reachability"}


def test_rights_on_an_ou_are_inherited_by_its_objects():
    ps = "\n".join(ps_apply_ad_acl_lines("Helpdesk", f"OU=Staff,{DOMAIN_DN}", ["GenericAll"]))
    assert "if ($targetDn -match '^OU=') { 'All' } else { 'None' }" in ps
    assert "AccessControlType]::Allow, $inh)" in ps


def _gate(output, **env):
    common = (REPO / "templates" / "_lifecycle-common.sh.j2").read_text(encoding="utf-8")
    start = common.index("pf_run_site() {")
    helpers = common[start : common.index("# ---- Ansible control node", start)]
    script = (
        "set -uo pipefail\nwarn() { echo \"WARN $*\" >&2; }\ndie() { echo \"FAIL $*\" >&2; exit 1; }\n"
        "pf_ansible() { printf '%s\\n' \"$OUT\"; return \"${RC:-0}\"; }\n"
        f"{helpers}\npf_run_site || exit 9\npf_config_gate\necho SNAPSHOT\n"
    )
    return subprocess.run(["bash", "-c", script], env={**os.environ, "OUT": output, **env}, capture_output=True, text=True)


def test_deploy_stops_before_the_snapshot_when_a_vulnerability_failed():
    bad = '    "msg": "PF-CONFIG-FAILED vuln:ca:task0 on ca — see task error above."'
    res = _gate(bad)
    assert res.returncode == 1 and "SNAPSHOT" not in res.stdout
    assert "PF-CONFIG-FAILED vuln:ca:task0 on ca" in res.stderr
    assert "SNAPSHOT" in _gate(bad, PF_ALLOW_CONFIG_FAILURES="1").stdout
    assert "SNAPSHOT" in _gate("PLAY RECAP ok").stdout
    assert _gate("boom", RC="2").returncode == 9


@pytest.mark.parametrize("name", ["deploy", "deploy-aws", "deploy-gcp", "deploy-proxmox"])
def test_every_provider_runs_the_gate_before_the_snapshot(name):
    text = (REPO / "templates" / f"{name}.sh.j2").read_text(encoding="utf-8")
    assert text.index("pf_run_site $TELEMETRY_EV") < text.index("  pf_config_gate\n") < text.rindex("snapshot_clean")
