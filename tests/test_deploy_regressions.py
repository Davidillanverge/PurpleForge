"""Regression tests for GCP / AD multi-domain deployment fixes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from forge.primitives import normalize_ad_container, normalize_ad_right, ps_set_spn_unique
from forge.spec import SpecValidationError, parse_spec

REPO = Path(__file__).resolve().parents[1]


def _minimal_spec(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema_version": "2.0",
        "metadata": {"id": "reg-test", "name": "Reg Test", "seed": 42},
        "network": {
            "supernet": "10.42.0.0/16",
            "segments": [{"id": "dc-seg", "cidr": "10.42.10.0/24"}],
        },
        "active_directory": {
            "domains": [{"fqdn": "corp.local", "netbios": "CORP"}],
        },
        "machines": [
            {
                "id": "dc1",
                "os": {"family": "windows", "distro": "windows-server-2022"},
                "role": "domain-controller",
                "domain": "corp.local",
                "segment": "dc-seg",
            }
        ],
    }
    base.update(overrides)
    return base


def test_gcp_bastion_drops_mirrored_east_west_traffic() -> None:
    tpl = (REPO / "templates/terraform/gcp/cloudinit/wireguard-bastion.yaml.tpl").read_text(encoding="utf-8")
    assert "iptables -I FORWARD 1 -i $WANIF -s ${vpc_cidr} -d ${vpc_cidr} -j DROP" in tpl
    assert "iptables -t nat -A POSTROUTING -s ${vpc_cidr} ! -d ${vpc_cidr} -o $WANIF -j MASQUERADE" in tpl


def test_ad_topology_disables_mdns_and_fixes_child_dc_promotion() -> None:
    yml = (REPO / "templates/ansible/playbooks/ad-topology.yml").read_text(encoding="utf-8")
    assert "name: EnableMDNS" in yml
    assert "PSCredential('{{ parent_domain_name }}\\Administrator', $sec)" in yml
    assert "'ALREADY_PROMOTED' not in _pf_child_promote.stdout" in yml


def test_normalize_ad_container_qualifies_relative_ou() -> None:
    dn, is_builtin = normalize_ad_container("OU=Directors", "DC=shield,DC=local")
    assert dn == "OU=Directors,DC=shield,DC=local"
    assert is_builtin is False

    builtin_dn, is_builtin2 = normalize_ad_container("OU=Users", "DC=shield,DC=local")
    assert builtin_dn == "CN=Users,DC=shield,DC=local"
    assert is_builtin2 is True


def test_ps_set_spn_unique_uses_set_adobject_for_computer_holders() -> None:
    ps = ps_set_spn_unique("svc_fileshare", "HOST/app-avengers.avengers.shield.local")
    assert "Set-ADObject -Identity $h.DistinguishedName -Remove @{servicePrincipalName=" in ps
    assert "Set-ADUser -Identity $spnHolder" not in ps


def test_normalize_ad_right_maps_resetpassword() -> None:
    assert normalize_ad_right("ResetPassword") == [("ExtendedRight", "00299570-246d-11d0-a768-00aa006e0529")]


def test_spec_rejects_raw_tsql_in_exec_script() -> None:
    raw = _minimal_spec(
        vulnerabilities=[
            {
                "id": "v-sql",
                "name": "Raw SQL test",
                "targets": ["dc1"],
                "mitigate": {"summary": "Disable xp_cmdshell"},
                "steps": [
                    {
                        "primitive": "exec_script",
                        "target": "dc1",
                        "params": {"script": "sp_configure 'xp_cmdshell', 1; RECONFIGURE;"},
                    }
                ],
            }
        ]
    )
    with pytest.raises(SpecValidationError, match="wrap T-SQL"):
        parse_spec(raw)


def test_spec_rejects_subdomain_without_parent_child_trust() -> None:
    raw = _minimal_spec(
        active_directory={
            "domains": [
                {"fqdn": "shield.local", "netbios": "SHIELD"},
                {"fqdn": "avengers.shield.local", "netbios": "AVENGERS"},
            ]
        },
        machines=[
            {
                "id": "dc1",
                "os": {"family": "windows", "distro": "windows-server-2022"},
                "role": "domain-controller",
                "domain": "shield.local",
                "segment": "dc-seg",
            }
        ],
    )
    with pytest.raises(SpecValidationError, match="parent-child"):
        parse_spec(raw)


@pytest.mark.parametrize(
    ("provider", "region", "size_key", "nsm_size", "base_size"),
    [
        ("aws", "eu-west-1", "bastion_instance_type", "t3.medium", "t3.micro"),
        ("gcp", "europe-west1", "bastion_machine_type", "e2-medium", "e2-micro"),
        ("azure", "westeurope", "bastion_size", "Standard_B2s", "Standard_B1s"),
        ("proxmox", "pve1", None, None, None),
    ],
)
def test_suricata_infra_ansible_and_deploy_generation(
    tmp_path: Path, provider: str, region: str, size_key: str | None, nsm_size: str | None, base_size: str | None
) -> None:
    import json
    import yaml

    from forge.ansible.inventory import build_inventory
    from forge.ansible.phases import render_telemetry_and_bas
    from forge.infra import generate_infrastructure
    from forge.models import DeploymentProfile

    parsed = parse_spec(_minimal_spec())

    # 1. Suricata-only profile
    prof_suri = DeploymentProfile(
        provider=provider,  # type: ignore[arg-type]
        region=region,
        telemetry={"ids": {"provider": "suricata", "enabled": True}},
    )
    out_suri = tmp_path / f"suri-{provider}"
    tf_dir = generate_infrastructure(parsed, prof_suri, out_suri)
    tfvars = json.loads((tf_dir / "terraform.tfvars.json").read_text(encoding="utf-8"))
    assert tfvars["enable_suricata"] is True
    assert tfvars["enable_zeek"] is False
    if size_key:
        assert tfvars[size_key] == nsm_size
    assert (tf_dir / "suricata.tf").is_file()

    deploy_sh = (out_suri / "deploy.sh").read_text(encoding="utf-8")
    assert "PF_SURICATA_ELASTIC_FORWARD" in deploy_sh
    assert "pf_suricata_elastic_forward=true" in deploy_sh
    assert "PF_ZEEK_ELASTIC_FORWARD" not in deploy_sh

    inv, _ = build_inventory(parsed, provider=provider)
    assert "suricata_sensors" in inv["all"]["children"]
    assert "bastion" in inv["all"]["children"]["suricata_sensors"]["hosts"]

    (out_suri / "ansible" / "playbooks").mkdir(parents=True, exist_ok=True)
    added = render_telemetry_and_bas(parsed, prof_suri, out_suri)
    assert "07-telemetry.yml" in added
    tel_yml = (out_suri / "ansible" / "playbooks" / "07-telemetry.yml").read_text(encoding="utf-8")
    assert "pf_suricata" in tel_yml
    assert "suricata_sensors" in tel_yml
    assert "pf_zeek" not in tel_yml

    # 2. Both Zeek and Suricata simultaneously
    prof_both = DeploymentProfile(
        provider=provider,  # type: ignore[arg-type]
        region=region,
        telemetry={
            "network": {"provider": "zeek", "enabled": True},
            "ids": {"provider": "suricata", "enabled": True},
        },
    )
    out_both = tmp_path / f"both-{provider}"
    tf_both = generate_infrastructure(parsed, prof_both, out_both)
    tfvars_both = json.loads((tf_both / "terraform.tfvars.json").read_text(encoding="utf-8"))
    assert tfvars_both["enable_suricata"] is True
    assert tfvars_both["enable_zeek"] is True
    (out_both / "ansible" / "playbooks").mkdir(parents=True, exist_ok=True)
    render_telemetry_and_bas(parsed, prof_both, out_both)
    tel_both = (out_both / "ansible" / "playbooks" / "07-telemetry.yml").read_text(encoding="utf-8")
    assert "pf_zeek" in tel_both and "pf_suricata" in tel_both

    # 3. Neither enabled -> base bastion sizing, no mirroring
    prof_none = DeploymentProfile(provider=provider, region=region)  # type: ignore[arg-type]
    out_none = tmp_path / f"none-{provider}"
    tf_none = generate_infrastructure(parsed, prof_none, out_none)
    tfvars_none = json.loads((tf_none / "terraform.tfvars.json").read_text(encoding="utf-8"))
    assert tfvars_none["enable_suricata"] is False
    assert tfvars_none["enable_zeek"] is False
    if size_key:
        assert tfvars_none[size_key] == base_size

    # Verify pf_suricata Ansible role parses as valid YAML
    role_tasks = yaml.safe_load((REPO / "templates/ansible/roles/pf_suricata/tasks/main.yml").read_text(encoding="utf-8"))
    assert isinstance(role_tasks, list) and len(role_tasks) == 5


_WAZUH_LINUX = {
    "id": "lnx1", "os": {"family": "linux", "distro": "ubuntu-22.04"}, "role": "app-server", "segment": "dc-seg",
}  # fmt: skip


def _wazuh_lab(tmp_path: Path, provider: str, telemetry: dict) -> tuple[Path, str]:
    from forge.ansible.phases import render_telemetry_and_bas
    from forge.infra import generate_infrastructure
    from forge.models import DeploymentProfile

    raw = _minimal_spec()
    raw["machines"] = [*raw["machines"], _WAZUH_LINUX]
    parsed = parse_spec(raw)
    region = {"aws": "eu-west-1", "gcp": "europe-west1", "azure": "westeurope", "proxmox": "pve1"}[provider]
    profile = DeploymentProfile(provider=provider, region=region, telemetry=telemetry)  # type: ignore[arg-type]
    generate_infrastructure(parsed, profile, tmp_path)
    (tmp_path / "ansible" / "playbooks").mkdir(parents=True, exist_ok=True)
    render_telemetry_and_bas(parsed, profile, tmp_path)
    playbook = tmp_path / "ansible" / "playbooks" / "07-telemetry.yml"
    return tmp_path / "deploy.sh", playbook.read_text(encoding="utf-8") if playbook.is_file() else ""


def _telemetry_ev(deploy_sh: Path, env: dict[str, str]) -> tuple[int, str]:
    """Run the generated run_site() with Ansible stubbed; returns (exit code, arguments it would pass)."""
    import re
    import subprocess

    text = deploy_sh.read_text(encoding="utf-8")
    funcs = [
        m.group(0)
        for name in ("check_wazuh_env", "pf_run_site", "pf_config_gate", "run_site")
        if (m := re.search(rf"^{name}\(\) \{{\n.*?^\}}$", text, re.S | re.M))
    ]
    script = "\n".join(
        [
            "set -uo pipefail",
            'die() { echo "DIE $*"; exit 9; }; log() { :; }; warn() { :; }; _pf_ts() { :; }; sleep() { :; }',
            'pf_ansible() { case "$*" in *site.yml*) printf "%s\\n" "$@"; exit 0;; esac; return 1; }',
            *funcs,
            "run_site",
        ]
    )
    p = subprocess.run(["bash", "-c", script], env={"PATH": "/usr/bin:/bin", **env}, capture_output=True, text=True, timeout=30)
    return p.returncode, p.stdout + p.stderr


@pytest.mark.parametrize("provider", ["aws", "gcp", "azure", "proxmox"])
def test_wazuh_generation_and_deploy_env(tmp_path: Path, provider: str) -> None:
    import base64
    import subprocess

    xdr = {"provider": "wazuh", "enabled": True}
    deploy_sh, tel = _wazuh_lab(tmp_path / "on", provider, {"xdr": xdr, "siem": {"provider": "elastic", "enabled": True}})
    assert subprocess.run(["bash", "-n", str(deploy_sh)]).returncode == 0
    assert "hosts: dc1:lnx1" in tel and "pf_wazuh_agent" in tel and "pf_elastic_agent" in tel  # both coexist

    deploy_sh, _ = _wazuh_lab(tmp_path / "solo", provider, {"xdr": xdr})
    env = {"PF_WAZUH_MANAGER": "wz.example", "PF_WAZUH_AGENT_VERSION": "4.14.12"}
    pw = "it's a \"pass\" $HOME"
    rc, out = _telemetry_ev(deploy_sh, {**env, "PF_WAZUH_REGISTRATION_PASSWORD": pw, "PF_WAZUH_AGENT_GROUP": "g1"})
    assert rc == 0, out
    args = out.splitlines()
    assert {"pf_wazuh_manager=wz.example", "pf_wazuh_agent_version=4.14.12", "pf_wazuh_agent_group=g1"} <= set(args)
    b64 = next(a for a in args if a.startswith("pf_wazuh_registration_password_b64=")).split("=", 1)[1]
    assert base64.b64decode(b64).decode() == pw
    for bad in ({}, {**env, "PF_WAZUH_MANAGER": "https://wz"}, {**env, "PF_WAZUH_AGENT_VERSION": "latest"}):
        assert _telemetry_ev(deploy_sh, bad)[0] == 9

    deploy_sh, tel = _wazuh_lab(tmp_path / "off", provider, {})
    assert "wazuh" not in deploy_sh.read_text(encoding="utf-8").lower() and not tel


def test_wazuh_sensor_forwarding_is_opt_in(tmp_path: Path) -> None:
    deploy_sh, tel = _wazuh_lab(tmp_path, "aws", {"ids": {"provider": "suricata", "enabled": True}})
    assert "wazuh-agent |" not in tel
    rc, out = _telemetry_ev(deploy_sh, {})
    assert rc == 0 and "wazuh" not in out
    assert _telemetry_ev(deploy_sh, {"PF_SURICATA_WAZUH_FORWARD": "true"})[0] == 9  # manager missing
    env = {"PF_SURICATA_WAZUH_FORWARD": "true", "PF_WAZUH_MANAGER": "10.0.0.5", "PF_WAZUH_AGENT_VERSION": "4.14.12"}
    rc, out = _telemetry_ev(deploy_sh, env)
    assert rc == 0 and "pf_suricata_wazuh_forward=true" in out and "pf_wazuh_manager=10.0.0.5" in out


def test_wazuh_server_in_spec_is_rejected() -> None:
    raw = _minimal_spec()
    raw["machines"] = [{**_WAZUH_LINUX, "services": [{"name": "wazuh-manager", "type": "custom", "ports": [1514]}]}]
    with pytest.raises(SpecValidationError):
        parse_spec(raw)


def test_build_flow_keeps_every_ui_checkbox(tmp_path: Path) -> None:
    from crew.flows.build_flow import BuildLabFlow
    from forge.models import DeploymentProfile

    spec_file = tmp_path / "spec.yml"
    spec_file.write_text("schema_version: '2.0'\nmetadata:\n  id: t1\n  name: T1\n", encoding="utf-8")
    telemetry = {
        "siem": {"provider": "elastic", "enabled": True},
        "edr": {"provider": "microsoft-defender", "enabled": True},
        "swg": {"provider": "cloudflare", "enabled": True},
        "xdr": {"provider": "wazuh", "enabled": True},
        "network": {"provider": "zeek", "enabled": True},
        "ids": {"provider": "suricata", "enabled": True},
    }
    bas = {"caldera": {"enabled": True}}
    for tel, b in ((telemetry, bas), ({}, {})):
        profile = DeploymentProfile(provider="aws", region="eu-west-1", telemetry=tel, bas=b)
        flow = BuildLabFlow(REPO, "t1", "Simple AD lab", profile=profile)
        flow._sync_profile_telemetry_and_bas(spec_file)
        assert (flow._profile.telemetry or {}) == tel and (flow._profile.bas or {}) == b


def test_build_flow_syncs_wazuh_telemetry(tmp_path: Path) -> None:
    from crew.flows.build_flow import BuildLabFlow
    from forge.models import DeploymentProfile

    spec_file = tmp_path / "spec.yml"
    spec_file.write_text("schema_version: '2.0'\nmetadata:\n  id: t1\n  name: T1\n", encoding="utf-8")
    want = {"xdr": {"provider": "wazuh", "enabled": True}}
    for request, telemetry in (("Simple AD lab", want), ("AD lab with Wazuh", {})):
        flow = BuildLabFlow(
            REPO, "t1", request, profile=DeploymentProfile(provider="aws", region="eu-west-1", telemetry=telemetry)
        )
        flow._sync_profile_telemetry_and_bas(spec_file)
        assert flow._profile.telemetry == want


def test_build_flow_syncs_suricata_telemetry(tmp_path: Path) -> None:
    from crew.flows.build_flow import BuildLabFlow
    from forge.models import DeploymentProfile

    spec_file = tmp_path / "spec.yml"
    spec_file.write_text("schema_version: '2.0'\nmetadata:\n  id: t1\n  name: T1\n", encoding="utf-8")

    # 1. Explicit UI checkbox preserved
    flow_ui = BuildLabFlow(
        REPO,
        "t1",
        "Simple AD lab",
        profile=DeploymentProfile(
            provider="gcp",
            region="europe-west1",
            telemetry={"ids": {"provider": "suricata", "enabled": True}},
        ),
    )
    flow_ui._sync_profile_telemetry_and_bas(spec_file)
    assert flow_ui._profile.telemetry == {"ids": {"provider": "suricata", "enabled": True}}

    # 2. Enabled via PF_SURICATA_ENABLED integration env var
    flow_env = BuildLabFlow(
        REPO,
        "t1",
        "Simple AD lab",
        profile=DeploymentProfile(provider="gcp", region="europe-west1"),
        environ={"PF_SURICATA_ENABLED": "true"},
    )
    flow_env._sync_profile_telemetry_and_bas(spec_file)
    assert flow_env._profile.telemetry == {"ids": {"provider": "suricata", "enabled": True}}

    # 3. Prompt mentions Suricata network telemetry -> enables Suricata without spurious Zeek
    flow_prompt = BuildLabFlow(
        REPO,
        "t1",
        "AD lab with Suricata network telemetry",
        profile=DeploymentProfile(provider="aws", region="eu-west-1"),
    )
    flow_prompt._sync_profile_telemetry_and_bas(spec_file)
    assert flow_prompt._profile.telemetry == {"ids": {"provider": "suricata", "enabled": True}}

    # 4. Prompt mentions both Zeek and Suricata -> enables both
    flow_both = BuildLabFlow(
        REPO,
        "t1",
        "AD lab with Zeek and Suricata",
        profile=DeploymentProfile(provider="aws", region="eu-west-1"),
    )
    flow_both._sync_profile_telemetry_and_bas(spec_file)
    assert flow_both._profile.telemetry == {
        "ids": {"provider": "suricata", "enabled": True},
        "network": {"provider": "zeek", "enabled": True},
    }


def test_inline_artifacts_normalize_windows_paths_and_clean_stale_files(tmp_path: Path) -> None:
    from forge.ansible.phases import render_artifacts
    from forge.artifacts import ArtifactResolutionError, ArtifactResolver

    raw = _minimal_spec(
        artifacts=[
            {
                "id": "ws01-backup-script",
                "kind": "inline_files",
                "target_machines": ["dc1"],
                "destination": "C:/Scripts",
                "files": [
                    {"path": "C:/Scripts/backup.ps1", "content": "Write-Host ok"},
                    {"path": r"c:\scripts\sub\README.txt", "content": "readme"},
                ],
            }
        ]
    )
    parsed = parse_spec(raw)
    stale_dir = tmp_path / "artifacts" / "ws01-backup-script"
    stale_dir.mkdir(parents=True, exist_ok=True)
    (stale_dir / r"C:\Scripts\stale.ps1").write_text("stale", encoding="utf-8")

    resolver = ArtifactResolver(REPO)
    resolved = resolver.resolve_all(parsed.spec, tmp_path)
    assert len(resolved) == 1
    assert resolved[0].files == ["backup.ps1", "sub/README.txt"]
    assert (stale_dir / "backup.ps1").is_file()
    assert (stale_dir / "sub" / "README.txt").is_file()
    assert not (stale_dir / "C:").exists()
    assert not (stale_dir / r"C:\Scripts\stale.ps1").exists()

    plays = render_artifacts({m.id: m for m in parsed.spec.machines}, resolved)
    assert plays[0]["tasks"][0]["ansible.windows.win_copy"]["dest"] == "C:\\Scripts\\"

    bad_raw = _minimal_spec(
        artifacts=[
            {
                "id": "bad-art",
                "kind": "inline_files",
                "target_machines": ["dc1"],
                "destination": "C:/Scripts",
                "files": [{"path": "D:/Other/evil.ps1", "content": "x"}],
            }
        ]
    )
    with pytest.raises(ArtifactResolutionError, match="unsafe inline file path"):
        resolver.resolve_all(parse_spec(bad_raw).spec, tmp_path)


def test_normalize_ad_container_handles_slash_and_bare_ou_paths() -> None:
    from forge.ansible.phases import render_ad_principals
    from forge.primitives import compile_primitive_step
    from forge.secrets import derive_secrets

    dn, is_b = normalize_ad_container("Corp", "DC=novacorp,DC=local")
    assert dn == "OU=Corp,DC=novacorp,DC=local" and is_b is False

    dn2, is_b2 = normalize_ad_container("Corp/Users/IT", "DC=novacorp,DC=local")
    assert dn2 == "OU=IT,OU=Users,OU=Corp,DC=novacorp,DC=local" and is_b2 is False

    dn3, is_b3 = normalize_ad_container("Users", "DC=novacorp,DC=local")
    assert dn3 == "CN=Users,DC=novacorp,DC=local" and is_b3 is True

    raw = _minimal_spec(
        active_directory={
            "domains": [
                {"fqdn": "novacorp.local", "netbios": "NOVACORP", "ous": ["Corp/Users/IT", "Corp/Groups"]},
            ],
            "principals": {
                "groups": [{"name": "GG-IT", "domain": "novacorp.local", "ou": "Corp/Groups"}],
                "users": [{"username": "j.navarro", "domain": "novacorp.local", "ou": "Corp/Users/IT"}],
            },
        },
        machines=[
            {
                "id": "dc1",
                "os": {"family": "windows", "distro": "windows-server-2022"},
                "role": "domain-controller",
                "domain": "novacorp.local",
                "segment": "dc-seg",
            }
        ],
    )
    parsed = parse_spec(raw)
    plays = render_ad_principals(parsed.spec, derive_secrets(parsed.spec))
    ps = plays[0]["tasks"][0]["ansible.windows.win_shell"]
    # Ancestor OUs created before children with valid non-empty -Path
    i_corp = ps.index("New-ADOrganizationalUnit -Name 'Corp' -Path 'DC=novacorp,DC=local'")
    i_users = ps.index("New-ADOrganizationalUnit -Name 'Users' -Path 'OU=Corp,DC=novacorp,DC=local'")
    i_it = ps.index("New-ADOrganizationalUnit -Name 'IT' -Path 'OU=Users,OU=Corp,DC=novacorp,DC=local'")
    assert i_corp < i_users < i_it
    assert "-Path 'OU=Groups,OU=Corp,DC=novacorp,DC=local'" in ps
    assert "-Path 'OU=IT,OU=Users,OU=Corp,DC=novacorp,DC=local'" in ps
    assert "-Path ''" not in ps

    # create_user primitive also normalizes slash-style OU paths
    t_with_domain = compile_primitive_step(
        "create_user",
        {"username": "j.navarro", "domain": "novacorp.local", "ou": "Corp/Users/IT"},
        label="test",
        os_family="windows",
    )
    assert "-Path 'OU=IT,OU=Users,OU=Corp,DC=novacorp,DC=local'" in t_with_domain[0]["ansible.windows.win_shell"]

    t_no_domain = compile_primitive_step(
        "create_user",
        {"username": "j.navarro", "ou": "Corp/Users/IT"},
        label="test",
        os_family="windows",
    )
    assert '-Path ("OU=IT,OU=Users,OU=Corp,$((Get-ADDomain).DistinguishedName)")' in t_no_domain[0]["ansible.windows.win_shell"]


def test_windows_app_and_db_servers_join_ad_member_servers() -> None:
    """Domain-joined Windows servers with role app-server/database-server/pivot
    must be placed in ad_groups['member_servers'] with member_domain set so
    00-ad-topology.yml joins them to AD."""
    from forge.ansible.inventory import build_inventory

    raw = _minimal_spec(
        machines=[
            {
                "id": "dc1",
                "os": {"family": "windows", "distro": "windows-server-2022"},
                "role": "domain-controller",
                "domain": "corp.local",
                "segment": "dc-seg",
            },
            {
                "id": "app1",
                "os": {"family": "windows", "distro": "windows-server-2022"},
                "role": "app-server",
                "domain": "corp.local",
                "segment": "dc-seg",
            },
            {
                "id": "db1",
                "os": {"family": "windows", "distro": "windows-server-2022"},
                "role": "database-server",
                "domain": "corp.local",
                "segment": "dc-seg",
            },
            {
                "id": "ws1",
                "os": {"family": "windows", "distro": "windows-server-2022"},
                "role": "workstation",
                "domain": "corp.local",
                "segment": "dc-seg",
            },
            {
                "id": "solo1",
                "os": {"family": "windows", "distro": "windows-server-2022"},
                "role": "standalone",
                "segment": "dc-seg",
            },
            {
                "id": "nodom1",
                "os": {"family": "windows", "distro": "windows-server-2022"},
                "role": "app-server",
                "segment": "dc-seg",
            },
        ]
    )
    parsed = parse_spec(raw)
    inv, ad_groups = build_inventory(parsed, provider="gcp")

    assert ad_groups["domain_controllers"] == ["dc1"]
    assert ad_groups["member_servers"] == ["app1", "db1"]
    assert ad_groups["workstations"] == ["ws1"]
    assert ad_groups["standalone_servers"] == ["solo1", "nodom1"]

    children = inv["all"]["children"]
    assert set(children["member_servers"]["hosts"]) == {"app1", "db1"}
    win_hosts = children["windows"]["hosts"]
    assert win_hosts["app1"]["member_domain"] == "corp.local"
    assert win_hosts["db1"]["member_domain"] == "corp.local"
    assert win_hosts["ws1"]["member_domain"] == "corp.local"
    assert "member_domain" not in win_hosts["dc1"]
    assert "member_domain" not in win_hosts["solo1"]
    assert "member_domain" not in win_hosts["nodom1"]


def test_normalize_ad_right_handles_spaced_and_descriptive_phrases() -> None:
    assert normalize_ad_right("Reset Password") == [("ExtendedRight", "00299570-246d-11d0-a768-00aa006e0529")]
    assert normalize_ad_right("GenericAll on computer objects") == [("GenericAll", None)]
    assert normalize_ad_right("Write GenericAll on computer objects") == [("GenericAll", None)]
    assert normalize_ad_right("Manage Certificate Templates") == [("GenericWrite", None)]
    assert normalize_ad_right("Enroll Certificates") == [("ExtendedRight", "0e10c968-78fb-11d2-90d4-00c04f79dc55")]
    assert normalize_ad_right("genericwrite") == [("GenericWrite", None)]
    with pytest.raises(ValueError, match="Unsupported ActiveDirectoryRights"):
        normalize_ad_right("Totally Bogus Nonsense Right")


def test_adcs_autodetect_and_configure_template_catalog_params(tmp_path: Path) -> None:
    from forge.ansible.phases import render_services_and_apps
    from forge.primitives import compile_primitive_step

    raw = _minimal_spec(
        machines=[
            {
                "id": "dc1",
                "os": {"family": "windows", "distro": "windows-server-2022"},
                "role": "domain-controller",
                "domain": "corp.local",
                "segment": "dc-seg",
            },
            {
                "id": "adcs1",
                "os": {"family": "windows", "distro": "windows-server-2022"},
                "role": "app-server",
                "domain": "corp.local",
                "segment": "dc-seg",
            },
        ],
        vulnerabilities=[
            {
                "id": "v-esc1",
                "name": "ADCS ESC1",
                "targets": ["adcs1"],
                "mitigate": {"summary": "Disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT"},
                "steps": [
                    {
                        "primitive": "configure_adcs_template",
                        "target": "adcs1",
                        "params": {
                            "template_name": "CorpAuthCert",
                            "base_template": "User",
                            "name_flag": 1,
                            "enrollment_flag": 0,
                            "enroll_principals": ["Domain Users"],
                            "publish": True,
                        },
                    }
                ],
            }
        ],
    )
    parsed = parse_spec(raw)
    plays = render_services_and_apps(parsed.spec, tmp_path)
    assert any(p["hosts"] == "adcs1" and "adcs" in p["name"] for p in plays)
    assert (tmp_path / "ansible" / "services" / "adcs-install.yml").is_file()

    tasks = compile_primitive_step(
        "configure_adcs_template",
        {
            "template_name": "CorpAuthCert",
            "base_template": "User",
            "name_flag": 1,
            "enrollment_flag": 0,
            "enroll_principals": ["Domain Users"],
            "publish": True,
        },
        label="test",
        os_family="windows",
    )
    assert len(tasks) == 1
    ps = tasks[0]["ansible.windows.win_shell"]
    assert "Get-ADRootDSE -Server $adServer" in ps
    assert "New-ADObject -Server $adServer -Name 'CorpAuthCert' -Type pKICertificateTemplate" in ps
    assert "New-PSDrive -Name PFAD -PSProvider ActiveDirectory -Server $adServer" in ps
    assert "'msPKI-Certificate-Name-Flag'=1" in ps
    assert "'msPKI-Enrollment-Flag'=0" in ps
    assert "$prName = 'Domain Users'" in ps
    assert "Add-CATemplate -Name 'CorpAuthCert'" in ps
    assert tasks[0]["become"] is True
    assert tasks[0]["vars"]["ansible_become_method"] == "runas"
    assert tasks[0]["vars"]["ansible_become_user"] == "{{ domain_username }}"
    assert "netcredentials_only" in tasks[0]["vars"]["ansible_become_flags"]


def test_configure_trust_is_idempotent() -> None:
    from forge.primitives import compile_primitive_step

    tasks = compile_primitive_step(
        "configure_trust",
        {
            "source_domain": "arda.local",
            "target_domain": "gondor.arda.local",
            "trust_type": "forest",
            "direction": "bidirectional",
            "sid_filtering": False,
        },
        label="test",
        os_family="windows",
    )
    ps = tasks[0]["ansible.windows.win_shell"]
    assert "Get-ADTrust -Filter" in ps
    assert "if (-not $existing)" in ps
    assert "if ($existing -and -not $existing.IntraForest)" in ps
    assert "/quarantine:no" in ps


def test_ad_acl_sid_lookup_skips_objects_without_objectsid() -> None:
    """When an OU shares the exact name of a security group (e.g. OU=Istari and
    CN=Istari), SID resolution must filter for $_.objectSid so it never grabs the OU."""
    from forge.primitives import ps_apply_ad_acl_lines

    ps = "\n".join(ps_apply_ad_acl_lines("Istari", "OU=Servers,DC=arda,DC=local", ["GenericWrite"]))
    assert "| Where-Object { $_.objectSid } | Select-Object -First 1" in ps
