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
    assert isinstance(role_tasks, list) and len(role_tasks) == 4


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
