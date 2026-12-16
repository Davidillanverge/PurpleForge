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
