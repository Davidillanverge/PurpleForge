"""Ansible inventory builder (hosts.yml, GOAD AD topology groups, WinRM/SSH vars)."""

from __future__ import annotations

import ipaddress
from typing import Any

from forge.core import WINDOWS_ADMIN_USERNAME, WINRM_AUTOMATION_USERNAME, WINRM_PORT
from forge.models import LabSpecV2, ParsedSpec


def _domain_netbios_map(spec: LabSpecV2) -> dict[str, str]:
    if not spec.active_directory:
        return {}
    return {d.fqdn: d.netbios for d in spec.active_directory.domains}


def build_inventory(parsed: ParsedSpec, *, provider: str = "aws") -> tuple[dict[str, Any], dict[str, list[str]]]:
    spec = parsed.spec
    windows_hosts: dict[str, Any] = {}
    linux_hosts: dict[str, Any] = {}
    role_groups: dict[str, dict[str, Any]] = {}
    segment_groups: dict[str, dict[str, Any]] = {}

    ad_groups: dict[str, list[str]] = {
        "domain_controllers": [],
        "domain_controllers_additional": [],
        "child_domain_controllers": [],
        "trust_anchors": [],
        "member_servers": [],
        "workstations": [],
        "standalone_servers": [],
    }
    netbios_by_fqdn = _domain_netbios_map(spec)
    domains = spec.active_directory.domains if spec.active_directory else []
    child_domains = {d.fqdn for d in domains if d.trust and d.trust.type == "parent-child"}
    parent_by_child = {d.fqdn: d.trust.target for d in domains if d.trust and d.trust.type == "parent-child" and d.trust.target}
    trust_domains = {d.fqdn for d in domains if d.trust and d.trust.type != "parent-child"}

    dc_ip_by_domain: dict[str, str] = {}
    dc_host_by_domain: dict[str, str] = {}
    for m in spec.machines:
        if m.role == "domain-controller" and m.domain and m.domain not in dc_ip_by_domain:
            dc_ip_by_domain[m.domain] = parsed.resolved_ips[m.id]
            dc_host_by_domain[m.domain] = m.id

    seen_dc_domain: set[str] = set()
    for m in spec.machines:
        hvars: dict[str, Any] = {
            "ansible_host": parsed.resolved_ips[m.id],
            "hostname": m.id,
            "pf_role": m.role,
            "pf_segment": m.segment,
            "pf_os_family": m.os.family,
            "pf_os_distro": m.os.distro,
        }
        if m.domain:
            netbios = netbios_by_fqdn.get(m.domain, m.domain.split(".")[0].upper())
            hvars.update(
                {
                    "pf_domain": m.domain,
                    "domain": m.domain,
                    "domain_name": m.domain,
                    "domain_netbios": netbios,
                    "netbios_name": netbios,
                    "domain_username": f"{netbios}\\Administrator",
                }
            )
            if m.domain in dc_ip_by_domain:
                hvars["dns_domain_ip"] = dc_ip_by_domain[m.domain]
            if m.domain in dc_host_by_domain:
                hvars["dns_domain"] = dc_host_by_domain[m.domain]
            if m.domain in parent_by_child:
                parent_fqdn = parent_by_child[m.domain]
                hvars["parent_domain_name"] = parent_fqdn
                hvars["parent_domain_netbios"] = netbios_by_fqdn.get(parent_fqdn, parent_fqdn.split(".")[0].upper())
                if parent_fqdn in dc_ip_by_domain:
                    hvars["parent_domain_ip"] = dc_ip_by_domain[parent_fqdn]
            if m.role not in ("domain-controller", "standalone"):
                hvars["member_domain"] = m.domain

        if m.os.family == "windows":
            windows_hosts[m.id] = hvars
            if m.role == "domain-controller" and m.domain:
                if m.domain in child_domains and m.domain not in seen_dc_domain:
                    ad_groups["child_domain_controllers"].append(m.id)
                    seen_dc_domain.add(m.domain)
                elif m.domain not in seen_dc_domain:
                    ad_groups["domain_controllers"].append(m.id)
                    seen_dc_domain.add(m.domain)
                else:
                    ad_groups["domain_controllers_additional"].append(m.id)
                if m.domain in trust_domains and m.id not in ad_groups["trust_anchors"]:
                    ad_groups["trust_anchors"].append(m.id)
            elif m.role == "standalone" or not m.domain:
                ad_groups["standalone_servers"].append(m.id)
            elif m.role == "workstation":
                ad_groups["workstations"].append(m.id)
            else:
                # Any domain-joined non-DC Windows server (member-server, app-server,
                # database-server, pivot) joins AD via the member_servers group.
                ad_groups["member_servers"].append(m.id)
        else:
            linux_hosts[m.id] = hvars

        role_groups.setdefault(m.role.replace("-", "_"), {})[m.id] = {}
        segment_groups.setdefault(f"segment_{m.segment.replace('-', '_')}", {})[m.id] = {}

    children: dict[str, Any] = {}
    if windows_hosts:
        children["windows"] = {
            "hosts": windows_hosts,
            "vars": {
                "ansible_connection": "winrm",
                "ansible_port": WINRM_PORT,
                "ansible_winrm_transport": "basic",
                "ansible_winrm_scheme": "https",
                "ansible_winrm_server_cert_validation": "ignore",
                "ansible_user": WINRM_AUTOMATION_USERNAME,
                "ansible_password": "{{ pf_ansible_password }}",
                "local_admin_username": WINDOWS_ADMIN_USERNAME,
                "domain_password": "{{ pf_admin_password }}",
            },
        }
    if linux_hosts:
        children["linux"] = {
            "hosts": linux_hosts,
            "vars": {
                "ansible_connection": "ssh",
                "ansible_user": WINDOWS_ADMIN_USERNAME,
                "ansible_password": "{{ pf_linux_ssh_password }}",
                "ansible_ssh_common_args": "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null",
            },
        }
    bastion_user = "ubuntu" if provider == "aws" else WINDOWS_ADMIN_USERNAME
    bastion_sensor_group = {
        "hosts": {
            "bastion": {
                "ansible_host": parsed.bastion_ip,
                "hostname": "bastion",
                "pf_role": "bastion",
                "pf_os_family": "linux",
            }
        },
        "vars": {
            "ansible_connection": "ssh",
            "ansible_user": bastion_user,
            "ansible_ssh_private_key_file": f"/repo/generated/{spec.metadata.id}/terraform/{provider}/ssh_keys/bastion.pem",
            "ansible_ssh_common_args": "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null",
        },
    }
    children["zeek_sensors"] = bastion_sensor_group
    children["suricata_sensors"] = {
        "hosts": {"bastion": dict(bastion_sensor_group["hosts"]["bastion"])},
        "vars": dict(bastion_sensor_group["vars"]),
    }
    for gname, hosts in sorted(role_groups.items()):
        children[gname] = {"hosts": hosts}
    for gname, hosts in sorted(segment_groups.items()):
        children[gname] = {"hosts": hosts}
    for gname, host_list in ad_groups.items():
        if host_list:
            children[gname] = {"hosts": {h: {} for h in host_list}}

    if provider == "aws":
        dns_forwarder = str(ipaddress.ip_network(spec.network.supernet, strict=False).network_address + 2)
    elif provider == "azure":
        dns_forwarder = "168.63.129.16"
    else:
        dns_forwarder = "1.1.1.1"

    inv = {
        "all": {
            "vars": {
                "pf_lab_id": spec.metadata.id,
                "pf_provider": provider,
                "pf_supernet": spec.network.supernet,
                "pf_bastion_ip": parsed.bastion_ip,
                "two_adapters": False,
                "nat_adapter": "",
                "add_route": "no",
                "domain_adapter": "*",
                "dns_server_forwarder": dns_forwarder,
                "force_dns_server": "no",
                "http_proxy": "no",
                "ad_http_proxy": "",
                "ad_https_proxy": "",
            },
            "children": children,
        }
    }
    return inv, ad_groups
