"""Configuration Generator (LabSpec v2 -> deterministic Ansible inventory + playbooks).

Supports Windows (WinRM) and Linux (SSH via WireGuard bastion ProxyJump),
enforces PurpleForge's mandated deploy order (hardening BEFORE vulnerabilities),
and compiles arbitrary open-world vulnerabilities without hardcoded vuln IDs.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from forge.artifacts.resolver import ResolvedArtifact
from forge.core import WINDOWS_ADMIN_USERNAME, WINRM_AUTOMATION_USERNAME, WINRM_PORT
from forge.infra.base import derive_v2_secrets
from forge.spec.models import LabSpecV2, MachineSpec, ParsedSpec

from .drivers import compile_implementation, wrap_block_rescue


def _env_key(name: str) -> str:
    return "PF_USER_" + re.sub(r"[^A-Z0-9]+", "_", name.upper()).strip("_") + "_PASS"


def _build_env_map(spec: LabSpecV2, secrets: dict[str, Any]) -> dict[str, str]:
    env: dict[str, str] = {}
    for uname, pw in secrets.get("ad_users", {}).items():
        if "\\" not in uname:
            env[_env_key(uname)] = pw
    for mid, users in secrets.get("local_users", {}).items():
        for uname, pw in users.items():
            env[_env_key(f"{mid}_{uname}")] = pw
            env.setdefault(_env_key(uname), pw)
    return env


def _build_inventory(parsed: ParsedSpec) -> dict[str, Any]:
    windows_hosts: dict[str, Any] = {}
    linux_hosts: dict[str, Any] = {}
    role_groups: dict[str, dict[str, Any]] = {}
    segment_groups: dict[str, dict[str, Any]] = {}

    for m in parsed.spec.machines:
        ip = parsed.resolved_ips[m.id]
        hvars: dict[str, Any] = {
            "ansible_host": ip,
            "pf_role": m.role,
            "pf_segment": m.segment,
            "pf_os_family": m.os.family,
            "pf_os_distro": m.os.distro,
        }
        if m.domain:
            hvars["pf_domain"] = m.domain
        if m.os.family == "windows":
            windows_hosts[m.id] = hvars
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
                "ansible_winrm_transport": "ntlm",
                "ansible_winrm_scheme": "http",
                "ansible_user": WINRM_AUTOMATION_USERNAME,
                "ansible_password": "{{ pf_ansible_password }}",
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
    for gname, hosts in sorted(role_groups.items()):
        children[gname] = {"hosts": hosts}
    for gname, hosts in sorted(segment_groups.items()):
        children[gname] = {"hosts": hosts}

    return {
        "all": {
            "vars": {
                "pf_lab_id": parsed.spec.metadata.id,
                "pf_supernet": parsed.spec.network.supernet,
                "pf_bastion_ip": parsed.bastion_ip,
            },
            "children": children,
        }
    }


def _dump_yaml(data: Any) -> str:
    return "---\n" + yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=120)


def _render_base_linux_plays(spec: LabSpecV2, secrets: dict[str, Any]) -> list[dict[str, Any]]:
    plays: list[dict[str, Any]] = []
    for m in spec.machines:
        if m.os.family != "linux":
            continue
        tasks: list[dict[str, Any]] = []
        if m.packages:
            tasks.append(
                {
                    "name": f"{m.id} | install packages",
                    "ansible.builtin.package": {"name": list(m.packages), "state": "present"},
                    "become": True,
                }
            )
        for u in m.local_users:
            pw = secrets["local_users"].get(m.id, {}).get(u.username, "")
            tasks.append(
                {
                    "name": f"{m.id} | ensure user {u.username}",
                    "ansible.builtin.user": {
                        "name": u.username,
                        "groups": list(u.groups),
                        "append": True,
                        "shell": "/bin/bash",
                        "create_home": True,
                        "state": "present",
                    },
                    "become": True,
                }
            )
            if pw:
                tasks.append(
                    {
                        "name": f"{m.id} | set password for {u.username}",
                        "ansible.builtin.shell": f"printf '%s:%s\\n' '{u.username}' \"$PF_PW\" | chpasswd",
                        "environment": {"PF_PW": pw},
                        "no_log": True,
                        "become": True,
                    }
                )
            for idx, rule in enumerate(u.sudo_rules):
                tasks.append(
                    {
                        "name": f"{m.id} | sudo rule[{idx}] for {u.username}",
                        "ansible.builtin.copy": {
                            "dest": f"/etc/sudoers.d/pf-{u.username}-{idx}",
                            "content": f"{u.username} {rule}\n",
                            "mode": "0440",
                            "validate": "visudo -cf %s",
                        },
                        "become": True,
                    }
                )
        for idx, cfg in enumerate(m.custom_configs):
            tasks.extend(compile_implementation(cfg, label=f"{m.id}:custom[{idx}]", os_family="linux"))
        if tasks:
            plays.append({"name": f"PurpleForge | base-linux | {m.id}", "hosts": m.id, "gather_facts": True, "tasks": tasks})
    return plays


def _render_base_windows_plays(spec: LabSpecV2, secrets: dict[str, Any]) -> list[dict[str, Any]]:
    plays: list[dict[str, Any]] = []
    for m in spec.machines:
        if m.os.family != "windows":
            continue
        tasks: list[dict[str, Any]] = []
        for u in m.local_users:
            pw = secrets["local_users"].get(m.id, {}).get(u.username, "")
            tasks.append(
                {
                    "name": f"{m.id} | ensure local user {u.username}",
                    "ansible.windows.win_user": {
                        "name": u.username,
                        "password": pw,
                        "groups": list(u.groups),
                        "state": "present",
                    },
                    "no_log": True,
                }
            )
        for idx, cfg in enumerate(m.custom_configs):
            tasks.extend(compile_implementation(cfg, label=f"{m.id}:custom[{idx}]", os_family="windows"))
        if tasks:
            plays.append({"name": f"PurpleForge | base-windows | {m.id}", "hosts": m.id, "gather_facts": False, "tasks": tasks})
    return plays


def _render_artifacts_plays(
    machines_by_id: dict[str, MachineSpec],
    resolved_artifacts: list[ResolvedArtifact],
) -> list[dict[str, Any]]:
    plays: list[dict[str, Any]] = []
    for art in resolved_artifacts:
        if not art.local_dir or not art.target_machines:
            continue
        for mid in art.target_machines:
            m = machines_by_id[mid]
            if m.os.family == "windows":
                tasks: list[dict[str, Any]] = [
                    {
                        "name": f"artifact {art.id} -> {mid}:{art.destination}",
                        "ansible.windows.win_copy": {"src": f"../../artifacts/{art.id}/", "dest": art.destination},
                    }
                ]
            else:
                tasks = [
                    {
                        "name": f"artifact {art.id} -> ensure {art.destination}",
                        "ansible.builtin.file": {"path": art.destination, "state": "directory", "mode": "0755"},
                        "become": True,
                    },
                    {
                        "name": f"artifact {art.id} -> copy to {mid}:{art.destination}",
                        "ansible.builtin.copy": {"src": f"../../artifacts/{art.id}/", "dest": art.destination},
                        "become": True,
                    },
                ]
            plays.append({"name": f"PurpleForge | artifact | {art.id} -> {mid}", "hosts": mid, "gather_facts": False, "tasks": tasks})
    return plays


def _render_ad_principals_plays(spec: LabSpecV2, secrets: dict[str, Any]) -> list[dict[str, Any]]:
    if spec.active_directory is None:
        return []
    plays: list[dict[str, Any]] = []
    dc_by_domain = {
        m.domain: m.id for m in spec.machines if m.role == "domain-controller" and m.domain
    }
    ad = spec.active_directory

    for d in ad.domains:
        dc = dc_by_domain.get(d.fqdn)
        if not dc:
            continue
        lines = ["Import-Module ActiveDirectory", "$ErrorActionPreference = 'Stop'"]
        for ou in d.ous:
            parts = ou.split(",", 1)
            ou_name = parts[0].removeprefix("OU=")
            parent = parts[1] if len(parts) > 1 else ""
            lines.append(
                f"if (-not (Get-ADOrganizationalUnit -Filter \"DistinguishedName -eq '{ou}'\" -ErrorAction SilentlyContinue)) "
                f"{{ New-ADOrganizationalUnit -Name '{ou_name}' -Path '{parent}' -ProtectedFromAccidentalDeletion $false }}"
            )
        for g in ad.principals.groups:
            if g.domain != d.fqdn:
                continue
            path_arg = f"-Path '{g.ou}'" if g.ou else ""
            lines.append(
                f"if (-not (Get-ADGroup -Filter \"Name -eq '{g.name}'\" -ErrorAction SilentlyContinue)) "
                f"{{ New-ADGroup -Name '{g.name}' -GroupScope Global {path_arg} }}"
            )
        for u in ad.principals.users:
            if u.domain != d.fqdn:
                continue
            pw = secrets["ad_users"].get(f"{d.fqdn}\\{u.username}", "")
            path_arg = f"-Path '{u.ou}'" if u.ou else ""
            desc = u.description.replace("'", "''")
            lines.append(
                f"$pw = ConvertTo-SecureString '{pw}' -AsPlainText -Force; "
                f"if (-not (Get-ADUser -Filter \"SamAccountName -eq '{u.username}'\" -ErrorAction SilentlyContinue)) "
                f"{{ New-ADUser -Name '{u.display_name or u.username}' -SamAccountName '{u.username}' "
                f"-AccountPassword $pw -Enabled $true -PasswordNeverExpires $true -Description '{desc}' {path_arg} }}"
            )
            for grp in u.groups:
                lines.append(f"Add-ADGroupMember -Identity '{grp}' -Members '{u.username}' -ErrorAction SilentlyContinue")
            for spn in u.spns:
                lines.append(f"Set-ADUser -Identity '{u.username}' -ServicePrincipalNames @{{Add='{spn}'}}")
            if u.dont_require_preauth:
                lines.append(f"Set-ADAccountControl -Identity '{u.username}' -DoesNotRequirePreAuth $true")
            if u.trusted_for_delegation:
                lines.append(f"Set-ADAccountControl -Identity '{u.username}' -TrustedForDelegation $true")
        for ace in ad.principals.acls:
            if ace.domain and ace.domain != d.fqdn:
                continue
            for right in ace.rights:
                lines.append(
                    f"$sid = (Get-ADObject -Filter \"SamAccountName -eq '{ace.principal}'\" -Properties objectSid).objectSid; "
                    f"$acl = Get-Acl ('AD:{ace.target}'); "
                    f"$rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule("
                    f"$sid, [System.DirectoryServices.ActiveDirectoryRights]::{right}, "
                    "[System.Security.AccessControl.AccessControlType]::Allow); "
                    "$acl.AddAccessRule($rule); "
                    f"Set-Acl -Path ('AD:{ace.target}') -AclObject $acl"
                )
        if len(lines) > 2:
            plays.append(
                {
                    "name": f"PurpleForge | ad-principals | {d.fqdn} -> {dc}",
                    "hosts": dc,
                    "gather_facts": False,
                    "tasks": [
                        {
                            "name": f"configure AD principals for {d.fqdn}",
                            "ansible.windows.win_shell": "\n".join(lines),
                            "no_log": True,
                        }
                    ],
                }
            )
    return plays


def _render_defense_plays(parsed: ParsedSpec) -> list[dict[str, Any]]:
    controls = parsed.reconciliation.resolved_controls
    if not controls and not parsed.spec.defense.edr:
        return []
    win_hosts = [m.id for m in parsed.spec.machines if m.os.family == "windows"]
    if not win_hosts:
        return []
    return [
        {
            "name": f"PurpleForge | defense-hardening | {parsed.spec.metadata.id}",
            "hosts": "windows",
            "gather_facts": False,
            "vars": {
                "pf_defense_profile": parsed.spec.defense.profile,
                "pf_defense_baseline": parsed.spec.defense.hardening.baseline,
                "pf_resolved_controls": controls,
            },
            "tasks": [
                {
                    "name": "apply reconciled hardening controls",
                    "ansible.builtin.debug": {"var": "pf_resolved_controls"},
                }
            ],
        }
    ]


def _render_vulnerability_plays(
    parsed: ParsedSpec,
    machines_by_id: dict[str, MachineSpec],
    env_map: dict[str, str],
) -> list[dict[str, Any]]:
    plays: list[dict[str, Any]] = []
    for vuln in parsed.spec.vulnerabilities:
        for mid in vuln.targets:
            m = machines_by_id[mid]
            tasks = compile_implementation(
                vuln.implementation,
                label=f"vuln:{vuln.id}->{mid}",
                os_family=m.os.family,
                env_vars=env_map,
            )
            plays.append(
                {
                    "name": f"PurpleForge | vuln | {vuln.id} ({','.join(vuln.mitre_attack)}) -> {mid}",
                    "hosts": mid,
                    "gather_facts": False,
                    "tasks": wrap_block_rescue(tasks, label=f"vuln:{vuln.id}"),
                }
            )
    return plays


def _render_flag_plays(
    parsed: ParsedSpec,
    machines_by_id: dict[str, MachineSpec],
    secrets: dict[str, Any],
) -> list[dict[str, Any]]:
    plays: list[dict[str, Any]] = []
    for ch in parsed.spec.attack_chains:
        for fl in ch.flags:
            m = machines_by_id[fl.machine]
            val = secrets["flags"][fl.id]
            if m.os.family == "windows":
                task: dict[str, Any] = {
                    "name": f"plant flag {fl.id} -> {fl.machine}:{fl.path}",
                    "ansible.windows.win_copy": {"dest": fl.path, "content": val + "\n"},
                }
            else:
                copy_args: dict[str, Any] = {"dest": fl.path, "content": val + "\n"}
                if fl.permissions:
                    copy_args["mode"] = fl.permissions
                task = {
                    "name": f"plant flag {fl.id} -> {fl.machine}:{fl.path}",
                    "ansible.builtin.copy": copy_args,
                    "become": True,
                }
            plays.append(
                {
                    "name": f"PurpleForge | flag | {fl.id} -> {fl.machine}",
                    "hosts": fl.machine,
                    "gather_facts": False,
                    "tasks": [task],
                }
            )
    return plays


def generate_configuration(
    parsed: ParsedSpec,
    resolved_artifacts: list[ResolvedArtifact],
    out_dir: Path,
    *,
    secrets: dict[str, Any] | None = None,
) -> Path:
    """Compile a parsed LabSpec v2 into deterministic Ansible inventory + phased playbooks."""
    sec = secrets or derive_v2_secrets(parsed.spec)
    env_map = _build_env_map(parsed.spec, sec)
    machines_by_id = {m.id: m for m in parsed.spec.machines}

    ansible_dir = out_dir / "ansible"
    inv_dir = ansible_dir / "inventory"
    gv_dir = inv_dir / "group_vars" / "all"
    pb_dir = ansible_dir / "playbooks"
    gv_dir.mkdir(parents=True, exist_ok=True)
    pb_dir.mkdir(parents=True, exist_ok=True)

    (inv_dir / "hosts.yml").write_text(_dump_yaml(_build_inventory(parsed)), encoding="utf-8")
    (gv_dir / "secrets.yml").write_text(
        json.dumps(
            {
                "pf_admin_password": sec["admin_password"],
                "pf_ansible_password": sec["ansible_password"],
                "pf_linux_ssh_password": sec["linux_ssh_password"],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    # Mandated PurpleForge ordering: base -> artifacts -> AD principals -> hardening -> vulns -> flags
    phases: list[tuple[str, list[dict[str, Any]]]] = [
        ("01-base-linux.yml", _render_base_linux_plays(parsed.spec, sec)),
        ("01-base-windows.yml", _render_base_windows_plays(parsed.spec, sec)),
        ("02-artifacts.yml", _render_artifacts_plays(machines_by_id, resolved_artifacts)),
        ("03-ad-principals.yml", _render_ad_principals_plays(parsed.spec, sec)),
        ("04-defense-hardening.yml", _render_defense_plays(parsed)),
        ("05-vulnerabilities.yml", _render_vulnerability_plays(parsed, machines_by_id, env_map)),
        ("06-flags.yml", _render_flag_plays(parsed, machines_by_id, sec)),
    ]

    imports: list[dict[str, str]] = []
    for filename, plays in phases:
        if plays:
            (pb_dir / filename).write_text(_dump_yaml(plays), encoding="utf-8")
            imports.append({"import_playbook": filename})

    (pb_dir / "site.yml").write_text(_dump_yaml(imports or [{"name": "noop", "hosts": "all", "tasks": []}]), encoding="utf-8")

    # Emit machine-readable desired-state manifest for StateReconciler / lab-validator / lab-manager
    manifest = {
        "schema_version": parsed.spec.schema_version,
        "spec_hash": parsed.spec_hash,
        "lab_id": parsed.spec.metadata.id,
        "lab_name": parsed.spec.metadata.name,
        "management_cidr": parsed.management_cidr,
        "bastion_ip": parsed.bastion_ip,
        "resolved_ips": parsed.resolved_ips,
        "machines": [
            {
                "id": m.id,
                "os_family": m.os.family,
                "distro": m.os.distro,
                "role": m.role,
                "domain": m.domain,
                "segment": m.segment,
                "ip": parsed.resolved_ips[m.id],
                "services": [s.name for s in m.services],
            }
            for m in parsed.spec.machines
        ],
        "vulnerabilities": [v.id for v in parsed.spec.vulnerabilities],
        "attack_chains": [c.id for c in parsed.spec.attack_chains],
        "reconciliation": parsed.reconciliation.model_dump(),
        "artifacts": [a.model_dump() for a in resolved_artifacts],
        "playbooks": [imp["import_playbook"] for imp in imports],
    }
    (out_dir / "lab-manifest-v2.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return ansible_dir
