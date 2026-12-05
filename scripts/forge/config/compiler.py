"""Configuration Generator (LabSpec v2 -> deterministic Ansible inventory + playbooks).

Supports Windows (WinRM) and Linux (SSH via WireGuard bastion), preserves
PurpleForge's mandated deploy order (topology -> base -> services/apps ->
artifacts -> AD principals -> hardening -> scenario configs -> flags ->
telemetry/BAS), and compiles generic configuration drivers cleanly.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any

import jinja2
import yaml

from forge.artifacts.resolver import ResolvedArtifact
from forge.core import (
    CONTROL_CIS_RULES_PATH,
    HARDENING_DIR,
    REPO_ROOT,
    TEMPLATES_DIR,
    THEMES_DIR,
    WINDOWS_ADMIN_USERNAME,
    WINRM_AUTOMATION_USERNAME,
    WINRM_PORT,
    load_yaml,
    yaml_scalar,
)
from forge.infra.base import derive_v2_secrets
from forge.primitives import compile_primitive_step
from forge.spec.models import DeploymentProfile, LabSpecV2, MachineSpec, ParsedSpec

from .drivers import compile_implementation, wrap_block_rescue

_BUILTIN_WIN_SERVICES = {
    "mssql": "mssql-install.yml",
    "adcs": "adcs-install.yml",
    "iis": "iis-install.yml",
    "ftp": "ftp-install.yml",
    "wsus": "wsus-install.yml",
}
_BUILTIN_WIN_APPS = {
    "jenkins": "jenkins-install.yml",
}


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


def _dump_yaml(data: Any) -> str:
    return "---\n" + yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=120)


def _domain_netbios_map(spec: LabSpecV2) -> dict[str, str]:
    if spec.active_directory is None:
        return {}
    return {d.fqdn: d.netbios for d in spec.active_directory.domains}


def _build_inventory(parsed: ParsedSpec, *, provider: str = "azure") -> tuple[dict[str, Any], dict[str, list[str]]]:
    """Build Ansible inventory dict and return (inventory, ad_groups)."""
    spec = parsed.spec
    windows_hosts: dict[str, Any] = {}
    linux_hosts: dict[str, Any] = {}
    role_groups: dict[str, dict[str, Any]] = {}
    segment_groups: dict[str, dict[str, Any]] = {}

    # GOAD-compatible AD topology groups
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
    child_domains = {
        d.fqdn
        for d in (spec.active_directory.domains if spec.active_directory else [])
        if d.trust and d.trust.type == "parent-child"
    }
    trust_domains = {
        d.fqdn
        for d in (spec.active_directory.domains if spec.active_directory else [])
        if d.trust and d.trust.type != "parent-child"
    }
    dc_ip_by_domain: dict[str, str] = {}
    for m in spec.machines:
        if m.role == "domain-controller" and m.domain and m.domain not in dc_ip_by_domain:
            dc_ip_by_domain[m.domain] = parsed.resolved_ips[m.id]

    seen_dc_domain: set[str] = set()
    for m in spec.machines:
        ip = parsed.resolved_ips[m.id]
        hvars: dict[str, Any] = {
            "ansible_host": ip,
            "hostname": m.id,
            "pf_role": m.role,
            "pf_segment": m.segment,
            "pf_os_family": m.os.family,
            "pf_os_distro": m.os.distro,
        }
        if m.domain:
            hvars["pf_domain"] = m.domain
            hvars["domain"] = m.domain
            hvars["domain_netbios"] = netbios_by_fqdn.get(m.domain, m.domain.split(".")[0].upper())
            hvars["domain_username"] = f"{hvars['domain_netbios']}\\Administrator"
            if m.domain in dc_ip_by_domain:
                hvars["dns_domain_ip"] = dc_ip_by_domain[m.domain]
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
            elif m.role == "member-server" and m.domain:
                ad_groups["member_servers"].append(m.id)
            elif m.role == "workstation" and m.domain:
                ad_groups["workstations"].append(m.id)
            elif m.role == "standalone" or not m.domain:
                ad_groups["standalone_servers"].append(m.id)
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
    for gname, hosts in sorted(role_groups.items()):
        children[gname] = {"hosts": hosts}
    for gname, hosts in sorted(segment_groups.items()):
        children[gname] = {"hosts": hosts}
    for gname, host_list in ad_groups.items():
        if host_list:
            children[gname] = {"hosts": {h: {} for h in host_list}}

    inv = {
        "all": {
            "vars": {
                "pf_lab_id": spec.metadata.id,
                "pf_provider": provider,
                "pf_supernet": spec.network.supernet,
                "pf_bastion_ip": parsed.bastion_ip,
            },
            "children": children,
        }
    }
    return inv, ad_groups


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


def _render_services_and_apps(spec: LabSpecV2, out_dir: Path) -> list[dict[str, Any]]:
    """Provision declared machine services/apps using reusable installers or systemd units."""
    plays: list[dict[str, Any]] = []
    services_dst = out_dir / "ansible" / "services"
    apps_dst = out_dir / "ansible" / "apps"
    pb_files_dst = out_dir / "ansible" / "playbooks" / "files" / "mssql"

    for m in spec.machines:
        for svc in m.services:
            key = svc.name.lower()
            if m.os.family == "windows" and key in _BUILTIN_WIN_SERVICES:
                tpl_name = _BUILTIN_WIN_SERVICES[key]
                src = TEMPLATES_DIR / "ansible" / "services" / tpl_name
                if src.is_file():
                    services_dst.mkdir(parents=True, exist_ok=True)
                    shutil.copy(src, services_dst / tpl_name)
                    if key == "mssql":
                        goad_ini = REPO_ROOT / "vendor" / "GOAD" / "ansible" / "roles" / "mssql" / "files" / "sql_conf.ini.MSSQL_2019.j2"
                        if goad_ini.is_file():
                            pb_files_dst.mkdir(parents=True, exist_ok=True)
                            shutil.copy(goad_ini, pb_files_dst / goad_ini.name)
                    plays.append(
                        {
                            "name": f"PurpleForge | service | {svc.name} -> {m.id}",
                            "hosts": m.id,
                            "gather_facts": False,
                            "tasks": [
                                {
                                    "name": f"install {svc.name} on {m.id}",
                                    "ansible.builtin.include_tasks": f"../services/{tpl_name}",
                                }
                            ],
                        }
                    )
            elif m.os.family == "windows" and key in _BUILTIN_WIN_APPS:
                tpl_name = _BUILTIN_WIN_APPS[key]
                src = TEMPLATES_DIR / "ansible" / "apps" / tpl_name
                if src.is_file():
                    apps_dst.mkdir(parents=True, exist_ok=True)
                    shutil.copy(src, apps_dst / tpl_name)
                    plays.append(
                        {
                            "name": f"PurpleForge | app | {svc.name} -> {m.id}",
                            "hosts": m.id,
                            "gather_facts": False,
                            "tasks": [
                                {
                                    "name": f"install app {svc.name} on {m.id}",
                                    "ansible.builtin.include_tasks": f"../apps/{tpl_name}",
                                }
                            ],
                        }
                    )
            elif m.os.family == "linux" and svc.type == "custom-service":
                exec_start = str(svc.config.get("exec_start", "")).strip()
                work_dir = str(svc.config.get("working_directory", "/opt"))
                run_user = str(svc.config.get("user", "root"))
                if exec_start:
                    unit_name = re.sub(r"[^a-z0-9_-]+", "-", key).strip("-") or "custom-svc"
                    unit_body = (
                        "[Unit]\n"
                        f"Description=PurpleForge service {svc.name}\n"
                        "After=network.target\n\n"
                        "[Service]\n"
                        "Type=simple\n"
                        f"User={run_user}\n"
                        f"WorkingDirectory={work_dir}\n"
                        f"ExecStart={exec_start}\n"
                        "Restart=on-failure\n\n"
                        "[Install]\n"
                        "WantedBy=multi-user.target\n"
                    )
                    plays.append(
                        {
                            "name": f"PurpleForge | linux-service | {svc.name} -> {m.id}",
                            "hosts": m.id,
                            "gather_facts": False,
                            "tasks": [
                                {
                                    "name": f"install systemd unit for {unit_name}",
                                    "ansible.builtin.copy": {
                                        "dest": f"/etc/systemd/system/{unit_name}.service",
                                        "content": unit_body,
                                        "mode": "0644",
                                    },
                                    "become": True,
                                },
                                {
                                    "name": f"enable and start {unit_name}",
                                    "ansible.builtin.systemd": {
                                        "name": unit_name,
                                        "enabled": True,
                                        "state": "started",
                                        "daemon_reload": True,
                                    },
                                    "become": True,
                                },
                            ],
                        }
                    )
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


def _render_ad_population(spec: LabSpecV2, ad_groups: dict[str, list[str]], out_dir: Path) -> tuple[bool, dict[str, str]]:
    """Optionally run scripts/population.py to render ad-population.yml for realistic AD filler objects."""
    if spec.active_directory is None or spec.active_directory.population is None:
        return False, {}
    pop = spec.active_directory.population
    theme_id = spec.metadata.theme or "corporate"
    theme_path = THEMES_DIR / f"{theme_id}.yml"
    if not theme_path.is_file():
        return False, {}

    from population import generate_population_plan  # scripts/population.py

    theme = load_yaml(theme_path)
    dc_by_domain: dict[str, str] = {}
    for m in spec.machines:
        if m.role == "domain-controller" and m.domain and m.domain not in dc_by_domain:
            dc_by_domain[m.domain] = m.id

    plans: list[dict[str, Any]] = []
    pop_secrets: dict[str, str] = {}
    for idx, d in enumerate(spec.active_directory.domains):
        dc = dc_by_domain.get(d.fqdn)
        if not dc:
            continue
        plan = generate_population_plan(
            theme=theme,
            domain=d.fqdn,
            user_count=pop.users,
            group_count=max(4, pop.users // 5),
            computer_count=max(2, pop.users // 10),
            seed=spec.metadata.seed + idx,
            density=pop.density,
            include_noise_acls=pop.include_noise_acls,
        )
        for u in plan.get("users", []):
            sam = u.get("sam_account_name") or u.get("name")
            if sam and "password" in u:
                pop_secrets[sam] = u.pop("password")
        plan["run_on"] = dc
        plan["domain_username"] = f"{d.netbios}\\Administrator"
        plans.append(plan)

    if not plans:
        return False, {}

    tpl_path = TEMPLATES_DIR / "ansible" / "playbooks" / "ad-population.yml.j2"
    if not tpl_path.is_file():
        return False, {}
    tpl = jinja2.Template(tpl_path.read_text(encoding="utf-8"), keep_trailing_newline=True)
    pb_path = out_dir / "ansible" / "playbooks" / "03a-ad-population.yml"
    pb_path.write_text(
        tpl.render(lab_name=spec.metadata.id, population_plans=plans),
        encoding="utf-8",
    )
    return True, pop_secrets


def _render_ad_principals_plays(spec: LabSpecV2, secrets: dict[str, Any]) -> list[dict[str, Any]]:
    if spec.active_directory is None:
        return []
    plays: list[dict[str, Any]] = []
    dc_by_domain = {m.domain: m.id for m in spec.machines if m.role == "domain-controller" and m.domain}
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


def _resolve_cis_skip_vars(baseline: str, distro: str, excluded_controls: list[str]) -> list[str]:
    if baseline not in ("cis-l1", "cis-l2") or not CONTROL_CIS_RULES_PATH.is_file():
        return []
    table = load_yaml(CONTROL_CIS_RULES_PATH).get("controls", {})
    allowed_levels = {"l1"} if baseline == "cis-l1" else {"l1", "l2"}
    skip: list[str] = []
    for ctrl in excluded_controls:
        key = ctrl.removeprefix("hardening.controls.")
        row = (table.get(key) or {}).get(distro)
        if row and row.get("level") in allowed_levels:
            for r in row.get("rules", []):
                if r not in skip:
                    skip.append(r)
    return skip


def _render_defense_playbook(parsed: ParsedSpec, ad_groups: dict[str, list[str]], out_dir: Path) -> bool:
    """Render real defensive-controls playbook using ansible-lockdown, pf_controls, pf_defender_av, pf_deception."""
    spec = parsed.spec
    controls = parsed.reconciliation.resolved_controls
    win_machines = [m for m in spec.machines if m.os.family == "windows"]
    baseline = spec.defense.hardening.baseline
    has_defense = bool(controls or spec.defense.edr or spec.defense.deception or baseline != "none")
    if not win_machines or not has_defense:
        return False

    apply_to = spec.defense.hardening.apply_to
    if apply_to == "all":
        target_machines = win_machines
    else:
        target_set = set(apply_to)
        target_machines = [m for m in win_machines if m.role in target_set or m.id in target_set]
    if not target_machines:
        return False

    all_target_hosts = [m.id for m in target_machines]
    excluded_keys = [c.control for c in parsed.reconciliation.excluded_controls]

    # 1. ansible-lockdown baseline groups (cis-l1 / cis-l2 / stig)
    hardening_groups: list[dict[str, Any]] = []
    bl_file = HARDENING_DIR / f"{baseline}.yml"
    if baseline not in ("none", "baseline-controls") and bl_file.is_file():
        bl_cfg = load_yaml(bl_file)
        role_by_os = bl_cfg.get("role_by_os", {})
        tags_by_role = bl_cfg.get("tags_by_role", {})
        by_os: dict[str, list[MachineSpec]] = {}
        for m in target_machines:
            if m.os.distro in role_by_os:
                by_os.setdefault(m.os.distro, []).append(m)
        for distro, mlist in sorted(by_os.items()):
            tags: list[str] = []
            for m in mlist:
                for t in tags_by_role.get(m.role, []):
                    if t not in tags:
                        tags.append(t)
            hardening_groups.append(
                {
                    "os": distro,
                    "role_name": role_by_os[distro],
                    "hosts": [m.id for m in mlist],
                    "tags": tags,
                    "skip_rule_vars": _resolve_cis_skip_vars(baseline, distro, excluded_keys),
                }
            )

    # 2. EDR (pf_defender_av)
    edr_rendered: list[dict[str, Any]] = []
    for e in spec.defense.edr:
        if e.product != "defender-av":
            continue
        if e.targets == "all":
            e_hosts = [m.id for m in win_machines]
        else:
            tset = set(e.targets)
            e_hosts = [m.id for m in win_machines if m.role in tset or m.id in tset]
        if e_hosts:
            edr_rendered.append(
                {
                    "product": e.product,
                    "mode": e.mode,
                    "targets": e_hosts,
                    "settings": [(k, yaml_scalar(v)) for k, v in e.settings.items()],
                }
            )

    # 3. pf_controls toggles
    controls_rendered = {
        "laps": yaml_scalar(controls.get("laps", False)),
        "lsa_protection": yaml_scalar(controls.get("lsa_protection", False)),
        "smb_signing": yaml_scalar(controls.get("smb_signing", "disable")),
        "ldap_signing": yaml_scalar(controls.get("ldap_signing", "disable")),
        "disable_llmnr_nbtns_mdns": yaml_scalar(controls.get("disable_llmnr_nbtns_mdns", False)),
        "credential_guard": yaml_scalar(controls.get("credential_guard", False)),
        "ntlmv2_only": yaml_scalar(controls.get("ntlmv2_only", False)),
        "protected_users_group": [json.dumps(u) for u in controls.get("protected_users_group", [])],
        "mssql_hardening": yaml_scalar(controls.get("mssql_hardening", False)),
        "iis_hardening": yaml_scalar(controls.get("iis_hardening", False)),
    }
    mssql_hosts = [
        m.id for m in target_machines if any(s.name.lower() == "mssql" for s in m.services)
    ]
    iis_hosts = [
        m.id for m in target_machines if any(s.name.lower() == "iis" for s in m.services)
    ]
    all_dcs = set(
        ad_groups["domain_controllers"]
        + ad_groups["domain_controllers_additional"]
        + ad_groups["child_domain_controllers"]
    )
    dc_hosts = [h for h in all_target_hosts if h in all_dcs]
    laps_schema_host = ad_groups["domain_controllers"][0] if ad_groups["domain_controllers"] else (dc_hosts[0] if dc_hosts else None)

    # 4. Deception (pf_deception)
    deception_cfg = spec.defense.deception or {}
    honey_count = int(deception_cfg.get("honey_accounts", 0) or 0)
    honey_names = [f"svc_backup_0{i+1}" for i in range(max(0, honey_count))]
    deception_ctx = {
        "run_on": laps_schema_host if honey_names else None,
        "honey_accounts": honey_names,
    }

    tpl_path = TEMPLATES_DIR / "ansible" / "playbooks" / "defensive-controls.yml.j2"
    tpl = jinja2.Template(tpl_path.read_text(encoding="utf-8"), keep_trailing_newline=True)
    rendered = tpl.render(
        hardening={"groups": hardening_groups},
        edr=edr_rendered,
        all_target_hosts=all_target_hosts,
        controls=controls_rendered,
        mssql_hosts=mssql_hosts,
        iis_hosts=iis_hosts,
        dc_hosts=dc_hosts,
        laps_schema_host_yaml=yaml_scalar(laps_schema_host) if laps_schema_host else "null",
        deception=deception_ctx,
    )
    (out_dir / "ansible" / "playbooks" / "04-defense-hardening.yml").write_text(rendered, encoding="utf-8")
    return True


def _render_vulnerability_plays(
    parsed: ParsedSpec,
    machines_by_id: dict[str, MachineSpec],
    env_map: dict[str, str],
    secrets: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    plays: list[dict[str, Any]] = []
    for vuln in parsed.spec.vulnerabilities:
        if vuln.steps:
            # Group sequential primitive steps by target machine while preserving order
            for step_idx, step in enumerate(vuln.steps):
                target_ids = [step.target] if step.target else list(vuln.targets)
                for mid in target_ids:
                    m = machines_by_id.get(mid)
                    os_family = m.os.family if m else "linux"
                    tasks = compile_primitive_step(
                        step.primitive,
                        step.params,
                        label=f"vuln:{vuln.id}:step{step_idx}:{step.primitive}->{mid}",
                        os_family=os_family,
                        secrets=secrets,
                        env_vars=env_map,
                        supernet=parsed.spec.network.supernet,
                    )
                    plays.append(
                        {
                            "name": f"PurpleForge | vuln | {vuln.id} | {step.primitive} -> {mid}",
                            "hosts": mid,
                            "gather_facts": False,
                            "tasks": wrap_block_rescue(tasks, label=f"vuln:{vuln.id}:{step.primitive}"),
                        }
                    )
        elif vuln.implementation is not None:
            for mid in vuln.targets:
                m = machines_by_id.get(mid)
                os_family = m.os.family if m else "linux"
                tasks = compile_implementation(
                    vuln.implementation,
                    label=f"vuln:{vuln.id}->{mid}",
                    os_family=os_family,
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


def _render_telemetry_and_bas(
    parsed: ParsedSpec,
    profile: DeploymentProfile | None,
    out_dir: Path,
) -> list[str]:
    """Render telemetry-provisioning and bas-provisioning playbooks if enabled in DeploymentProfile."""
    if profile is None:
        return []
    added: list[str] = []
    win_hosts = [m.id for m in parsed.spec.machines if m.os.family == "windows"]
    if not win_hosts:
        return []

    tel = profile.telemetry or {}
    elastic = any(
        isinstance(tel.get(k), dict) and tel[k].get("provider") == "elastic" and tel[k].get("enabled", True)
        for k in ("edr", "siem")
    )
    swg = tel.get("swg") if isinstance(tel.get("swg"), dict) else {}
    warp = swg.get("provider") == "cloudflare" and swg.get("enabled", True)
    edr_tel = tel.get("edr") if isinstance(tel.get("edr"), dict) else {}
    mde = edr_tel.get("provider") == "microsoft-defender" and edr_tel.get("enabled", True)

    if elastic or warp or mde:
        tpl_path = TEMPLATES_DIR / "ansible" / "playbooks" / "telemetry-provisioning.yml.j2"
        if tpl_path.is_file():
            tpl = jinja2.Template(tpl_path.read_text(encoding="utf-8"), keep_trailing_newline=True)
            (out_dir / "ansible" / "playbooks" / "07-telemetry.yml").write_text(
                tpl.render(
                    lab_name=parsed.spec.metadata.id,
                    elastic_agent_hosts=win_hosts if elastic else [],
                    warp_hosts=win_hosts if warp else [],
                    mde_hosts=win_hosts if mde else [],
                ),
                encoding="utf-8",
            )
            added.append("07-telemetry.yml")

    bas = profile.bas or {}
    caldera = bas.get("caldera") if isinstance(bas.get("caldera"), dict) else None
    if caldera is not None and caldera.get("enabled", True):
        tpl_path = TEMPLATES_DIR / "ansible" / "playbooks" / "bas-provisioning.yml.j2"
        if tpl_path.is_file():
            tpl = jinja2.Template(tpl_path.read_text(encoding="utf-8"), keep_trailing_newline=True)
            (out_dir / "ansible" / "playbooks" / "08-bas.yml").write_text(
                tpl.render(lab_name=parsed.spec.metadata.id, caldera_hosts=win_hosts),
                encoding="utf-8",
            )
            added.append("08-bas.yml")
    return added


def generate_configuration(
    parsed: ParsedSpec,
    resolved_artifacts: list[ResolvedArtifact],
    out_dir: Path,
    *,
    secrets: dict[str, Any] | None = None,
    profile: DeploymentProfile | None = None,
) -> Path:
    """Compile a parsed LabSpec v2 into deterministic Ansible inventory + phased playbooks."""
    sec = secrets or derive_v2_secrets(parsed.spec)
    env_map = _build_env_map(parsed.spec, sec)
    machines_by_id = {m.id: m for m in parsed.spec.machines}
    provider = profile.provider if profile else "azure"

    ansible_dir = out_dir / "ansible"
    inv_dir = ansible_dir / "inventory"
    gv_dir = inv_dir / "group_vars" / "all"
    pb_dir = ansible_dir / "playbooks"
    gv_dir.mkdir(parents=True, exist_ok=True)
    pb_dir.mkdir(parents=True, exist_ok=True)

    # Copy ansible.cfg so vendor/GOAD, vendor/ansible-lockdown, and templates/ansible/roles resolve
    cfg_src = TEMPLATES_DIR / "ansible" / "ansible.cfg"
    if cfg_src.is_file():
        shutil.copy(cfg_src, ansible_dir / "ansible.cfg")

    inv, ad_groups = _build_inventory(parsed, provider=provider)
    (inv_dir / "hosts.yml").write_text(_dump_yaml(inv), encoding="utf-8")

    # Optional AD population (also yields per-user population secrets)
    has_population, pop_secrets = _render_ad_population(parsed.spec, ad_groups, out_dir)

    secrets_payload: dict[str, Any] = {
        "pf_admin_password": sec["admin_password"],
        "pf_ansible_password": sec["ansible_password"],
        "pf_linux_ssh_password": sec["linux_ssh_password"],
    }
    if pop_secrets:
        secrets_payload["pf_pop_secrets"] = pop_secrets
    (gv_dir / "secrets.yml").write_text(json.dumps(secrets_payload, indent=2) + "\n", encoding="utf-8")

    imports: list[dict[str, str]] = []

    # Phase 0: Active Directory / Windows topology via vendor/GOAD roles
    has_windows = any(m.os.family == "windows" for m in parsed.spec.machines)
    ad_topo_src = TEMPLATES_DIR / "ansible" / "playbooks" / "ad-topology.yml"
    if has_windows and ad_topo_src.is_file():
        shutil.copy(ad_topo_src, pb_dir / "00-ad-topology.yml")
        imports.append({"import_playbook": "00-ad-topology.yml"})

    # Phase 1 & 2: Base OS, services/apps, artifacts
    early_phases: list[tuple[str, list[dict[str, Any]]]] = [
        ("01-base-linux.yml", _render_base_linux_plays(parsed.spec, sec)),
        ("01-base-windows.yml", _render_base_windows_plays(parsed.spec, sec)),
        ("02-services-apps.yml", _render_services_and_apps(parsed.spec, out_dir)),
        ("02-artifacts.yml", _render_artifacts_plays(machines_by_id, resolved_artifacts)),
    ]
    for filename, plays in early_phases:
        if plays:
            (pb_dir / filename).write_text(_dump_yaml(plays), encoding="utf-8")
            imports.append({"import_playbook": filename})

    # Phase 3: AD population + declared AD principals
    if has_population:
        imports.append({"import_playbook": "03a-ad-population.yml"})
    ad_principals_plays = _render_ad_principals_plays(parsed.spec, sec)
    if ad_principals_plays:
        (pb_dir / "03-ad-principals.yml").write_text(_dump_yaml(ad_principals_plays), encoding="utf-8")
        imports.append({"import_playbook": "03-ad-principals.yml"})

    # Phase 4: Defensive controls & hardening (ALWAYS before vulnerabilities!)
    if _render_defense_playbook(parsed, ad_groups, out_dir):
        imports.append({"import_playbook": "04-defense-hardening.yml"})

    # Replication convergence gate for multi-DC / multi-domain AD
    dc_count = len(ad_groups["domain_controllers"]) + len(ad_groups["domain_controllers_additional"]) + len(ad_groups["child_domain_controllers"])
    if dc_count > 1:
        repl_tpl = TEMPLATES_DIR / "ansible" / "playbooks" / "replication-convergence.yml.j2"
        if repl_tpl.is_file():
            (pb_dir / "04b-replication-convergence.yml").write_text(
                jinja2.Template(repl_tpl.read_text(encoding="utf-8"), keep_trailing_newline=True).render(),
                encoding="utf-8",
            )
            imports.append({"import_playbook": "04b-replication-convergence.yml"})

    # Phase 5 & 6: Vulnerabilities & Flags
    late_phases: list[tuple[str, list[dict[str, Any]]]] = [
        ("05-vulnerabilities.yml", _render_vulnerability_plays(parsed, machines_by_id, env_map, secrets=sec)),
        ("06-flags.yml", _render_flag_plays(parsed, machines_by_id, sec)),
    ]
    for filename, plays in late_phases:
        if plays:
            (pb_dir / filename).write_text(_dump_yaml(plays), encoding="utf-8")
            imports.append({"import_playbook": filename})

    # Phase 7 & 8: Telemetry & BAS agents (from DeploymentProfile)
    for fname in _render_telemetry_and_bas(parsed, profile, out_dir):
        imports.append({"import_playbook": fname})

    (pb_dir / "site.yml").write_text(_dump_yaml(imports or [{"name": "noop", "hosts": "all", "tasks": []}]), encoding="utf-8")

    # Machine-readable desired-state manifest for state discovery, validation & management
    manifest = {
        "schema_version": parsed.spec.schema_version,
        "spec_hash": parsed.spec_hash,
        "lab_id": parsed.spec.metadata.id,
        "lab_name": parsed.spec.metadata.name,
        "provider": profile.provider if profile else None,
        "region": profile.region if profile else None,
        "auto_shutdown": profile.auto_shutdown if profile else None,
        "budget_alert_usd": profile.budget_alert_usd if profile else None,
        "isolation": parsed.spec.network.isolation,
        "supernet": parsed.spec.network.supernet,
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
