"""Pure phase compilers for Ansible playbooks (01..08)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import jinja2

from forge.artifacts import ResolvedArtifact
from forge.core import REPO_ROOT, TEMPLATES_DIR, yaml_scalar
from forge.defense import BASELINE_ROLES, resolve_cis_skip_vars
from forge.models import DeploymentProfile, LabSpecV2, MachineSpec, ParsedSpec
from forge.primitives import (
    compile_primitive_step,
    normalize_ad_container,
    ps_quote,
    ps_resolve_dn_lines,
    ps_set_spn_unique,
    wrap_block_rescue,
)

_BUILTIN_WIN_SERVICES: dict[str, str] = {"iis": "iis.yml", "mssql": "mssql.yml"}


def build_env_map(spec: LabSpecV2, secrets: dict[str, Any]) -> dict[str, str]:
    env = {"PF_LAB_ID": spec.metadata.id}
    for k, v in secrets.get("ad_users", {}).items():
        if "\\" not in k:
            env[f"PF_AD_PW_{k.upper().replace('-', '_')}"] = str(v)
    return env


def render_base_linux(spec: LabSpecV2, secrets: dict[str, Any], env_map: dict[str, str]) -> list[dict[str, Any]]:
    plays: list[dict[str, Any]] = []
    for m in spec.machines:
        if m.os.family != "linux":
            continue
        tasks: list[dict[str, Any]] = []
        if m.packages:
            tasks.append({"name": f"{m.id} | install packages", "ansible.builtin.package": {"name": list(m.packages), "state": "present"}, "become": True})
        for u in m.local_users:
            pw = secrets["local_users"].get(m.id, {}).get(u.username, "")
            tasks.extend(
                compile_primitive_step(
                    "create_local_user",
                    {"username": u.username, "groups": list(u.groups), "sudo_rules": list(u.sudo_rules), "password_policy": "explicit", "explicit_password": pw},
                    label=m.id, os_family="linux",
                )
            )
        for idx, step in enumerate(m.custom_configs):
            tasks.extend(
                compile_primitive_step(
                    step.primitive, step.params, label=f"{m.id}:custom[{idx}]", os_family="linux",
                    secrets=secrets, env_vars=env_map, supernet=spec.network.supernet,
                )
            )
        if tasks:
            plays.append({"name": f"PurpleForge | base-linux | {m.id}", "hosts": m.id, "gather_facts": True, "tasks": tasks})
    return plays


def render_base_windows(spec: LabSpecV2, secrets: dict[str, Any], env_map: dict[str, str]) -> list[dict[str, Any]]:
    plays: list[dict[str, Any]] = []
    for m in spec.machines:
        if m.os.family != "windows":
            continue
        tasks: list[dict[str, Any]] = []
        # Promoted Domain Controllers have no local SAM database; win_user fails after 00-ad-topology.yml.
        if m.role != "domain-controller":
            for u in m.local_users:
                pw = secrets["local_users"].get(m.id, {}).get(u.username, "")
                tasks.append(
                    {
                        "name": f"{m.id} | ensure local user {u.username}",
                        "ansible.windows.win_user": {"name": u.username, "password": pw, "groups": list(u.groups), "state": "present"},
                        "no_log": True,
                    }
                )
        for idx, step in enumerate(m.custom_configs):
            tasks.extend(
                compile_primitive_step(
                    step.primitive, step.params, label=f"{m.id}:custom[{idx}]", os_family="windows",
                    secrets=secrets, env_vars=env_map, supernet=spec.network.supernet,
                )
            )
        if tasks:
            plays.append({"name": f"PurpleForge | base-windows | {m.id}", "hosts": m.id, "gather_facts": False, "tasks": tasks})
    return plays


def render_services_and_apps(spec: LabSpecV2, out_dir: Path) -> list[dict[str, Any]]:
    plays: list[dict[str, Any]] = []
    services_dst = out_dir / "ansible" / "services"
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
                            "tasks": [{"name": f"install {svc.name}", "ansible.builtin.include_tasks": f"../services/{tpl_name}"}],
                        }
                    )
            elif m.os.family == "linux" and svc.type == "package":
                plays.append(
                    {
                        "name": f"PurpleForge | service | {svc.name} -> {m.id}",
                        "hosts": m.id,
                        "gather_facts": False,
                        "tasks": [{"name": f"install {svc.name}", "ansible.builtin.package": {"name": svc.name, "state": "present"}, "become": True}],
                    }
                )
    return plays


def render_artifacts(machines_by_id: dict[str, MachineSpec], resolved_artifacts: list[ResolvedArtifact]) -> list[dict[str, Any]]:
    plays: list[dict[str, Any]] = []
    for art in resolved_artifacts:
        if not art.local_dir:
            continue
        for mid in art.target_machines:
            m = machines_by_id.get(mid)
            if m is None:
                continue
            src_rel = f"../../artifacts/{art.id}/"
            if m.os.family == "windows":
                task: dict[str, Any] = {"name": f"artifact {art.id} -> {mid}:{art.destination}", "ansible.windows.win_copy": {"src": src_rel, "dest": art.destination}}
            else:
                task = {"name": f"artifact {art.id} -> {mid}:{art.destination}", "ansible.builtin.copy": {"src": src_rel, "dest": art.destination}, "become": True}
            plays.append({"name": f"PurpleForge | artifact | {art.id} -> {mid}", "hosts": mid, "gather_facts": False, "tasks": [task]})
    return plays


def render_ad_principals(spec: LabSpecV2, secrets: dict[str, Any]) -> list[dict[str, Any]]:
    if spec.active_directory is None:
        return []
    plays: list[dict[str, Any]] = []
    dc_by_domain = {m.domain: m.id for m in spec.machines if m.role == "domain-controller" and m.domain}
    ad = spec.active_directory

    for d in ad.domains:
        dc = dc_by_domain.get(d.fqdn)
        if not dc:
            continue
        domain_dn = ",".join(f"DC={p}" for p in d.fqdn.split("."))
        lines = ["Import-Module ActiveDirectory", "$ErrorActionPreference = 'Stop'"]

        for ou in d.ous:
            norm_ou, is_builtin = normalize_ad_container(ou, domain_dn)
            if is_builtin:
                continue
            parts = norm_ou.split(",", 1)
            ou_name = parts[0].removeprefix("OU=")
            parent = parts[1] if len(parts) > 1 else ""
            lines.append(
                f"if (-not (Get-ADOrganizationalUnit -Filter \"DistinguishedName -eq '{ps_quote(norm_ou)}'\" -ErrorAction SilentlyContinue)) "
                f"{{ New-ADOrganizationalUnit -Name '{ps_quote(ou_name)}' -Path '{ps_quote(parent)}' -ProtectedFromAccidentalDeletion $false }}"
            )

        for g in ad.principals.groups:
            if g.domain != d.fqdn:
                continue
            g_ou = normalize_ad_container(g.ou, domain_dn)[0] if g.ou else ""
            path_arg = f"-Path '{ps_quote(g_ou)}'" if g_ou else ""
            lines.append(
                f"if (-not (Get-ADGroup -Filter \"Name -eq '{ps_quote(g.name)}'\" -ErrorAction SilentlyContinue)) "
                f"{{ New-ADGroup -Name '{ps_quote(g.name)}' -GroupScope Global {path_arg} }}"
            )

        for u in ad.principals.users:
            if u.domain != d.fqdn:
                continue
            pw = ps_quote(secrets["ad_users"].get(f"{d.fqdn}\\{u.username}", ""))
            u_ou = normalize_ad_container(u.ou, domain_dn)[0] if u.ou else ""
            path_arg = f"-Path '{ps_quote(u_ou)}'" if u_ou else ""
            desc = ps_quote(u.description)
            display = ps_quote(u.display_name or u.username)
            uname = ps_quote(u.username)
            lines.append(
                f"$pw = ConvertTo-SecureString '{pw}' -AsPlainText -Force; "
                f"if (-not (Get-ADUser -Filter \"SamAccountName -eq '{uname}'\" -ErrorAction SilentlyContinue)) "
                f"{{ New-ADUser -Name '{display}' -SamAccountName '{uname}' -AccountPassword $pw -Enabled $true -PasswordNeverExpires $true -Description '{desc}' {path_arg} }}"
            )
            for grp in u.groups:
                lines.append(f"Add-ADGroupMember -Identity '{ps_quote(grp)}' -Members '{uname}' -ErrorAction SilentlyContinue")
            for spn in u.spns:
                lines.append(ps_set_spn_unique(u.username, spn))
            if u.dont_require_preauth:
                lines.append(f"Set-ADAccountControl -Identity '{uname}' -DoesNotRequirePreAuth $true")
            if u.trusted_for_delegation:
                lines.append(f"Set-ADAccountControl -Identity '{uname}' -TrustedForDelegation $true")

        for ace in ad.principals.acls:
            if ace.domain and ace.domain != d.fqdn:
                continue
            lines.append(f"$sid = (Get-ADObject -Filter \"SamAccountName -eq '{ps_quote(ace.principal)}'\" -Properties objectSid).objectSid")
            lines.extend(ps_resolve_dn_lines(ace.target))
            lines.append('$acl = Get-Acl ("AD:$targetDn")')
            for right in ace.rights:
                lines.append(
                    f"$rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, "
                    f"[System.DirectoryServices.ActiveDirectoryRights]::{ps_quote(right)}, "
                    "[System.Security.AccessControl.AccessControlType]::Allow); $acl.AddAccessRule($rule)"
                )
            lines.append('Set-Acl -Path ("AD:$targetDn") -AclObject $acl')

        if len(lines) > 2:
            plays.append(
                {
                    "name": f"PurpleForge | ad-principals | {d.fqdn} -> {dc}",
                    "hosts": dc,
                    "gather_facts": False,
                    "tasks": [{"name": f"configure AD principals for {d.fqdn}", "ansible.windows.win_shell": "\n".join(lines), "no_log": True}],
                }
            )
    return plays


def render_defense_playbook(parsed: ParsedSpec, ad_groups: dict[str, list[str]], out_dir: Path) -> bool:
    spec = parsed.spec
    controls = parsed.reconciliation.resolved_controls
    win_machines = [m for m in spec.machines if m.os.family == "windows"]
    baseline = spec.defense.hardening.baseline
    if not win_machines or not (controls or spec.defense.edr or spec.defense.deception or baseline != "none"):
        return False

    apply_to = spec.defense.hardening.apply_to
    target_machines = win_machines if apply_to == "all" else [m for m in win_machines if m.role in set(apply_to) or m.id in set(apply_to)]
    if not target_machines:
        return False

    all_target_hosts = [m.id for m in target_machines]
    excluded_keys = [c.control for c in parsed.reconciliation.excluded_controls]

    hardening_groups: list[dict[str, Any]] = []
    bl_cfg = BASELINE_ROLES.get(baseline)
    if bl_cfg:
        role_by_os, tags_by_role = bl_cfg["role_by_os"], bl_cfg["tags_by_role"]
        by_os: dict[str, list[MachineSpec]] = {}
        for m in target_machines:
            if m.os.distro in role_by_os:
                by_os.setdefault(m.os.distro, []).append(m)
        for distro, mlist in sorted(by_os.items()):
            tags = list(dict.fromkeys(t for m in mlist for t in tags_by_role.get(m.role, [])))
            hardening_groups.append(
                {
                    "os": distro,
                    "role_name": role_by_os[distro],
                    "hosts": [m.id for m in mlist],
                    "tags": tags,
                    "skip_rule_vars": resolve_cis_skip_vars(baseline, distro, excluded_keys),
                }
            )

    edr_rendered = []
    for e in spec.defense.edr:
        if e.product != "defender-av":
            continue
        e_hosts = [m.id for m in win_machines] if e.targets == "all" else [m.id for m in win_machines if m.role in set(e.targets) or m.id in set(e.targets)]
        if e_hosts:
            edr_rendered.append({"product": e.product, "mode": e.mode, "targets": e_hosts, "settings": [(k, yaml_scalar(v)) for k, v in e.settings.items()]})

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
    mssql_hosts = [m.id for m in target_machines if any(s.name.lower() == "mssql" for s in m.services)]
    iis_hosts = [m.id for m in target_machines if any(s.name.lower() == "iis" for s in m.services)]
    dc_hosts = list(ad_groups["domain_controllers"]) + list(ad_groups["domain_controllers_additional"]) + list(ad_groups["child_domain_controllers"])
    laps_schema_host = ad_groups["domain_controllers"][0] if ad_groups["domain_controllers"] else None

    tpl_path = TEMPLATES_DIR / "ansible" / "playbooks" / "defensive-controls.yml.j2"
    if not tpl_path.is_file():
        return False
    tpl = jinja2.Template(tpl_path.read_text(encoding="utf-8"), keep_trailing_newline=True)
    rendered = tpl.render(
        hardening={"groups": hardening_groups},
        edr=edr_rendered,
        all_target_hosts=all_target_hosts,
        controls=controls_rendered,
        mssql_hosts=mssql_hosts,
        iis_hosts=iis_hosts,
        dc_hosts=dc_hosts,
        laps_schema_host=laps_schema_host,
        deception=spec.defense.deception or {},
    )
    (out_dir / "ansible" / "playbooks" / "04-defense-hardening.yml").write_text(rendered, encoding="utf-8")
    return True


def render_vulnerabilities(
    parsed: ParsedSpec, machines_by_id: dict[str, MachineSpec], env_map: dict[str, str], secrets: dict[str, Any]
) -> list[dict[str, Any]]:
    plays: list[dict[str, Any]] = []
    for vuln in parsed.spec.vulnerabilities:
        for idx, step in enumerate(vuln.steps):
            targets = [step.target] if step.target else list(vuln.targets)
            for mid in targets:
                m = machines_by_id.get(mid)
                if m is None:
                    continue
                tasks = compile_primitive_step(
                    step.primitive, step.params,
                    label=f"vuln:{vuln.id}:step{idx}:{step.primitive}->{mid}",
                    os_family=m.os.family, secrets=secrets, env_vars=env_map, supernet=parsed.spec.network.supernet,
                )
                plays.append(
                    {
                        "name": f"PurpleForge | vuln | {vuln.id} | {step.primitive} -> {mid}",
                        "hosts": mid,
                        "gather_facts": False,
                        "tasks": wrap_block_rescue(tasks, label=f"vuln:{vuln.id}:{step.primitive}"),
                    }
                )
    return plays


def render_flags(spec: LabSpecV2, machines_by_id: dict[str, MachineSpec], secrets: dict[str, Any]) -> list[dict[str, Any]]:
    plays: list[dict[str, Any]] = []
    for ch in spec.attack_chains:
        for fl in ch.flags:
            m = machines_by_id.get(fl.machine)
            if m is None:
                continue
            content = secrets["flags"].get(fl.id, f"PF{{{fl.id}}}") + "\n"
            if m.os.family == "windows":
                task: dict[str, Any] = {"name": f"plant flag {fl.id} -> {fl.machine}:{fl.path}", "ansible.windows.win_copy": {"dest": fl.path, "content": content}}
            else:
                args: dict[str, Any] = {"dest": fl.path, "content": content, "mode": fl.permissions or "0644"}
                task = {"name": f"plant flag {fl.id} -> {fl.machine}:{fl.path}", "ansible.builtin.copy": args, "become": True}
            plays.append({"name": f"PurpleForge | flag | {fl.id} -> {fl.machine}", "hosts": fl.machine, "gather_facts": False, "tasks": [task]})
    return plays


def render_telemetry_and_bas(parsed: ParsedSpec, profile: DeploymentProfile | None, out_dir: Path) -> list[str]:
    if profile is None:
        return []
    added: list[str] = []
    win_hosts = [m.id for m in parsed.spec.machines if m.os.family == "windows"]
    tel = profile.telemetry or {}
    elastic = any(isinstance(tel.get(k), dict) and tel[k].get("provider") == "elastic" and tel[k].get("enabled", True) for k in ("edr", "siem"))
    swg = tel.get("swg") if isinstance(tel.get("swg"), dict) else {}
    warp = swg.get("provider") == "cloudflare" and swg.get("enabled", True)
    edr_t = tel.get("edr") if isinstance(tel.get("edr"), dict) else {}
    mde = edr_t.get("provider") == "microsoft-defender" and edr_t.get("enabled", True)
    if elastic or warp or mde:
        tpl_path = TEMPLATES_DIR / "ansible" / "playbooks" / "telemetry-provisioning.yml.j2"
        if tpl_path.is_file():
            tpl = jinja2.Template(tpl_path.read_text(encoding="utf-8"), keep_trailing_newline=True)
            (out_dir / "ansible" / "playbooks" / "07-telemetry.yml").write_text(
                tpl.render(lab_name=parsed.spec.metadata.id, elastic_agent_hosts=win_hosts if elastic else [], warp_hosts=win_hosts if warp else [], mde_hosts=win_hosts if mde else []),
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
                tpl.render(lab_name=parsed.spec.metadata.id, caldera_hosts=win_hosts), encoding="utf-8"
            )
            added.append("08-bas.yml")
    return added
