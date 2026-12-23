"""Pure phase compilers for Ansible playbooks (01..08)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import jinja2

from forge.artifacts import ResolvedArtifact
from forge.core import TEMPLATES_DIR, yaml_scalar
from forge.infra import wazuh_enabled
from forge.models import DeploymentProfile, LabSpecV2, MachineSpec, ParsedSpec
from forge.primitives import (
    compile_primitive_step,
    normalize_ad_container,
    ps_apply_ad_acl_lines,
    ps_quote,
    ps_set_spn_unique,
    wrap_block_rescue,
)

_BUILTIN_WIN_SERVICES: dict[str, str] = {
    "iis": "iis-install.yml",
    "w3svc": "iis-install.yml",
    "iis-web": "iis-install.yml",
    "web-server": "iis-install.yml",
    "mssql": "mssql-install.yml",
    "mssqlserver": "mssql-install.yml",
    "adcs": "adcs-install.yml",
    "ad-cs": "adcs-install.yml",
    "certsvc": "adcs-install.yml",
    "ca": "adcs-install.yml",
}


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


def _host_needs_iis(spec: LabSpecV2, host_id: str) -> bool:
    for art in spec.artifacts:
        if host_id in art.target_machines and "inetpub" in (art.destination or "").lower():
            return True
    for v in spec.vulnerabilities:
        for step in v.steps:
            t = step.target or (v.targets[0] if v.targets else "")
            if t != host_id:
                continue
            blob = f"{step.params.get('path', '')} {step.params.get('service_name', '')}".lower()
            if "inetpub" in blob or "w3svc" in blob:
                return True
    return False


def _host_needs_mssql(spec: LabSpecV2, host_id: str) -> bool:
    hid = host_id.lower()
    for art in spec.artifacts:
        if host_id in art.target_machines and "sql server" in (art.destination or "").lower():
            return True
    for v in spec.vulnerabilities:
        for step in v.steps:
            t = step.target or (v.targets[0] if v.targets else "")
            if t != host_id:
                continue
            blob = " ".join(str(val) for val in step.params.values()).lower()
            if any(tok in blob for tok in ("invoke-sqlcmd", "sqlcmd", "xp_cmdshell", "mssqlserver")):
                return True
    if spec.active_directory:
        for u in spec.active_directory.principals.users:
            for spn in u.spns:
                sl = spn.lower()
                if sl.startswith("mssqlsvc/") and (f"/{hid}." in sl or sl.endswith(f"/{hid}") or f"/{hid}:" in sl):
                    return True
    return False


def _host_needs_adcs(spec: LabSpecV2, host_id: str) -> bool:
    for v in spec.vulnerabilities:
        for step in v.steps:
            t = step.target or (v.targets[0] if v.targets else "")
            if t == host_id and step.primitive == "configure_adcs_template":
                return True
    return False


def render_services_and_apps(spec: LabSpecV2, out_dir: Path) -> list[dict[str, Any]]:
    plays: list[dict[str, Any]] = []
    services_dst = out_dir / "ansible" / "services"

    for m in spec.machines:
        installed_tpls: set[str] = set()
        for svc in m.services:
            key = svc.name.lower()
            tpl_name = _BUILTIN_WIN_SERVICES.get(key) or _BUILTIN_WIN_SERVICES.get(svc.type.lower())
            if m.os.family == "windows" and not tpl_name and ("iis" in key or "w3svc" in key):
                tpl_name = "iis-install.yml"
            if m.os.family == "windows" and tpl_name and tpl_name not in installed_tpls:
                src = TEMPLATES_DIR / "ansible" / "services" / tpl_name
                if src.is_file():
                    installed_tpls.add(tpl_name)
                    services_dst.mkdir(parents=True, exist_ok=True)
                    shutil.copy(src, services_dst / tpl_name)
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
        # Auto-install IIS if a Windows host receives inetpub artifacts or W3SVC vulnerability steps
        if m.os.family == "windows" and "iis-install.yml" not in installed_tpls and _host_needs_iis(spec, m.id):
            src = TEMPLATES_DIR / "ansible" / "services" / "iis-install.yml"
            if src.is_file():
                installed_tpls.add("iis-install.yml")
                services_dst.mkdir(parents=True, exist_ok=True)
                shutil.copy(src, services_dst / "iis-install.yml")
                plays.append(
                    {
                        "name": f"PurpleForge | service | iis (auto-detected) -> {m.id}",
                        "hosts": m.id,
                        "gather_facts": False,
                        "tasks": [{"name": "install iis", "ansible.builtin.include_tasks": "../services/iis-install.yml"}],
                    }
                )
        # Auto-install MSSQL if a Windows host has SQL Server artifacts, MSSQLSvc SPNs, or sqlcmd/xp_cmdshell steps
        if m.os.family == "windows" and "mssql-install.yml" not in installed_tpls and _host_needs_mssql(spec, m.id):
            src = TEMPLATES_DIR / "ansible" / "services" / "mssql-install.yml"
            if src.is_file():
                installed_tpls.add("mssql-install.yml")
                services_dst.mkdir(parents=True, exist_ok=True)
                shutil.copy(src, services_dst / "mssql-install.yml")
                plays.append(
                    {
                        "name": f"PurpleForge | service | mssql (auto-detected) -> {m.id}",
                        "hosts": m.id,
                        "gather_facts": False,
                        "tasks": [{"name": "install mssql", "ansible.builtin.include_tasks": "../services/mssql-install.yml"}],
                    }
                )
        # Auto-install ADCS Enterprise Root CA if a Windows host configures ADCS certificate templates
        if m.os.family == "windows" and "adcs-install.yml" not in installed_tpls and _host_needs_adcs(spec, m.id):
            src = TEMPLATES_DIR / "ansible" / "services" / "adcs-install.yml"
            if src.is_file():
                installed_tpls.add("adcs-install.yml")
                services_dst.mkdir(parents=True, exist_ok=True)
                shutil.copy(src, services_dst / "adcs-install.yml")
                plays.append(
                    {
                        "name": f"PurpleForge | service | adcs (auto-detected) -> {m.id}",
                        "hosts": m.id,
                        "gather_facts": False,
                        "tasks": [{"name": "install adcs", "ansible.builtin.include_tasks": "../services/adcs-install.yml"}],
                    }
                )
    return plays


def render_artifacts(machines_by_id: dict[str, MachineSpec], resolved_artifacts: list[ResolvedArtifact]) -> list[dict[str, Any]]:
    """Group artifact copies per host (1 play per machine) so hosts run in parallel."""
    tasks_by_host: dict[str, list[dict[str, Any]]] = {}
    for art in resolved_artifacts:
        if not art.local_dir:
            continue
        for mid in art.target_machines:
            m = machines_by_id.get(mid)
            if m is None:
                continue
            src_rel = f"../../artifacts/{art.id}/"
            if m.os.family == "windows":
                win_dest = art.destination.replace("/", "\\").rstrip("\\") + "\\"
                task: dict[str, Any] = {"name": f"artifact {art.id} -> {mid}:{art.destination}", "ansible.windows.win_copy": {"src": src_rel, "dest": win_dest}}
            else:
                task = {"name": f"artifact {art.id} -> {mid}:{art.destination}", "ansible.builtin.copy": {"src": src_rel, "dest": art.destination}, "become": True}
            tasks_by_host.setdefault(mid, []).append(task)
    return [
        {"name": f"PurpleForge | artifacts | {mid}", "hosts": mid, "gather_facts": False, "tasks": tasks}
        for mid, tasks in tasks_by_host.items()
    ]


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

        # Collect all OUs (from domain.ous + group/user .ou) and expand parent OUs top-down
        # so child OUs never fail if a parent OU was omitted or declared out of order.
        raw_ous: list[str] = list(d.ous)
        raw_ous.extend(g.ou for g in ad.principals.groups if g.domain == d.fqdn and g.ou)
        raw_ous.extend(u.ou for u in ad.principals.users if u.domain == d.fqdn and u.ou)
        expanded_ous: dict[str, str] = {}
        suffix_l = "," + domain_dn.lower()
        for raw_ou in raw_ous:
            norm_ou, is_builtin = normalize_ad_container(raw_ou, domain_dn)
            if is_builtin or not norm_ou.upper().startswith("OU="):
                continue
            cur_dn = norm_ou
            while cur_dn.lower().endswith(suffix_l) and cur_dn.upper().startswith("OU="):
                expanded_ous.setdefault(cur_dn.lower(), cur_dn)
                parts = cur_dn.split(",", 1)
                if len(parts) < 2:
                    break
                cur_dn = parts[1].strip()
        for norm_ou in sorted(expanded_ous.values(), key=lambda x: x.count(",")):
            parts = norm_ou.split(",", 1)
            ou_name = parts[0].removeprefix("OU=").removeprefix("ou=")
            parent = parts[1].strip() if len(parts) > 1 else domain_dn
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
                f"{{ New-ADUser -Name '{uname}' -DisplayName '{display}' -SamAccountName '{uname}' -AccountPassword $pw -Enabled $true -PasswordNeverExpires $true -Description '{desc}' {path_arg} }}"
            )
            for grp in u.groups:
                lines.append(f"Add-ADGroupMember -Identity '{ps_quote(grp)}' -Members '{uname}' -ErrorAction SilentlyContinue")
            for spn in u.spns:
                lines.append(ps_set_spn_unique(u.username, spn))
            if u.dont_require_preauth:
                lines.append(f"Set-ADAccountControl -Identity '{uname}' -DoesNotRequirePreAuth $true")
            if u.trusted_for_delegation:
                lines.append(f"Set-ADAccountControl -Identity '{uname}' -TrustedForDelegation $true")

        if len(lines) > 2:
            plays.append(
                {
                    "name": f"PurpleForge | ad-principals | {d.fqdn} -> {dc}",
                    "hosts": dc,
                    "gather_facts": False,
                    "tasks": [{"name": f"configure AD principals for {d.fqdn}", "ansible.windows.win_shell": "\n".join(lines), "no_log": True}],
                }
            )

    # Multi-domain AD trusts + DNS conditional forwarders (explicit d.trust or
    # inferred parent-child pairs when a domain FQDN is a subdomain of another).
    domains_by_fqdn = {d.fqdn: d for d in ad.domains}
    dc_ip_by_domain = {m.domain: m.ip for m in spec.machines if m.role == "domain-controller" and m.domain and m.ip}
    trust_pairs: list[tuple[str, str, str, str]] = []  # (src_fqdn, tgt_fqdn, trust_type, direction)
    seen_pairs: set[tuple[str, str]] = set()
    for d in ad.domains:
        if d.trust is not None and d.trust.target in domains_by_fqdn:
            pair_key = tuple(sorted((d.fqdn, d.trust.target)))
            if pair_key not in seen_pairs:
                seen_pairs.add(pair_key)
                trust_pairs.append((d.fqdn, d.trust.target, d.trust.type, d.trust.direction))
        elif d.trust is None:
            for other in ad.domains:
                if other.fqdn != d.fqdn and d.fqdn.endswith("." + other.fqdn):
                    pair_key = tuple(sorted((d.fqdn, other.fqdn)))
                    if pair_key not in seen_pairs:
                        seen_pairs.add(pair_key)
                        trust_pairs.append((d.fqdn, other.fqdn, "forest", "bidirectional"))

    admin_pw = ps_quote(secrets.get("admin_password", ""))
    for src_fqdn, tgt_fqdn, trust_type, direction in trust_pairs:
        src_dc, tgt_dc = dc_by_domain.get(src_fqdn), dc_by_domain.get(tgt_fqdn)
        src_ip, tgt_ip = dc_ip_by_domain.get(src_fqdn), dc_ip_by_domain.get(tgt_fqdn)
        if not (src_dc and tgt_dc and src_ip and tgt_ip):
            continue
        src_nb = ps_quote(domains_by_fqdn[src_fqdn].netbios)
        tgt_nb = ps_quote(domains_by_fqdn[tgt_fqdn].netbios)
        # 1. DNS resolution between both DCs:
        #    - parent DC -> child subdomain: DNS zone delegation (Windows DNS rejects
        #      Add-DnsServerConditionalForwarderZone with WIN32 9604 when authoritative for parent)
        #    - child -> parent or separate forests: DNS conditional forwarder
        for host_dc, host_fqdn, peer_dc, peer_fqdn, peer_ip in (
            (src_dc, src_fqdn, tgt_dc, tgt_fqdn, tgt_ip),
            (tgt_dc, tgt_fqdn, src_dc, src_fqdn, src_ip),
        ):
            hf = ps_quote(host_fqdn)
            pf = ps_quote(peer_fqdn)
            pi = ps_quote(peer_ip)
            if peer_fqdn.endswith("." + host_fqdn):
                child_label = ps_quote(peer_fqdn[: -(len(host_fqdn) + 1)])
                ns_fqdn = ps_quote(f"{peer_dc}.{peer_fqdn}")
                dns_task_name = f"add DNS zone delegation for {peer_fqdn} in {host_fqdn}"
                dns_cmd = (
                    f"$del = $null; try {{ $del = Get-DnsServerZoneDelegation -Name '{hf}' -ChildZoneName '{child_label}' -ErrorAction Stop }} catch {{ $del = $null }}; "
                    f"if (-not $del) {{ Add-DnsServerZoneDelegation -Name '{hf}' -ChildZoneName '{child_label}' -NameServer '{ns_fqdn}' -IPAddress '{pi}' -ErrorAction Stop }}; exit 0"
                )
            else:
                dns_task_name = f"add DNS conditional forwarder for {peer_fqdn}"
                dns_cmd = (
                    f"$z = $null; try {{ $z = Get-DnsServerZone -Name '{pf}' -ErrorAction Stop }} catch {{ $z = $null }}; "
                    f"if (-not $z) {{ Add-DnsServerConditionalForwarderZone -Name '{pf}' -MasterServers '{pi}' -ReplicationScope Domain -ErrorAction Stop }}; exit 0"
                )
            plays.append(
                {
                    "name": f"PurpleForge | ad-trust-dns | {host_dc} -> {peer_fqdn}",
                    "hosts": host_dc,
                    "gather_facts": False,
                    "tasks": [{"name": dns_task_name, "ansible.windows.win_shell": dns_cmd}],
                }
            )
        # 2. Idempotent AD trust via netdom
        twoway = "/twoway" if direction == "bidirectional" else ""
        forest_flag = "/foresttransitive:yes" if trust_type == "forest" else ""
        sf, tf = ps_quote(src_fqdn), ps_quote(tgt_fqdn)
        trust_ps = "\n".join(
            [
                "Import-Module ActiveDirectory",
                f"if (-not (Get-ADTrust -Filter \"Name -eq '{tf}'\" -ErrorAction SilentlyContinue)) {{",
                f"  netdom trust '{sf}' /domain:'{tf}' /add {twoway} {forest_flag} "
                f"/userD:'{tgt_nb}\\Administrator' /passwordD:'{admin_pw}' "
                f"/userO:'{src_nb}\\Administrator' /passwordO:'{admin_pw}'",
                "  if ($LASTEXITCODE -ne 0) { throw \"netdom trust failed with exit $LASTEXITCODE\" }",
                "}",
            ]
        )
        plays.append(
            {
                "name": f"PurpleForge | ad-trust | {src_fqdn} <-> {tgt_fqdn}",
                "hosts": src_dc,
                "gather_facts": False,
                "tasks": [
                    {
                        "name": f"configure AD trust {src_fqdn} <-> {tgt_fqdn} ({trust_type}/{direction})",
                        "ansible.windows.win_shell": trust_ps,
                        "no_log": True,
                    }
                ],
            }
        )

    # Apply AD ACLs AFTER all domains' OUs/groups/users AND inter-domain trusts/DNS are configured,
    # so cross-domain principals (e.g. CHILD\Group -> ROOT\User) resolve cleanly via LSA/GC.
    # No passwords are present here, so omit no_log to keep ACL errors diagnosable.
    for d in ad.domains:
        dc = dc_by_domain.get(d.fqdn)
        if not dc:
            continue
        domain_dn = ",".join(f"DC={p}" for p in d.fqdn.split("."))
        acl_lines = ["Import-Module ActiveDirectory", "$ErrorActionPreference = 'Stop'"]
        for ace in ad.principals.acls:
            if ace.domain and ace.domain != d.fqdn:
                continue
            target_dn = normalize_ad_container(ace.target, domain_dn)[0] if ace.target.upper().startswith(("OU=", "CN=")) else ace.target
            acl_lines.extend(ps_apply_ad_acl_lines(ace.principal, target_dn, list(ace.rights)))
        if len(acl_lines) > 2:
            plays.append(
                {
                    "name": f"PurpleForge | ad-acls | {d.fqdn} -> {dc}",
                    "hosts": dc,
                    "gather_facts": False,
                    "tasks": [{"name": f"configure AD ACLs for {d.fqdn}", "ansible.windows.win_shell": "\n".join(acl_lines)}],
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
    baseline_enabled = yaml_scalar(baseline != "none")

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
        baseline=baseline,
        baseline_enabled=baseline_enabled,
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


def _already_in_ad_principals(spec: LabSpecV2, primitive: str, params: dict[str, Any]) -> bool:
    """Return True if an AD primitive step duplicates what 03-ad-principals.yml already applied."""
    if spec.active_directory is None:
        return False
    users = spec.active_directory.principals.users
    if primitive == "configure_spn" and params.get("state", "present") != "absent":
        acct = str(params.get("account", "")).lower()
        spns = {str(s).lower() for s in (params.get("spns") or [])}
        for u in users:
            if u.username.lower() == acct and spns and spns.issubset({s.lower() for s in u.spns}):
                return True
    if primitive == "add_group_member":
        grp = str(params.get("group", "")).lower()
        members = {str(m).lower() for m in (params.get("members") or [])}
        declared_members = {u.username.lower() for u in users if grp in {g.lower() for g in u.groups}}
        if members and members.issubset(declared_members):
            return True
    return False


def _coalesce_ad_win_shell(tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge consecutive ActiveDirectory win_shell tasks on the same host into one PowerShell session.

    Only plain name + win_shell tasks are merged: any other key (become, vars,
    no_log, environment...) changes how the task runs and would be lost.
    """
    out: list[dict[str, Any]] = []
    ad_buf: list[tuple[str, list[str]]] = []

    def flush() -> None:
        if not ad_buf:
            return
        if len(ad_buf) == 1:
            name, body = ad_buf[0]
            out.append({"name": name, "ansible.windows.win_shell": "\n".join(["Import-Module ActiveDirectory", "$ErrorActionPreference = 'Stop'", *body])})
        else:
            names = ", ".join(n.split(" | ")[-1] for n, _ in ad_buf)
            merged = ["Import-Module ActiveDirectory", "$ErrorActionPreference = 'Stop'"]
            for _, body in ad_buf:
                merged.extend(body)
            out.append({"name": f"batched AD steps ({len(ad_buf)}): {names}", "ansible.windows.win_shell": "\n".join(merged)})
        ad_buf.clear()

    for t in tasks:
        shell = t.get("ansible.windows.win_shell")
        if (
            isinstance(shell, str)
            and t.keys() <= {"name", "ansible.windows.win_shell"}
            and "Import-Module ActiveDirectory" in shell
        ):
            body = [
                ln for ln in shell.splitlines()
                if ln.strip() not in ("Import-Module ActiveDirectory", "$ErrorActionPreference = 'Stop'")
            ]
            ad_buf.append((str(t.get("name", "ad-step")), body))
        else:
            flush()
            out.append(t)
    flush()
    return out


def render_vulnerabilities(
    parsed: ParsedSpec, machines_by_id: dict[str, MachineSpec], env_map: dict[str, str], secrets: dict[str, Any]
) -> list[dict[str, Any]]:
    """Compile vulnerabilities grouped per host, deduplicating AD principals and batching AD win_shell calls."""
    tasks_by_host: dict[str, list[dict[str, Any]]] = {}
    for vuln in parsed.spec.vulnerabilities:
        for idx, step in enumerate(vuln.steps):
            if _already_in_ad_principals(parsed.spec, step.primitive, step.params):
                continue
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
                tasks_by_host.setdefault(mid, []).extend(tasks)

    plays: list[dict[str, Any]] = []
    for mid, raw_tasks in tasks_by_host.items():
        merged = _coalesce_ad_win_shell(raw_tasks)
        wrapped = [
            blk
            for idx, t in enumerate(merged)
            for blk in wrap_block_rescue([t], label=f"vuln:{mid}:task{idx}")
        ]
        plays.append({"name": f"PurpleForge | vulnerabilities | {mid}", "hosts": mid, "gather_facts": False, "tasks": wrapped})
    return plays


def render_flags(spec: LabSpecV2, machines_by_id: dict[str, MachineSpec], secrets: dict[str, Any]) -> list[dict[str, Any]]:
    """Group flag planting per host (1 play per machine; single PowerShell call on Windows)."""
    win_flags: dict[str, list[tuple[str, str, str]]] = {}
    linux_tasks: dict[str, list[dict[str, Any]]] = {}

    for ch in spec.attack_chains:
        for fl in ch.flags:
            m = machines_by_id.get(fl.machine)
            if m is None:
                continue
            content = secrets["flags"].get(fl.id, f"PF{{{fl.id}}}")
            if m.os.family == "windows":
                win_flags.setdefault(fl.machine, []).append((fl.id, fl.path, content))
            else:
                linux_tasks.setdefault(fl.machine, []).append(
                    {
                        "name": f"plant flag {fl.id} -> {fl.machine}:{fl.path}",
                        "ansible.builtin.copy": {"dest": fl.path, "content": content + "\n", "mode": fl.permissions or "0644"},
                        "become": True,
                    }
                )

    plays: list[dict[str, Any]] = []
    for mid, items in win_flags.items():
        lines = ["$ErrorActionPreference = 'Stop'"]
        for _, fpath, val in items:
            fp = ps_quote(fpath)
            lines.append(f"$d = Split-Path -Parent '{fp}'; if ($d -and -not (Test-Path $d)) {{ New-Item -ItemType Directory -Path $d -Force | Out-Null }}")
            lines.append(f"Set-Content -Path '{fp}' -Value '{ps_quote(val)}' -Encoding UTF8")
        ids = ", ".join(fid for fid, _, _ in items)
        plays.append(
            {
                "name": f"PurpleForge | flags | {mid} ({ids})",
                "hosts": mid,
                "gather_facts": False,
                "tasks": [{"name": f"plant {len(items)} flag(s) on {mid}", "ansible.windows.win_shell": "\n".join(lines)}],
            }
        )
    for mid, tasks in linux_tasks.items():
        plays.append({"name": f"PurpleForge | flags | {mid}", "hosts": mid, "gather_facts": False, "tasks": tasks})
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
    net_t = tel.get("network") if isinstance(tel.get("network"), dict) else {}
    ids_t = tel.get("ids") if isinstance(tel.get("ids"), dict) else {}
    zeek = net_t.get("provider") == "zeek" and net_t.get("enabled", True)
    suricata = any(
        isinstance(d, dict) and d.get("provider") == "suricata" and d.get("enabled", True)
        for d in (ids_t, net_t)
    )
    wazuh = wazuh_enabled(profile)
    if elastic or warp or mde or wazuh or zeek or suricata:
        tpl_path = TEMPLATES_DIR / "ansible" / "playbooks" / "telemetry-provisioning.yml.j2"
        if tpl_path.is_file():
            tpl = jinja2.Template(tpl_path.read_text(encoding="utf-8"), keep_trailing_newline=True)
            (out_dir / "ansible" / "playbooks" / "07-telemetry.yml").write_text(
                tpl.render(
                    lab_name=parsed.spec.metadata.id,
                    elastic_agent_hosts=win_hosts if elastic else [],
                    warp_hosts=win_hosts if warp else [],
                    mde_hosts=win_hosts if mde else [],
                    wazuh_hosts=[m.id for m in parsed.spec.machines] if wazuh else [],
                    zeek_hosts=["zeek_sensors"] if zeek else [],
                    suricata_hosts=["suricata_sensors"] if suricata else [],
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
                tpl.render(lab_name=parsed.spec.metadata.id, caldera_hosts=win_hosts), encoding="utf-8"
            )
            added.append("08-bas.yml")
    return added
