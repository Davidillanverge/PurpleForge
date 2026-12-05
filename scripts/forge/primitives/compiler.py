"""Deterministic Primitive-to-Ansible Compiler.

Translates generic atomic operations from ``catalog/primitives/`` into idempotent
Ansible tasks (and optional rollback tasks) for Windows and Linux hosts.
Pure translator — performs NO static vulnerability or security-policy validation.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


def _ps_quote(val: Any) -> str:
    return str(val).replace("'", "''")


def _resolve_password(params: dict[str, Any], secrets: dict[str, Any] | None, *, scope: str, key: str) -> str:
    policy = params.get("password_policy") or "generated_strong"
    if policy == "explicit" and params.get("explicit_password"):
        return str(params["explicit_password"])
    if secrets:
        if scope == "ad":
            dom = params.get("domain") or ""
            pw = secrets.get("ad_users", {}).get(f"{dom}\\{key}") or secrets.get("ad_users", {}).get(key)
            if pw:
                return str(pw)
        elif scope == "local":
            pw = secrets.get("local_users", {}).get(key)
            if isinstance(pw, str) and pw:
                return pw
    return str(params.get("explicit_password") or "PurpleForge#2026!")


# --------------------------------------------------------------------------- Software


def _compile_install_software(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    name = str(p.get("name", ""))
    source = str(p.get("source", "package"))
    state = str(p.get("state", "present"))
    if os_family == "windows":
        if source == "url" and p.get("url"):
            task: dict[str, Any] = {
                "name": f"{label} | install_software (url) {name}",
                "ansible.windows.win_package": {
                    "path": str(p["url"]),
                    "arguments": str(p.get("args", "/quiet")),
                    "state": state,
                },
            }
            return [task]
        choco: dict[str, Any] = {"name": name, "state": state}
        if p.get("version"):
            choco["version"] = str(p["version"])
        return [{"name": f"{label} | install_software {name}", "chocolatey.chocolatey.win_chocolatey": choco}]
    pkg: dict[str, Any] = {"name": name, "state": state}
    return [{"name": f"{label} | install_software {name}", "ansible.builtin.package": pkg, "become": True}]


def _compile_configure_software(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    path = str(p.get("config_path", ""))
    fmt = str(p.get("format", "raw"))
    tasks: list[dict[str, Any]] = []
    if fmt == "line" and p.get("line") is not None:
        if os_family == "windows":
            args: dict[str, Any] = {"path": path, "line": str(p["line"]), "create": True}
            if p.get("regexp"):
                args["regexp"] = str(p["regexp"])
            tasks.append({"name": f"{label} | configure_software (line) {path}", "community.windows.win_lineinfile": args})
        else:
            args = {"path": path, "line": str(p["line"]), "create": True}
            if p.get("regexp"):
                args["regexp"] = str(p["regexp"])
            tasks.append({"name": f"{label} | configure_software (line) {path}", "ansible.builtin.lineinfile": args, "become": True})
    elif fmt == "ini" and p.get("section") and p.get("option"):
        if os_family == "windows":
            tasks.append(
                {
                    "name": f"{label} | configure_software (ini) {path}",
                    "community.windows.win_ini_file": {
                        "path": path,
                        "section": str(p["section"]),
                        "option": str(p["option"]),
                        "value": str(p.get("value", "")),
                    },
                }
            )
        else:
            tasks.append(
                {
                    "name": f"{label} | configure_software (ini) {path}",
                    "community.general.ini_file": {
                        "path": path,
                        "section": str(p["section"]),
                        "option": str(p["option"]),
                        "value": str(p.get("value", "")),
                        "create": True,
                    },
                    "become": True,
                }
            )
    else:
        content = p.get("content", "")
        if fmt == "json" and not isinstance(content, str):
            content = json.dumps(content, indent=2) + "\n"
        if os_family == "windows":
            tasks.append({"name": f"{label} | configure_software (raw) {path}", "ansible.windows.win_copy": {"dest": path, "content": str(content)}})
        else:
            tasks.append({"name": f"{label} | configure_software (raw) {path}", "ansible.builtin.copy": {"dest": path, "content": str(content)}, "become": True})

    if p.get("restart_service"):
        svc = str(p["restart_service"])
        if os_family == "windows":
            tasks.append({"name": f"{label} | restart {svc}", "ansible.windows.win_service": {"name": svc, "state": "restarted"}})
        else:
            tasks.append({"name": f"{label} | restart {svc}", "ansible.builtin.systemd": {"name": svc, "state": "restarted"}, "become": True})
    return tasks


# --------------------------------------------------------------------------- Active Directory


def _compile_create_user(p: dict[str, Any], label: str, os_family: str, *, secrets: dict[str, Any] | None = None, **_: Any) -> list[dict[str, Any]]:
    username = _ps_quote(p.get("username", ""))
    display = _ps_quote(p.get("display_name") or username)
    desc = _ps_quote(p.get("description", ""))
    ou = _ps_quote(p["ou"]) if p.get("ou") else ""
    pw = _ps_quote(_resolve_password(p, secrets, scope="ad", key=str(p.get("username", ""))))
    enabled = "$true" if p.get("enabled", True) else "$false"
    never_exp = "$true" if p.get("password_never_expires", True) else "$false"
    path_arg = f"-Path '{ou}'" if ou else ""
    lines = [
        "Import-Module ActiveDirectory",
        "$ErrorActionPreference = 'Stop'",
        f"$pw = ConvertTo-SecureString '{pw}' -AsPlainText -Force",
        f"if (-not (Get-ADUser -Filter \"SamAccountName -eq '{username}'\" -ErrorAction SilentlyContinue)) {{",
        f"  New-ADUser -Name '{display}' -SamAccountName '{username}' -AccountPassword $pw -Enabled {enabled} -PasswordNeverExpires {never_exp} -Description '{desc}' {path_arg}",
        "} else {",
        f"  Set-ADUser -Identity '{username}' -Description '{desc}' -Enabled {enabled}",
        "}",
    ]
    if p.get("dont_require_preauth"):
        lines.append(f"Set-ADAccountControl -Identity '{username}' -DoesNotRequirePreAuth $true")
    if p.get("trusted_for_delegation"):
        lines.append(f"Set-ADAccountControl -Identity '{username}' -TrustedForDelegation $true")
    return [{"name": f"{label} | create_user {username}", "ansible.windows.win_shell": "\n".join(lines), "no_log": True}]


def _compile_create_group(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    name = _ps_quote(p.get("name", ""))
    scope = _ps_quote(p.get("scope", "Global"))
    cat = _ps_quote(p.get("category", "Security"))
    desc = _ps_quote(p.get("description", ""))
    path_arg = f"-Path '{_ps_quote(p['ou'])}'" if p.get("ou") else ""
    script = (
        "Import-Module ActiveDirectory\n"
        "$ErrorActionPreference = 'Stop'\n"
        f"if (-not (Get-ADGroup -Filter \"Name -eq '{name}'\" -ErrorAction SilentlyContinue)) {{\n"
        f"  New-ADGroup -Name '{name}' -GroupScope {scope} -GroupCategory {cat} -Description '{desc}' {path_arg}\n"
        "}"
    )
    return [{"name": f"{label} | create_group {name}", "ansible.windows.win_shell": script}]


def _compile_add_group_member(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    group = _ps_quote(p.get("group", ""))
    members = p.get("members") or []
    lines = ["Import-Module ActiveDirectory", "$ErrorActionPreference = 'Stop'"]
    for m in members:
        lines.append(f"Add-ADGroupMember -Identity '{group}' -Members '{_ps_quote(m)}' -ErrorAction SilentlyContinue")
    return [{"name": f"{label} | add_group_member {group}", "ansible.windows.win_shell": "\n".join(lines)}]


def _compile_set_ad_permission(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    principal = _ps_quote(p.get("principal", ""))
    target_dn = _ps_quote(p.get("target_dn", ""))
    access_type = _ps_quote(p.get("access_type", "Allow"))
    rights = p.get("rights") or ["GenericAll"]
    guid = p.get("extended_right_guid")
    lines = [
        "Import-Module ActiveDirectory",
        "$ErrorActionPreference = 'Stop'",
        f"$sid = (Get-ADObject -Filter \"SamAccountName -eq '{principal}'\" -Properties objectSid).objectSid",
        f"$acl = Get-Acl ('AD:{target_dn}')",
    ]
    for right in rights:
        r = _ps_quote(right)
        if guid:
            lines.append(
                f"$rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, "
                f"[System.DirectoryServices.ActiveDirectoryRights]::{r}, "
                f"[System.Security.AccessControl.AccessControlType]::{access_type}, [Guid]'{_ps_quote(guid)}')"
            )
        else:
            lines.append(
                f"$rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, "
                f"[System.DirectoryServices.ActiveDirectoryRights]::{r}, "
                f"[System.Security.AccessControl.AccessControlType]::{access_type})"
            )
        lines.append("$acl.AddAccessRule($rule)")
    lines.append(f"Set-Acl -Path ('AD:{target_dn}') -AclObject $acl")
    return [{"name": f"{label} | set_ad_permission {principal} -> {target_dn}", "ansible.windows.win_shell": "\n".join(lines)}]


def _compile_configure_spn(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    account = _ps_quote(p.get("account", ""))
    spns = p.get("spns") or []
    op = "Remove" if p.get("state") == "absent" else "Add"
    lines = ["Import-Module ActiveDirectory", "$ErrorActionPreference = 'Stop'"]
    for spn in spns:
        lines.append(f"Set-ADUser -Identity '{account}' -ServicePrincipalNames @{{{op}='{_ps_quote(spn)}'}}")
    return [{"name": f"{label} | configure_spn {account}", "ansible.windows.win_shell": "\n".join(lines)}]


def _compile_configure_trust(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    src = _ps_quote(p.get("source_domain", ""))
    tgt = _ps_quote(p.get("target_domain", ""))
    direction = str(p.get("direction", "bidirectional"))
    twoway = "/twoway" if direction == "bidirectional" else ""
    pw = _ps_quote(p.get("trust_password") or "TrustPass#2026!")
    script = f"netdom trust '{src}' /domain:'{tgt}' /add {twoway} /passwordt:'{pw}'"
    return [{"name": f"{label} | configure_trust {src} <-> {tgt}", "ansible.windows.win_shell": script, "no_log": True}]


def _compile_configure_gpo(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    gpo = _ps_quote(p.get("gpo_name", ""))
    lines = [
        "Import-Module GroupPolicy",
        "$ErrorActionPreference = 'Stop'",
        f"if (-not (Get-GPO -Name '{gpo}' -ErrorAction SilentlyContinue)) {{ New-GPO -Name '{gpo}' | Out-Null }}",
    ]
    if p.get("registry_key") and p.get("value_name"):
        lines.append(
            f"Set-GPRegistryValue -Name '{gpo}' -Key '{_ps_quote(p['registry_key'])}' "
            f"-ValueName '{_ps_quote(p['value_name'])}' -Type {_ps_quote(p.get('value_type', 'DWord'))} "
            f"-Value '{_ps_quote(p.get('value', ''))}'"
        )
    if p.get("link_target"):
        lines.append(f"New-GPLink -Name '{gpo}' -Target '{_ps_quote(p['link_target'])}' -ErrorAction SilentlyContinue | Out-Null")
    return [{"name": f"{label} | configure_gpo {gpo}", "ansible.windows.win_shell": "\n".join(lines)}]


def _compile_configure_adcs_template(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    tname = _ps_quote(p.get("template_name", ""))
    lines = [
        "Import-Module ActiveDirectory",
        "$ErrorActionPreference = 'Stop'",
        "$cfgNC = (Get-ADRootDSE).configurationNamingContext",
        f"$tplDN = \"CN={tname},CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfgNC\"",
    ]
    if p.get("name_flag") is not None:
        lines.append(f"Set-ADObject -Identity $tplDN -Replace @{{'msPKI-Certificate-Name-Flag'={int(p['name_flag'])}}}")
    if p.get("enrollment_flag") is not None:
        lines.append(f"Set-ADObject -Identity $tplDN -Replace @{{'msPKI-Enrollment-Flag'={int(p['enrollment_flag'])}}}")
    if p.get("publish", True):
        lines.append(f"certutil -SetCATemplates +{tname}")
    return [{"name": f"{label} | configure_adcs_template {tname}", "ansible.windows.win_shell": "\n".join(lines)}]


# --------------------------------------------------------------------------- Windows Host


def _compile_modify_registry(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    args: dict[str, Any] = {
        "path": str(p.get("path", "")),
        "name": str(p.get("name", "")),
        "type": str(p.get("type", "dword")),
        "state": str(p.get("state", "present")),
    }
    if p.get("data") is not None:
        args["data"] = p["data"]
    return [{"name": f"{label} | modify_registry {args['path']}\\{args['name']}", "ansible.windows.win_regedit": args}]


def _compile_configure_service(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    svc: dict[str, Any] = {
        "name": str(p.get("name", "")),
        "start_mode": str(p.get("start_mode", "auto")),
        "state": str(p.get("state", "started")),
    }
    if p.get("display_name"):
        svc["display_name"] = str(p["display_name"])
    if p.get("bin_path"):
        svc["path"] = str(p["bin_path"])
    if p.get("run_as"):
        svc["username"] = str(p["run_as"])
    tasks: list[dict[str, Any]] = [{"name": f"{label} | configure_service {svc['name']}", "ansible.windows.win_service": svc}]
    if p.get("dacl_sddl"):
        tasks.append(
            {
                "name": f"{label} | configure_service DACL {svc['name']}",
                "ansible.windows.win_shell": f"sc.exe sdset '{_ps_quote(svc['name'])}' '{_ps_quote(p['dacl_sddl'])}'",
            }
        )
    return tasks


def _compile_configure_firewall(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    rule: dict[str, Any] = {
        "name": str(p.get("rule_name", f"pf-{label}")),
        "direction": str(p.get("direction", "in")),
        "action": str(p.get("action", "allow")),
        "protocol": str(p.get("protocol", "tcp")),
        "profiles": list(p.get("profiles") or ["domain", "private", "public"]),
        "state": str(p.get("state", "present")),
        "enabled": True,
    }
    if p.get("local_port"):
        rule["localport"] = str(p["local_port"])
    if p.get("remote_ip"):
        rule["remoteip"] = str(p["remote_ip"])
    return [{"name": f"{label} | configure_firewall {rule['name']}", "community.windows.win_firewall_rule": rule}]


def _compile_create_scheduled_task(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    task: dict[str, Any] = {
        "name": str(p.get("name", f"pf-task-{label}")),
        "actions": [{"path": str(p.get("executable", "")), "arguments": str(p.get("arguments", ""))}],
        "username": str(p.get("run_as", "SYSTEM")),
        "state": str(p.get("state", "present")),
        "enabled": True,
    }
    return [{"name": f"{label} | create_scheduled_task {task['name']}", "community.windows.win_scheduled_task": task}]


# --------------------------------------------------------------------------- Linux Host


def _compile_create_local_user(p: dict[str, Any], label: str, os_family: str, *, secrets: dict[str, Any] | None = None, **_: Any) -> list[dict[str, Any]]:
    username = str(p.get("username", ""))
    groups = list(p.get("groups") or [])
    pw = _resolve_password(p, secrets, scope="local", key=username)
    if os_family == "windows":
        return [
            {
                "name": f"{label} | create_local_user {username}",
                "ansible.windows.win_user": {"name": username, "password": pw, "groups": groups, "state": "present"},
                "no_log": True,
            }
        ]
    tasks: list[dict[str, Any]] = [
        {
            "name": f"{label} | create_local_user {username}",
            "ansible.builtin.user": {
                "name": username,
                "groups": groups,
                "append": True,
                "shell": str(p.get("shell", "/bin/bash")),
                "create_home": True,
                "state": "present",
            },
            "become": True,
        },
        {
            "name": f"{label} | set password {username}",
            "ansible.builtin.shell": f"printf '%s:%s\\n' '{username}' \"$PF_PW\" | chpasswd",
            "environment": {"PF_PW": pw},
            "no_log": True,
            "become": True,
        },
    ]
    for idx, rule in enumerate(p.get("sudo_rules") or []):
        tasks.append(
            {
                "name": f"{label} | sudo rule[{idx}] {username}",
                "ansible.builtin.copy": {
                    "dest": f"/etc/sudoers.d/pf-{username}-{idx}",
                    "content": f"{username} {rule}\n",
                    "mode": "0440",
                    "validate": "visudo -cf %s",
                },
                "become": True,
            }
        )
    return tasks


def _compile_configure_systemd_service(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    raw_name = str(p.get("name", "pf-service"))
    unit_name = re.sub(r"[^a-z0-9_-]+", "-", raw_name.lower()).strip("-") or "pf-service"
    env_lines = "\n".join(f"Environment={k}={v}" for k, v in (p.get("environment") or {}).items())
    unit = (
        "[Unit]\n"
        f"Description=PurpleForge {unit_name}\n"
        "After=network.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"User={p.get('user', 'root')}\n"
        f"WorkingDirectory={p.get('working_dir', '/opt')}\n"
        f"{env_lines + chr(10) if env_lines else ''}"
        f"ExecStart={p.get('exec_start', '')}\n"
        "Restart=on-failure\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    return [
        {
            "name": f"{label} | install systemd unit {unit_name}",
            "ansible.builtin.copy": {"dest": f"/etc/systemd/system/{unit_name}.service", "content": unit, "mode": "0644"},
            "become": True,
        },
        {
            "name": f"{label} | ensure systemd {unit_name}",
            "ansible.builtin.systemd": {
                "name": unit_name,
                "enabled": bool(p.get("enabled", True)),
                "state": str(p.get("state", "started")),
                "daemon_reload": True,
            },
            "become": True,
        },
    ]


def _compile_configure_cron(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    return [
        {
            "name": f"{label} | configure_cron {p.get('name', 'job')}",
            "ansible.builtin.cron": {
                "name": str(p.get("name", f"pf-{label}")),
                "user": str(p.get("user", "root")),
                "minute": str(p.get("minute", "*/5")),
                "hour": str(p.get("hour", "*")),
                "job": str(p.get("job", "")),
                "state": str(p.get("state", "present")),
            },
            "become": True,
        }
    ]


# --------------------------------------------------------------------------- Filesystem


def _compile_create_file(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    dest = str(p.get("path", ""))
    content = str(p.get("content", ""))
    tasks: list[dict[str, Any]] = []
    if p.get("ensure_parent", True) and dest:
        parent = str(Path(dest).parent)
        if os_family == "windows":
            parent_win = dest.rsplit("\\", 1)[0] if "\\" in dest else ""
            if parent_win:
                tasks.append({"name": f"{label} | ensure parent {parent_win}", "ansible.windows.win_file": {"path": parent_win, "state": "directory"}})
        elif parent and parent != "/":
            tasks.append({"name": f"{label} | ensure parent {parent}", "ansible.builtin.file": {"path": parent, "state": "directory", "mode": "0755"}, "become": True})
    if os_family == "windows":
        tasks.append({"name": f"{label} | create_file {dest}", "ansible.windows.win_copy": {"dest": dest, "content": content}})
    else:
        copy_args: dict[str, Any] = {"dest": dest, "content": content, "mode": str(p.get("mode", "0644"))}
        if p.get("owner"):
            copy_args["owner"] = str(p["owner"])
        if p.get("group"):
            copy_args["group"] = str(p["group"])
        tasks.append({"name": f"{label} | create_file {dest}", "ansible.builtin.copy": copy_args, "become": True})
    return tasks


def _compile_set_file_permissions(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    path = str(p.get("path", ""))
    if os_family == "windows":
        return [
            {
                "name": f"{label} | set_file_permissions (NTFS) {path}",
                "ansible.windows.win_acl": {
                    "path": path,
                    "user": str(p.get("principal", "Authenticated Users")),
                    "rights": str(p.get("rights", "Modify")),
                    "type": str(p.get("type", "allow")),
                    "state": str(p.get("state", "present")),
                },
            }
        ]
    fargs: dict[str, Any] = {"path": path}
    if p.get("owner"):
        fargs["owner"] = str(p["owner"])
    if p.get("group"):
        fargs["group"] = str(p["group"])
    if p.get("mode"):
        fargs["mode"] = str(p["mode"])
    if p.get("recurse"):
        fargs["recurse"] = True
    return [{"name": f"{label} | set_file_permissions (POSIX) {path}", "ansible.builtin.file": fargs, "become": True}]


# --------------------------------------------------------------------------- Network


def _compile_expose_service(p: dict[str, Any], label: str, os_family: str, *, supernet: str = "10.0.0.0/8", **_: Any) -> list[dict[str, Any]]:
    svc = str(p.get("service_name", "svc"))
    port = int(p.get("port", 80))
    proto = str(p.get("protocol", "tcp"))
    cidr = str(p.get("allowed_cidr") or supernet)
    state = str(p.get("state", "present"))
    if os_family == "windows":
        return [
            {
                "name": f"{label} | expose_service {svc} ({port}/{proto})",
                "community.windows.win_firewall_rule": {
                    "name": f"PurpleForge expose {svc} ({port}/{proto})",
                    "direction": "in",
                    "action": "allow",
                    "protocol": proto,
                    "localport": str(port),
                    "remoteip": cidr,
                    "profiles": ["domain", "private", "public"],
                    "state": state,
                    "enabled": True,
                },
            }
        ]
    action = "allow" if state == "present" else "delete allow"
    return [
        {
            "name": f"{label} | expose_service {svc} ({port}/{proto})",
            "ansible.builtin.shell": f"if command -v ufw >/dev/null 2>&1; then ufw {action} from {cidr} to any port {port} proto {proto}; else true; fi",
            "become": True,
        }
    ]


def _compile_configure_dns(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    zone = _ps_quote(p.get("zone", ""))
    rec = _ps_quote(p.get("record_name", ""))
    rtype = str(p.get("record_type", "A")).upper()
    val = _ps_quote(p.get("value", ""))
    if os_family == "windows":
        if rtype == "CNAME":
            cmd = f"Add-DnsServerResourceRecordCName -ZoneName '{zone}' -Name '{rec}' -HostNameAlias '{val}' -ErrorAction SilentlyContinue"
        elif rtype == "TXT":
            cmd = f"Add-DnsServerResourceRecord -ZoneName '{zone}' -Name '{rec}' -Txt -DescriptiveText '{val}' -ErrorAction SilentlyContinue"
        else:
            cmd = f"Add-DnsServerResourceRecordA -ZoneName '{zone}' -Name '{rec}' -IPv4Address '{val}' -ErrorAction SilentlyContinue"
        return [{"name": f"{label} | configure_dns {rec}.{zone} ({rtype})", "ansible.windows.win_shell": cmd}]
    fqdn = f"{p.get('record_name', '')}.{p.get('zone', '')}".strip(".")
    return [
        {
            "name": f"{label} | configure_dns (/etc/hosts) {fqdn}",
            "ansible.builtin.lineinfile": {
                "path": "/etc/hosts",
                "line": f"{p.get('value', '')} {fqdn}",
                "state": str(p.get("state", "present")),
            },
            "become": True,
        }
    ]


# --------------------------------------------------------------------------- System escape hatch


def _compile_exec_script(p: dict[str, Any], label: str, os_family: str, *, env_vars: dict[str, str] | None = None, **_: Any) -> list[dict[str, Any]]:
    script = str(p.get("script", ""))
    if os_family == "windows":
        task: dict[str, Any] = {"name": f"{label} | exec_script (powershell)", "ansible.windows.win_shell": script}
    else:
        task = {"name": f"{label} | exec_script (bash)", "ansible.builtin.shell": script, "become": bool(p.get("become", True))}
    if env_vars:
        task["environment"] = dict(env_vars)
    return [task]


# --------------------------------------------------------------------------- Dispatch table

_HANDLERS = {
    "install_software": _compile_install_software,
    "configure_software": _compile_configure_software,
    "create_user": _compile_create_user,
    "create_group": _compile_create_group,
    "add_group_member": _compile_add_group_member,
    "set_ad_permission": _compile_set_ad_permission,
    "configure_spn": _compile_configure_spn,
    "configure_trust": _compile_configure_trust,
    "configure_gpo": _compile_configure_gpo,
    "configure_adcs_template": _compile_configure_adcs_template,
    "modify_registry": _compile_modify_registry,
    "configure_service": _compile_configure_service,
    "configure_firewall": _compile_configure_firewall,
    "create_scheduled_task": _compile_create_scheduled_task,
    "create_local_user": _compile_create_local_user,
    "configure_systemd_service": _compile_configure_systemd_service,
    "configure_cron": _compile_configure_cron,
    "create_file": _compile_create_file,
    "set_file_permissions": _compile_set_file_permissions,
    "expose_service": _compile_expose_service,
    "configure_dns": _compile_configure_dns,
    "exec_script": _compile_exec_script,
}


def compile_primitive_step(
    primitive: str,
    params: dict[str, Any],
    *,
    label: str,
    os_family: str,
    secrets: dict[str, Any] | None = None,
    env_vars: dict[str, str] | None = None,
    supernet: str = "10.0.0.0/8",
) -> list[dict[str, Any]]:
    """Compile one atomic primitive step into deterministic Ansible tasks."""
    handler = _HANDLERS.get(primitive)
    if handler is None:
        raise ValueError(f"unknown primitive {primitive!r}; available: {', '.join(sorted(_HANDLERS))}")
    return handler(
        params,
        label=label,
        os_family=os_family,
        secrets=secrets,
        env_vars=env_vars,
        supernet=supernet,
    )


def compile_primitive_rollback(
    primitive: str,
    params: dict[str, Any],
    *,
    label: str,
    os_family: str,
) -> list[dict[str, Any]]:
    """Best-effort deterministic inverse tasks for hot-change rollback."""
    if primitive == "exec_script" and params.get("rollback_script"):
        mod = "ansible.windows.win_shell" if os_family == "windows" else "ansible.builtin.shell"
        t: dict[str, Any] = {"name": f"{label} | rollback exec_script", mod: str(params["rollback_script"])}
        if os_family == "linux":
            t["become"] = True
        return [t]
    if primitive == "create_file" and params.get("path"):
        if os_family == "windows":
            return [{"name": f"{label} | rollback create_file", "ansible.windows.win_file": {"path": str(params["path"]), "state": "absent"}}]
        return [{"name": f"{label} | rollback create_file", "ansible.builtin.file": {"path": str(params["path"]), "state": "absent"}, "become": True}]
    if primitive in ("modify_registry", "configure_firewall", "create_scheduled_task", "configure_cron", "expose_service", "configure_dns", "configure_spn", "install_software"):
        inv = dict(params)
        inv["state"] = "absent"
        return compile_primitive_step(primitive, inv, label=f"{label}:rollback", os_family=os_family)
    return []
