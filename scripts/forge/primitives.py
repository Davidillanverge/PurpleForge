"""Unified Primitive Registry, AD/PowerShell Helpers, and Primitive-to-Ansible Compiler.

Single source of truth for all 23 atomic primitives in ``catalog/primitives/``
(including ``exec_script``). No legacy drivers.
"""

from __future__ import annotations

import json
import ntpath
import posixpath
import re
from pathlib import Path
from typing import Any

from .core import PRIMITIVES_DIR, load_yaml

# --------------------------------------------------------------------------- Shared AD / PowerShell helpers

BUILTIN_AD_CONTAINERS = frozenset(
    {
        "users",
        "computers",
        "builtin",
        "foreignsecurityprincipals",
        "managed service accounts",
        "system",
        "program data",
    }
)


def ps_quote(val: Any) -> str:
    return str(val).replace("'", "''")


def normalize_ad_container(dn: str, domain_dn: str) -> tuple[str, bool]:
    """Qualify relative container DNs with ``domain_dn`` and rewrite built-in containers to ``CN=...``.

    Also converts bare or slash-delimited OU paths (e.g. ``"Corp"``, ``"Corp/Users/IT"``)
    into proper LDAP Distinguished Names (``"OU=Corp,DC=..."``, ``"OU=IT,OU=Users,OU=Corp,DC=..."``).
    """
    dn = dn.strip()
    if dn and "dc=" not in dn.lower():
        if dn.upper().startswith(("OU=", "CN=")):
            dn = f"{dn},{domain_dn}" if domain_dn else dn
        elif "=" not in dn:
            segs = [s.strip() for s in dn.replace("\\", "/").split("/") if s.strip()]
            if segs:
                ou_prefix = ",".join(f"OU={s}" for s in reversed(segs))
                dn = f"{ou_prefix},{domain_dn}" if domain_dn else ou_prefix
    parts = dn.split(",", 1)
    if len(parts) == 2 and domain_dn and parts[1].strip().lower() == domain_dn.lower():
        head = parts[0].strip()
        if head.upper().startswith(("OU=", "CN=")) and head[3:].lower() in BUILTIN_AD_CONTAINERS:
            return f"CN={head[3:]},{parts[1].strip()}", True
    return dn, False


def _ps_ad_path_arg(raw_ou: str | None, domain: str | None = None) -> str:
    """Return a PowerShell ``-Path ...`` argument for an AD OU/container, normalizing slash/bare paths."""
    if not raw_ou or not str(raw_ou).strip():
        return ""
    domain_dn = ",".join(f"DC={part}" for part in str(domain).split(".")) if domain else ""
    norm, _ = normalize_ad_container(str(raw_ou), domain_dn)
    if not norm:
        return ""
    if "dc=" not in norm.lower():
        # No domain in primitive params: append current domain DN dynamically in PowerShell
        return f'-Path ("{ps_quote(norm)},$((Get-ADDomain).DistinguishedName)")'
    return f"-Path '{ps_quote(norm)}'"


def ps_set_spn_unique(identity: str, spn: str, *, op: str = "Add") -> str:
    """PowerShell snippet that deduplicates an SPN forest-wide before adding."""
    i, s = ps_quote(identity), ps_quote(spn)
    if op == "Remove":
        return f"Set-ADUser -Identity '{i}' -ServicePrincipalNames @{{Remove='{s}'}} -ErrorAction SilentlyContinue"
    return (
        f"$spnHolder = Get-ADObject -Filter \"ServicePrincipalName -eq '{s}'\" -Properties SamAccountName -ErrorAction SilentlyContinue; "
        f"foreach ($h in @($spnHolder)) {{ if ($h -and $h.SamAccountName -ne '{i}') {{ "
        f"Set-ADObject -Identity $h.DistinguishedName -Remove @{{servicePrincipalName='{s}'}} -ErrorAction SilentlyContinue }} }}; "
        f"Set-ADUser -Identity '{i}' -ServicePrincipalNames @{{Add='{s}'}}"
    )


def ps_resolve_dn_lines(target_dn: str) -> list[str]:
    """PowerShell lines that resolve ``$targetDn`` dynamically if literal DN is not found."""
    t = ps_quote(target_dn)
    return [
        f"$targetDn = '{t}'",
        'if (-not (Test-Path "AD:$targetDn")) { '
        "$cn = ((($targetDn -split ',')[0] -replace '^CN=','') -split [regex]::Escape([string][char]92))[-1]; "
        "$obj = Get-ADObject -Filter \"SamAccountName -eq '$cn' -or Name -eq '$cn'\" -ErrorAction SilentlyContinue | Select-Object -First 1; "
        "if ($obj) { $targetDn = $obj.DistinguishedName } }",
    ]


def wrap_block_rescue(tasks: list[dict[str, Any]], *, label: str) -> list[dict[str, Any]]:
    if not tasks:
        return []
    return [
        {
            "name": label,
            "block": tasks,
            "rescue": [
                {
                    "ansible.builtin.debug": {
                        "msg": f"PF-CONFIG-FAILED {label} on {{{{ inventory_hostname }}}} — see task error above."
                    }
                }
            ],
        }
    ]


# --------------------------------------------------------------------------- Registry (catalog/primitives/)


def list_primitives(
    primitives_dir: Path | None = None, *, category: str | None = None, os_family: str | None = None
) -> list[dict[str, Any]]:
    root = primitives_dir or PRIMITIVES_DIR
    if not root.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for path in sorted(root.glob("*.yml")):
        data = load_yaml(path)
        cat = str(data.get("category") or path.stem)
        if category and cat != category:
            continue
        for item in data.get("primitives") or []:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            entry = dict(item)
            entry.setdefault("category", cat)
            if os_family and os_family not in (entry.get("os_families") or ["windows", "linux"]):
                continue
            out.append(entry)
    return out


def get_primitive(primitive_id: str, primitives_dir: Path | None = None) -> dict[str, Any] | None:
    for item in list_primitives(primitives_dir):
        if item.get("id") == primitive_id:
            return item
    return None


# --------------------------------------------------------------------------- Primitive Handlers (23)


def _resolve_password(params: dict[str, Any], secrets: dict[str, Any] | None, *, scope: str, key: str) -> str:
    if (params.get("password_policy") or "generated_strong") == "explicit" and params.get("explicit_password"):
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


def _compile_install_software(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    name, source, state = str(p.get("name", "")), str(p.get("source", "package")), str(p.get("state", "present"))
    if os_family == "windows":
        if source == "url" and p.get("url"):
            return [{"name": f"{label} | install_software (url) {name}", "ansible.windows.win_package": {"path": str(p["url"]), "arguments": str(p.get("args", "/quiet")), "state": state}}]
        choco: dict[str, Any] = {"name": name, "state": state}
        if p.get("version"):
            choco["version"] = str(p["version"])
        return [{"name": f"{label} | install_software {name}", "chocolatey.chocolatey.win_chocolatey": choco}]
    return [{"name": f"{label} | install_software {name}", "ansible.builtin.package": {"name": name, "state": state}, "become": True}]


def _compile_configure_software(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    path, fmt = str(p.get("config_path", "")), str(p.get("format", "raw"))
    tasks: list[dict[str, Any]] = []
    if fmt == "line" and p.get("line") is not None:
        args: dict[str, Any] = {"path": path, "line": str(p["line"]), "create": True}
        if p.get("regexp"):
            args["regexp"] = str(p["regexp"])
        mod = "community.windows.win_lineinfile" if os_family == "windows" else "ansible.builtin.lineinfile"
        t: dict[str, Any] = {"name": f"{label} | configure_software (line) {path}", mod: args}
        if os_family != "windows":
            t["become"] = True
        tasks.append(t)
    elif fmt == "ini" and p.get("section") and p.get("option"):
        args = {"path": path, "section": str(p["section"]), "option": str(p["option"]), "value": str(p.get("value", ""))}
        if os_family == "windows":
            tasks.append({"name": f"{label} | configure_software (ini) {path}", "community.windows.win_ini_file": args})
        else:
            tasks.append({"name": f"{label} | configure_software (ini) {path}", "community.general.ini_file": {**args, "create": True}, "become": True})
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


def _compile_create_user(p: dict[str, Any], label: str, os_family: str, *, secrets: dict[str, Any] | None = None, **_: Any) -> list[dict[str, Any]]:
    username = ps_quote(p.get("username", ""))
    display = ps_quote(p.get("display_name") or username)
    desc = ps_quote(p.get("description", ""))
    pw = ps_quote(_resolve_password(p, secrets, scope="ad", key=str(p.get("username", ""))))
    enabled = "$true" if p.get("enabled", True) else "$false"
    never_exp = "$true" if p.get("password_never_expires", True) else "$false"
    path_arg = _ps_ad_path_arg(p.get("ou"), p.get("domain"))
    desc_arg = f"-Description '{desc}'" if desc else ""
    lines = [
        "Import-Module ActiveDirectory",
        "$ErrorActionPreference = 'Stop'",
        f"$pw = ConvertTo-SecureString '{pw}' -AsPlainText -Force",
        f"if (-not (Get-ADUser -Filter \"SamAccountName -eq '{username}'\" -ErrorAction SilentlyContinue)) {{",
        f"  New-ADUser -Name '{username}' -DisplayName '{display}' -SamAccountName '{username}' -AccountPassword $pw -Enabled {enabled} -PasswordNeverExpires {never_exp} {desc_arg} {path_arg}",
        f"}} else {{ Set-ADUser -Identity '{username}' {desc_arg} -Enabled {enabled} }}",
    ]
    if p.get("dont_require_preauth"):
        lines.append(f"Set-ADAccountControl -Identity '{username}' -DoesNotRequirePreAuth $true")
    if p.get("trusted_for_delegation"):
        lines.append(f"Set-ADAccountControl -Identity '{username}' -TrustedForDelegation $true")
    return [{"name": f"{label} | create_user {username}", "ansible.windows.win_shell": "\n".join(lines), "no_log": True}]


def _compile_create_group(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    name, scope, cat, desc = ps_quote(p.get("name", "")), ps_quote(p.get("scope", "Global")), ps_quote(p.get("category", "Security")), ps_quote(p.get("description", ""))
    path_arg = _ps_ad_path_arg(p.get("ou"), p.get("domain"))
    script = (
        "Import-Module ActiveDirectory\n$ErrorActionPreference = 'Stop'\n"
        f"if (-not (Get-ADGroup -Filter \"Name -eq '{name}'\" -ErrorAction SilentlyContinue)) {{\n"
        f"  New-ADGroup -Name '{name}' -GroupScope {scope} -GroupCategory {cat} -Description '{desc}' {path_arg}\n}}"
    )
    return [{"name": f"{label} | create_group {name}", "ansible.windows.win_shell": script}]


def _compile_add_group_member(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    group = ps_quote(p.get("group", ""))
    lines = ["Import-Module ActiveDirectory", "$ErrorActionPreference = 'Stop'"]
    for m in p.get("members") or []:
        lines.append(
            f"try {{ Add-ADGroupMember -Identity '{group}' -Members '{ps_quote(m)}' -ErrorAction Stop }} "
            f"catch {{ if ($_.Exception.Message -notmatch 'already a member|already exists') {{ throw }} }}"
        )
    lines.append("exit 0")
    return [{"name": f"{label} | add_group_member {group}", "ansible.windows.win_shell": "\n".join(lines)}]


# Canonical .NET System.DirectoryServices.ActiveDirectoryRights enum members
# (lowercase -> exact PascalCase name).
_VALID_AD_RIGHTS: dict[str, str] = {
    name.lower(): name
    for name in (
        "AccessSystemSecurity",
        "CreateChild",
        "Delete",
        "DeleteChild",
        "DeleteTree",
        "ExtendedRight",
        "GenericAll",
        "GenericExecute",
        "GenericRead",
        "GenericWrite",
        "ListChildren",
        "ListObject",
        "ReadControl",
        "ReadProperty",
        "Self",
        "Synchronize",
        "WriteDacl",
        "WriteOwner",
        "WriteProperty",
    )
}

# Specificity order when extracting a valid enum member from an LLM-generated
# descriptive phrase (e.g. "Write GenericAll on computer objects" -> GenericAll).
_AD_RIGHT_PRECEDENCE: tuple[str, ...] = (
    "genericall",
    "writedacl",
    "writeowner",
    "genericwrite",
    "writeproperty",
    "extendedright",
    "self",
    "createchild",
    "deletechild",
    "deletetree",
    "delete",
    "genericread",
    "readproperty",
    "readcontrol",
    "genericexecute",
    "listchildren",
    "listobject",
    "accesssystemsecurity",
    "synchronize",
)

# Common BloodHound / AD attack-path right names that are NOT .NET
# System.DirectoryServices.ActiveDirectoryRights enum members -> list of
# (enum_name, optional_object_type_guid) pairs. Keys are compact (lowercase,
# spaces/hyphens/underscores stripped).
_AD_RIGHT_ALIASES: dict[str, list[tuple[str, str | None]]] = {
    "writemembers": [("WriteProperty", "bf9679c0-0de6-11d0-a285-00aa003049e2")],
    "addmember": [("WriteProperty", "bf9679c0-0de6-11d0-a285-00aa003049e2")],
    "addmembers": [("WriteProperty", "bf9679c0-0de6-11d0-a285-00aa003049e2")],
    "forcechangepassword": [("ExtendedRight", "00299570-246d-11d0-a768-00aa006e0529")],
    "resetpassword": [("ExtendedRight", "00299570-246d-11d0-a768-00aa006e0529")],
    "userforcechangepassword": [("ExtendedRight", "00299570-246d-11d0-a768-00aa006e0529")],
    "allextendedrights": [("ExtendedRight", None)],
    "dcsync": [
        ("ExtendedRight", "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"),
        ("ExtendedRight", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"),
    ],
    "dsreplicationgetchanges": [("ExtendedRight", "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2")],
    "getchanges": [("ExtendedRight", "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2")],
    "dsreplicationgetchangesall": [("ExtendedRight", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")],
    "getchangesall": [("ExtendedRight", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")],
    "writespn": [("WriteProperty", "f3a64788-5306-11d1-a9c5-0000f80367c1")],
    "writeaccountrestrictions": [("WriteProperty", "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79")],
    "addkeycredentiallink": [("WriteProperty", "5b47d60f-6090-40b2-9f37-2a4de88f3063")],
    "enroll": [("ExtendedRight", "0e10c968-78fb-11d2-90d4-00c04f79dc55")],
    "enrollcertificate": [("ExtendedRight", "0e10c968-78fb-11d2-90d4-00c04f79dc55")],
    "enrollcertificates": [("ExtendedRight", "0e10c968-78fb-11d2-90d4-00c04f79dc55")],
    "certificateenrollment": [("ExtendedRight", "0e10c968-78fb-11d2-90d4-00c04f79dc55")],
    "autoenroll": [("ExtendedRight", "a05b8cc2-17bc-4802-a710-e7c15ab866a2")],
    "autoenrollcertificate": [("ExtendedRight", "a05b8cc2-17bc-4802-a710-e7c15ab866a2")],
    "autoenrollcertificates": [("ExtendedRight", "a05b8cc2-17bc-4802-a710-e7c15ab866a2")],
    "managecertificatetemplates": [("GenericWrite", None)],
    "manageca": [("GenericWrite", None)],
    "managecertificates": [("GenericWrite", None)],
    "fullcontrol": [("GenericAll", None)],
    "writeallproperties": [("WriteProperty", None)],
}


def normalize_ad_right(right: str, guid: str | None = None) -> list[tuple[str, str | None]]:
    """Map BloodHound/friendly AD right aliases to valid .NET ActiveDirectoryRights + GUID."""
    raw = right.strip()
    compact = re.sub(r"[\s_-]+", "", raw.lower())
    if compact in _AD_RIGHT_ALIASES:
        return [(enum_name, guid or alias_guid) for enum_name, alias_guid in _AD_RIGHT_ALIASES[compact]]
    if compact in _VALID_AD_RIGHTS:
        return [(_VALID_AD_RIGHTS[compact], guid)]

    # Descriptive phrases (e.g. "GenericAll on computer objects",
    # "Write GenericAll on computer objects", "Reset Password on users"):
    # extract a known enum token or alias rather than emitting invalid PowerShell.
    tokens = {tok.lower() for tok in re.findall(r"[A-Za-z]+", raw)}
    for candidate in _AD_RIGHT_PRECEDENCE:
        if candidate in tokens:
            return [(_VALID_AD_RIGHTS[candidate], guid)]
    for alias_key, mapped in _AD_RIGHT_ALIASES.items():
        if len(alias_key) >= 6 and alias_key in compact:
            return [(enum_name, guid or alias_guid) for enum_name, alias_guid in mapped]

    raise ValueError(
        f"Unsupported ActiveDirectoryRights value {right!r}: must be a .NET "
        f"ActiveDirectoryRights enum member or known BloodHound/AD alias"
    )


def ps_apply_ad_acl_lines(
    principal: str,
    target_dn: str,
    rights: list[str],
    *,
    access_type: str = "Allow",
    guid: str | None = None,
) -> list[str]:
    """Return PowerShell lines applying AD ACE(s) to target_dn (and AdminSDHolder if protected)."""
    pr = ps_quote(principal)
    acc = ps_quote(access_type)
    rule_lines: list[str] = []
    for right in rights:
        for enum_name, eff_guid in normalize_ad_right(str(right), guid):
            r = ps_quote(enum_name)
            guid_arg = f", [Guid]'{ps_quote(eff_guid)}'" if eff_guid else ""
            rule_lines.append(
                f"$rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, "
                f"[System.DirectoryServices.ActiveDirectoryRights]::{r}, "
                f"[System.Security.AccessControl.AccessControlType]::{acc}{guid_arg}, $inh); $acl.AddAccessRule($rule)"
            )
    return [
        "$sid = $null",
        f"$prRaw = '{pr}'",
        "$bs = [string][char]92",
        "if ($prRaw.Contains($bs)) { try { $sid = ([System.Security.Principal.NTAccount]$prRaw).Translate([System.Security.Principal.SecurityIdentifier]) } catch { $sid = $null } }",
        "if (-not $sid) {",
        "  $prSam = ($prRaw -split [regex]::Escape($bs))[-1]",
        "  $sidObj = Get-ADObject -Filter \"SamAccountName -eq '$prSam' -or Name -eq '$prSam'\" -Properties objectSid -ErrorAction SilentlyContinue | Where-Object { $_.objectSid } | Select-Object -First 1",
        "  if (-not $sidObj) { try { $gc = \"$((Get-ADForest).RootDomain):3268\"; $sidObj = Get-ADObject -Server $gc -Filter \"SamAccountName -eq '$prSam' -or Name -eq '$prSam'\" -Properties objectSid -ErrorAction SilentlyContinue | Where-Object { $_.objectSid } | Select-Object -First 1 } catch { $sidObj = $null } }",
        "  if ($sidObj) { $sid = $sidObj.objectSid }",
        "}",
        "if (-not $sid) { throw \"Could not resolve SID for principal '$prRaw'\" }",
        *ps_resolve_dn_lines(target_dn),
        # Rights granted on an OU are meant for the objects inside it.
        "$inh = [System.DirectoryServices.ActiveDirectorySecurityInheritance]$(if ($targetDn -match '^OU=') { 'All' } else { 'None' })",
        '$acl = Get-Acl ("AD:$targetDn")',
        *rule_lines,
        'Set-Acl -Path ("AD:$targetDn") -AclObject $acl',
        # Protected AD groups/accounts (Domain Admins, Enterprise Admins, Schema Admins,
        # krbtgt, etc.) have their DACL overwritten every 60m by SDProp from AdminSDHolder.
        # Mirror the ACE onto AdminSDHolder when adminCount=1 or the CN is a known protected
        # group so lab ACLs persist across SDProp cycles.
        "$tObj = Get-ADObject -Identity $targetDn -Properties adminCount -ErrorAction SilentlyContinue",
        "if (($tObj -and $tObj.adminCount -eq 1) -or ($targetDn -match '^CN=(Domain Admins|Enterprise Admins|Schema Admins|Administrators|Account Operators|Backup Operators|Server Operators|Print Operators|krbtgt),')) {",
        '  $sdHolder = "CN=AdminSDHolder,CN=System,$((Get-ADDomain).DistinguishedName)"',
        '  $acl = Get-Acl ("AD:$sdHolder")',
        *(f"  {ln}" for ln in rule_lines),
        '  Set-Acl -Path ("AD:$sdHolder") -AclObject $acl',
        "}",
    ]


def _compile_set_ad_permission(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    principal = str(p.get("principal", ""))
    target_dn = str(p.get("target_dn", ""))
    access_type = str(p.get("access_type", "Allow"))
    rights = [str(r) for r in (p.get("rights") or ["GenericAll"])]
    guid = p.get("extended_right_guid")
    lines = [
        "Import-Module ActiveDirectory",
        "$ErrorActionPreference = 'Stop'",
        *ps_apply_ad_acl_lines(principal, target_dn, rights, access_type=access_type, guid=guid),
    ]
    return [{"name": f"{label} | set_ad_permission {principal} -> {target_dn}", "ansible.windows.win_shell": "\n".join(lines)}]


def _compile_configure_spn(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    account = str(p.get("account", ""))
    op = "Remove" if p.get("state") == "absent" else "Add"
    lines = ["Import-Module ActiveDirectory", "$ErrorActionPreference = 'Stop'"]
    for spn in p.get("spns") or []:
        lines.append(ps_set_spn_unique(account, str(spn), op=op))
    return [{"name": f"{label} | configure_spn {account}", "ansible.windows.win_shell": "\n".join(lines)}]


def _compile_configure_trust(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    src, tgt = ps_quote(p.get("source_domain", "")), ps_quote(p.get("target_domain", ""))
    twoway = "/twoway" if str(p.get("direction", "bidirectional")) == "bidirectional" else ""
    pw = ps_quote(p.get("trust_password") or "TrustPass#2026!")
    lines = [
        "Import-Module ActiveDirectory",
        "$ErrorActionPreference = 'Stop'",
        f"$existing = Get-ADTrust -Filter \"Name -eq '{tgt}'\" -ErrorAction SilentlyContinue",
        "if (-not $existing) {",
        f"  netdom trust '{src}' /domain:'{tgt}' /add {twoway} /passwordt:'{pw}'",
        "  if ($LASTEXITCODE -ne 0) { throw \"netdom trust /add failed with exit $LASTEXITCODE\" }",
        f"  $existing = Get-ADTrust -Filter \"Name -eq '{tgt}'\" -ErrorAction SilentlyContinue",
        "}",
    ]
    if "sid_filtering" in p:
        quarantine = "yes" if p.get("sid_filtering") else "no"
        # Intra-forest parent-child trusts already omit SID filtering and reject /quarantine.
        lines.extend([
            "if ($existing -and -not $existing.IntraForest) {",
            f"  netdom trust '{src}' /domain:'{tgt}' /quarantine:{quarantine}",
            "}",
        ])
    return [{
        "name": f"{label} | configure_trust {src} <-> {tgt}",
        "ansible.windows.win_shell": "\n".join(lines),
        "no_log": True,
        "vars": {
            "ansible_become": True,
            "ansible_become_method": "runas",
            "ansible_become_user": "{{ domain_username }}",
            "ansible_become_password": "{{ domain_password }}",
        },
    }]


def _compile_configure_gpo(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    gpo = ps_quote(p.get("gpo_name", ""))
    lines = [
        "Import-Module GroupPolicy",
        "$ErrorActionPreference = 'Stop'",
        f"if (-not (Get-GPO -Name '{gpo}' -ErrorAction SilentlyContinue)) {{ New-GPO -Name '{gpo}' | Out-Null }}",
    ]
    if p.get("link_ou"):
        lines.append(f"New-GPLink -Name '{gpo}' -Target '{ps_quote(p['link_ou'])}' -ErrorAction SilentlyContinue | Out-Null")
    if p.get("registry_key") and p.get("value_name") is not None:
        lines.append(
            f"Set-GPRegistryValue -Name '{gpo}' -Key '{ps_quote(p['registry_key'])}' "
            f"-ValueName '{ps_quote(p['value_name'])}' -Type {ps_quote(p.get('value_type', 'DWord'))} "
            f"-Value '{ps_quote(p.get('value_data', 0))}' | Out-Null"
        )
    if p.get("grant_edit_to"):
        lines.append(f"Set-GPPermission -Name '{gpo}' -TargetName '{ps_quote(p['grant_edit_to'])}' -TargetType Group -PermissionLevel GpoEditDeleteModifySecurity | Out-Null")
    return [{"name": f"{label} | configure_gpo {gpo}", "ansible.windows.win_shell": "\n".join(lines)}]


def _compile_configure_adcs_template(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    tpl = ps_quote(p.get("template_name", ""))
    base_tpl = ps_quote(p.get("base_template") or "User")
    lines = [
        "Import-Module ActiveDirectory",
        "$ErrorActionPreference = 'Stop'",
        "$adServer = '{{ dns_domain_ip | default(domain_name | default(\"localhost\")) }}'",
        "$cfg = (Get-ADRootDSE -Server $adServer).configurationNamingContext",
        "$tplContainer = \"CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg\"",
        f"$dn = \"CN={tpl},$tplContainer\"",
        "if (-not (Get-ADObject -Server $adServer -Filter \"cn -eq '" + tpl + "'\" -SearchBase $tplContainer -ErrorAction SilentlyContinue)) {",
        f"  $base = Get-ADObject -Server $adServer -Identity \"CN={base_tpl},$tplContainer\" -Properties *",
        "  $oidBase = ($base.'msPKI-Cert-Template-OID' -replace '\\.\\d+$', '')",
        "  $randSuffix = (Get-Random -Minimum 100000 -Maximum 9999999)",
        "  $attrs = @{",
        f"    'displayName' = '{tpl}'",
        "    'flags' = [int]$base.flags",
        "    'revision' = [int]$base.revision",
        "    'pKIDefaultKeySpec' = [int]$base.pKIDefaultKeySpec",
        "    'pKIKeyUsage' = [byte[]]$base.pKIKeyUsage",
        "    'pKIMaxIssuingDepth' = [int]$base.pKIMaxIssuingDepth",
        "    'pKIExpirationPeriod' = [byte[]]$base.pKIExpirationPeriod",
        "    'pKIOverlapPeriod' = [byte[]]$base.pKIOverlapPeriod",
        "    'msPKI-Cert-Template-OID' = \"$oidBase.$randSuffix\"",
        "    'msPKI-RA-Signature' = 0",
        "    'msPKI-Minimal-Key-Size' = [int]($base.'msPKI-Minimal-Key-Size')",
        "    'msPKI-Template-Schema-Version' = 2",
        "    'msPKI-Template-Minor-Revision' = 0",
        "    'msPKI-Certificate-Name-Flag' = [int]($base.'msPKI-Certificate-Name-Flag')",
        "    'msPKI-Enrollment-Flag' = [int]($base.'msPKI-Enrollment-Flag')",
        "    'msPKI-Private-Key-Flag' = [int]($base.'msPKI-Private-Key-Flag')",
        "  }",
        "  if ($base.pKIExtendedKeyUsage) { $attrs['pKIExtendedKeyUsage'] = @($base.pKIExtendedKeyUsage) }",
        "  if ($base.'msPKI-Certificate-Application-Policy') { $attrs['msPKI-Certificate-Application-Policy'] = @($base.'msPKI-Certificate-Application-Policy') }",
        f"  New-ADObject -Server $adServer -Name '{tpl}' -Type pKICertificateTemplate -Path $tplContainer -OtherAttributes $attrs | Out-Null",
        "}",
    ]
    name_flag = p.get("name_flag")
    if name_flag is None and p.get("enrollee_supplies_subject"):
        name_flag = 1
    if name_flag is not None:
        lines.append(f"Set-ADObject -Server $adServer -Identity $dn -Replace @{{'msPKI-Certificate-Name-Flag'={int(name_flag)}}}")
    if p.get("enrollment_flag") is not None:
        lines.append(f"Set-ADObject -Server $adServer -Identity $dn -Replace @{{'msPKI-Enrollment-Flag'={int(p['enrollment_flag'])}}}")
    if p.get("client_auth_eku", True):
        lines.append(
            "Set-ADObject -Server $adServer -Identity $dn -Replace @{"
            "'pKIExtendedKeyUsage'=@('1.3.6.1.5.5.7.3.2');"
            "'msPKI-Certificate-Application-Policy'=@('1.3.6.1.5.5.7.3.2')}"
        )
    principals: list[str] = []
    if p.get("enroll_principals"):
        principals.extend(str(x) for x in p["enroll_principals"])
    if p.get("enroll_principal"):
        principals.append(str(p["enroll_principal"]))
    if principals:
        lines.append("if (-not (Get-PSDrive -Name PFAD -ErrorAction SilentlyContinue)) { New-PSDrive -Name PFAD -PSProvider ActiveDirectory -Server $adServer -Root '' | Out-Null }")
    for raw_pr in principals:
        pr = ps_quote(raw_pr)
        lines.extend([
            f"$prName = '{pr}'",
            "$sidObj = Get-ADObject -Server $adServer -Filter \"SamAccountName -eq '$prName' -or Name -eq '$prName'\" -Properties objectSid -ErrorAction SilentlyContinue | Where-Object { $_.objectSid } | Select-Object -First 1",
            "if (-not $sidObj) { $gc = \"$((Get-ADForest -Server $adServer).RootDomain):3268\"; $sidObj = Get-ADObject -Server $gc -Filter \"SamAccountName -eq '$prName' -or Name -eq '$prName'\" -Properties objectSid -ErrorAction SilentlyContinue | Where-Object { $_.objectSid } | Select-Object -First 1 }",
            "if (-not $sidObj) { throw \"Could not resolve ADCS enroll principal '$prName'\" }",
            "$acl = Get-Acl (\"PFAD:$dn\")",
            "$rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sidObj.objectSid, "
            "[System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight, "
            "[System.Security.AccessControl.AccessControlType]::Allow, [Guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55')",
            "$acl.AddAccessRule($rule)",
            "$readRule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sidObj.objectSid, "
            "[System.DirectoryServices.ActiveDirectoryRights]::GenericRead, "
            "[System.Security.AccessControl.AccessControlType]::Allow)",
            "$acl.AddAccessRule($readRule)",
            "Set-Acl -Path (\"PFAD:$dn\") -AclObject $acl",
        ])
    if p.get("publish", True):
        lines.extend([
            "try {",
            f"  Add-CATemplate -Name '{tpl}' -Force -ErrorAction Stop | Out-Null",
            "} catch {",
            "  $esContainer = \"CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg\"",
            "  Get-ADObject -Server $adServer -Filter \"objectClass -eq 'pKIEnrollmentService'\" -SearchBase $esContainer -Properties certificateTemplates | ForEach-Object {",
            f"    if ($_.certificateTemplates -notcontains '{tpl}') {{",
            f"      Set-ADObject -Server $adServer -Identity $_.DistinguishedName -Add @{{certificateTemplates='{tpl}'}}",
            "    }",
            "  }",
            "}",
        ])
    return [{
        "name": f"{label} | configure_adcs_template {tpl}",
        "ansible.windows.win_shell": "\n".join(lines),
        "become": True,
        "vars": {
            "ansible_become": True,
            "ansible_become_method": "runas",
            "ansible_become_user": "{{ domain_username }}",
            "ansible_become_password": "{{ domain_password }}",
            "ansible_become_flags": "logon_type=new_credentials logon_flags=netcredentials_only",
        },
    }]


def _compile_modify_registry(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    args: dict[str, Any] = {"path": str(p.get("path", "")), "name": str(p.get("name", "")), "state": str(p.get("state", "present"))}
    if args["state"] != "absent":
        args["data"] = p.get("data", "")
        args["type"] = str(p.get("type", "dword"))
    return [{"name": f"{label} | modify_registry {args['path']}\\{args['name']}", "ansible.windows.win_regedit": args}]


def _compile_configure_service(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    name = str(p.get("name") or p.get("service_name") or "")
    desired_state = str(p.get("state", "started"))
    path_val = p.get("path") or p.get("bin_path") or p.get("binary_path") or p.get("image_path")
    # When creating/registering a custom service with a path (e.g. unquoted service path stub),
    # create it first without failing on start if the binary is a non-service stub executable.
    args: dict[str, Any] = {"name": name, "state": "stopped" if path_val else desired_state}
    if path_val:
        args["path"] = str(path_val)
    for k in ("start_mode", "username", "password", "display_name", "description"):
        if p.get(k):
            args[k] = str(p[k])
    if not args.get("username") and p.get("run_as"):
        args["username"] = str(p["run_as"])
    t: dict[str, Any] = {"name": f"{label} | configure_service {name}", "ansible.windows.win_service": args}
    if p.get("password"):
        t["no_log"] = True
    tasks = [t]
    if path_val and desired_state == "started":
        tasks.append(
            {
                "name": f"{label} | start service {name} (best-effort)",
                "ansible.windows.win_service": {"name": name, "state": "started"},
                "failed_when": False,
            }
        )
    return tasks


def _compile_configure_firewall(p: dict[str, Any], label: str, os_family: str, *, supernet: str = "10.0.0.0/8", **_: Any) -> list[dict[str, Any]]:
    name = str(p.get("rule_name") or p.get("name") or f"pf-{label}")
    raw_port = p.get("local_port") if p.get("local_port") is not None else (p.get("port") if p.get("port") is not None else p.get("localport"))
    port = str(raw_port).strip() if raw_port is not None else ""
    proto = str(p.get("protocol", "tcp"))
    proto = proto.lower()
    direction = {"inbound": "in", "outbound": "out"}.get(str(p.get("direction", "in")).lower(), str(p.get("direction", "in")).lower())
    action = str(p.get("action", "allow")).lower()
    state = str(p.get("state", "present"))
    remote = str(p.get("remote_ip") or supernet)
    raw_profiles = p.get("profiles") or p.get("profile") or ["domain", "private", "public"]
    if isinstance(raw_profiles, str):
        raw_profiles = [s.strip() for s in raw_profiles.split(",")]
    profiles = [s.lower() for s in raw_profiles]
    if "all" in profiles or "any" in profiles:
        profiles = ["domain", "private", "public"]
    if os_family == "windows":
        rule_args: dict[str, Any] = {
            "name": name, "direction": direction, "action": action, "protocol": proto,
            "remoteip": remote, "profiles": profiles,
            "state": state, "enabled": True,
        }
        if port:
            rule_args["localport"] = port
        return [{
            "name": f"{label} | configure_firewall {name} ({port or 'any'}/{proto})",
            "community.windows.win_firewall_rule": rule_args,
        }]
    port_clause = f" to any port {port}" if port else ""
    cmd = f"ufw {'delete ' if state == 'absent' else ''}{action} {direction} from {remote}{port_clause} proto {proto} || true"
    return [{"name": f"{label} | configure_firewall {name} ({port or 'any'}/{proto})", "ansible.builtin.shell": cmd, "become": True}]


def _compile_create_scheduled_task(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    name = str(p.get("name", ""))
    state = str(p.get("state", "present"))
    if state == "absent":
        return [{"name": f"{label} | remove scheduled_task {name}", "community.windows.win_scheduled_task": {"name": name, "state": "absent"}}]
    exe = str(p.get("executable") or p.get("command") or "powershell.exe")
    interval = int(p.get("interval") or p.get("interval_minutes") or 5)
    args: dict[str, Any] = {
        "name": name, "state": "present", "enabled": True,
        "username": str(p.get("run_as", "SYSTEM")),
        "actions": [{"path": exe, "arguments": str(p.get("arguments", ""))}],
        "triggers": [{"type": "daily", "start_boundary": "2026-01-01T00:00:00", "repetition": {"interval": f"PT{interval}M"}}],
    }
    return [{"name": f"{label} | create_scheduled_task {name}", "community.windows.win_scheduled_task": args}]


def _compile_create_local_user(p: dict[str, Any], label: str, os_family: str, *, secrets: dict[str, Any] | None = None, **_: Any) -> list[dict[str, Any]]:
    username = str(p.get("username", ""))
    pw = _resolve_password(p, secrets, scope="local", key=username)
    groups = list(p.get("groups") or [])
    if os_family == "windows":
        # If the spec passed a domain identity (DOMAIN\user), add it to local groups instead of win_user
        if "\\" in username:
            if not groups:
                return []
            lines = [
                f"try {{ Add-LocalGroupMember -Group '{ps_quote(g)}' -Member '{ps_quote(username)}' -ErrorAction Stop }} "
                f"catch {{ if ($_.Exception.Message -notmatch 'already a member|already exists|1378') {{ throw }} }}"
                for g in groups
            ]
            lines.append("exit 0")
            return [{"name": f"{label} | add domain user {username} to local groups", "ansible.windows.win_shell": "\n".join(lines)}]
        return [{"name": f"{label} | create_local_user {username}", "ansible.windows.win_user": {"name": username, "password": pw, "groups": groups, "state": "present"}, "no_log": True}]
    tasks: list[dict[str, Any]] = [
        {"name": f"{label} | create_local_user {username}", "ansible.builtin.user": {"name": username, "groups": groups, "append": True, "shell": str(p.get("shell", "/bin/bash")), "create_home": True, "state": "present"}, "become": True},
        {"name": f"{label} | set password for {username}", "ansible.builtin.shell": f"printf '%s:%s\\n' '{username}' \"$PF_PW\" | chpasswd", "environment": {"PF_PW": pw}, "no_log": True, "become": True},
    ]
    for idx, rule in enumerate(p.get("sudo_rules") or []):
        tasks.append({"name": f"{label} | sudo rule[{idx}] for {username}", "ansible.builtin.copy": {"dest": f"/etc/sudoers.d/pf-{username}-{idx}", "content": f"{username} {rule}\n", "mode": "0440", "validate": "visudo -cf %s"}, "become": True})
    return tasks


def _compile_configure_systemd_service(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    name = str(p.get("name", ""))
    unit = (
        f"[Unit]\nDescription={p.get('description', name)}\nAfter=network.target\n\n"
        f"[Service]\nType=simple\nUser={p.get('user', 'root')}\n"
        + (f"WorkingDirectory={p['working_dir']}\n" if p.get("working_dir") else "")
        + f"ExecStart={p.get('exec_start', '')}\nRestart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n"
    )
    return [
        {"name": f"{label} | write systemd unit {name}", "ansible.builtin.copy": {"dest": f"/etc/systemd/system/{name}.service", "content": unit, "mode": "0644"}, "become": True},
        {"name": f"{label} | enable/start systemd {name}", "ansible.builtin.systemd": {"name": name, "daemon_reload": True, "enabled": True, "state": str(p.get("state", "started"))}, "become": True},
    ]


def _compile_configure_cron(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    name = str(p.get("name", f"pf-{label}"))
    args: dict[str, Any] = {
        "name": name, "user": str(p.get("user", "root")),
        "minute": str(p.get("minute", "*/5")), "hour": str(p.get("hour", "*")),
        "job": str(p.get("command", "")), "state": str(p.get("state", "present")),
    }
    return [{"name": f"{label} | configure_cron {name}", "ansible.builtin.cron": args, "become": True}]


def _compile_create_file(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    path, content = str(p.get("path", "")), str(p.get("content", ""))
    if os_family == "windows":
        tasks: list[dict[str, Any]] = []
        parent = ntpath.dirname(path)
        if parent and parent not in ("\\", "/") and not parent.endswith(":"):
            tasks.append({"name": f"{label} | ensure dir {parent}", "ansible.windows.win_file": {"path": parent, "state": "directory"}})
        tasks.append({"name": f"{label} | create_file {path}", "ansible.windows.win_copy": {"dest": path, "content": content}})
        return tasks
    tasks = []
    parent = posixpath.dirname(path)
    if parent and parent != "/":
        tasks.append({"name": f"{label} | ensure dir {parent}", "ansible.builtin.file": {"path": parent, "state": "directory"}, "become": True})
    args: dict[str, Any] = {"dest": path, "content": content, "mode": str(p.get("mode", "0644"))}
    if p.get("owner"):
        args["owner"] = str(p["owner"])
    if p.get("group"):
        args["group"] = str(p["group"])
    tasks.append({"name": f"{label} | create_file {path}", "ansible.builtin.copy": args, "become": True})
    return tasks


#: Operator uploads, repo-relative (written by api.attachments). No quotes, spaces or Jinja.
UPLOAD_SRC_RE = re.compile(r"generated/[A-Za-z0-9._-]+/uploads/[A-Za-z0-9_-]+/[A-Za-z0-9_][A-Za-z0-9._-]*")
#: Where the pf-ansible control container mounts the repo.
CONTROL_REPO_ROOT = "/repo"


def _compile_copy_file(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    """Copy an operator-uploaded file (binary-safe) from the control node to ``path``."""
    src, path = str(p.get("src") or ""), str(p.get("path") or "")
    if not UPLOAD_SRC_RE.fullmatch(src) or ".." in src.split("/"):
        raise ValueError(f"copy_file: 'src' must be an uploaded file (generated/<lab>/uploads/<batch>/<file>), got {src!r}")
    if not path or path.endswith(("/", "\\")):
        raise ValueError(f"copy_file: 'path' must be the full destination path including the file name, got {path!r}")
    # same parent-dir/owner/mode handling as create_file; only the source of the bytes differs
    tasks = _compile_create_file({**p, "content": ""}, label, os_family)
    copy = tasks[-1]
    copy["name"] = f"{label} | copy_file {path}"
    args = copy["ansible.windows.win_copy" if os_family == "windows" else "ansible.builtin.copy"]
    del args["content"]
    args["src"] = f"{CONTROL_REPO_ROOT}/{src}"
    return tasks


def _compile_set_file_permissions(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    path = str(p.get("path", ""))
    if os_family == "windows":
        return [{"name": f"{label} | set_file_permissions {path}", "ansible.windows.win_acl": {"path": path, "user": str(p.get("principal", "Users")), "rights": str(p.get("rights", "FullControl")), "type": str(p.get("type", "allow")), "state": str(p.get("state", "present"))}}]
    args: dict[str, Any] = {"path": path}
    for k in ("mode", "owner", "group"):
        if p.get(k):
            args[k] = str(p[k])
    return [{"name": f"{label} | set_file_permissions {path}", "ansible.builtin.file": args, "become": True}]


def _compile_expose_service(p: dict[str, Any], label: str, os_family: str, *, supernet: str = "10.0.0.0/8", **_: Any) -> list[dict[str, Any]]:
    svc, port, proto = str(p.get("service_name", "")), str(p.get("port", "")), str(p.get("protocol", "tcp"))
    return _compile_configure_firewall(
        {"name": f"PurpleForge expose {svc} ({port}/{proto})", "port": port, "protocol": proto, "remote_ip": p.get("allowed_cidr") or supernet, "state": p.get("state", "present")},
        label=f"{label} | expose_service {svc} ({port}/{proto})", os_family=os_family, supernet=supernet,
    )


def _compile_configure_dns(p: dict[str, Any], label: str, os_family: str, **_: Any) -> list[dict[str, Any]]:
    zone, rec, rtype, val = ps_quote(p.get("zone", "")), ps_quote(p.get("record_name", "")), str(p.get("record_type", "A")).upper(), ps_quote(p.get("value", ""))
    if os_family == "windows":
        if p.get("state") == "absent":
            cmd = f"Remove-DnsServerResourceRecord -ZoneName '{zone}' -Name '{rec}' -RRType '{rtype}' -Force -ErrorAction SilentlyContinue"
        elif rtype == "CNAME":
            cmd = f"Add-DnsServerResourceRecordCName -ZoneName '{zone}' -Name '{rec}' -HostNameAlias '{val}' -ErrorAction SilentlyContinue"
        else:
            cmd = f"Add-DnsServerResourceRecordA -ZoneName '{zone}' -Name '{rec}' -IPv4Address '{val}' -ErrorAction SilentlyContinue"
        return [{"name": f"{label} | configure_dns {rec}.{zone} ({rtype})", "ansible.windows.win_shell": cmd}]
    fqdn = f"{p.get('record_name', '')}.{p.get('zone', '')}".strip(".")
    return [{"name": f"{label} | configure_dns (/etc/hosts) {fqdn}", "ansible.builtin.lineinfile": {"path": "/etc/hosts", "line": f"{p.get('value', '')} {fqdn}", "state": str(p.get("state", "present"))}, "become": True}]


def _compile_exec_script(p: dict[str, Any], label: str, os_family: str, *, env_vars: dict[str, str] | None = None, **_: Any) -> list[dict[str, Any]]:
    script = str(p.get("script") or p.get("code") or p.get("command") or p.get("cmd") or p.get("content") or "")
    if os_family == "windows":
        task: dict[str, Any] = {"name": f"{label} | exec_script (powershell)", "ansible.windows.win_shell": script}
        # Commands like netdom trust require Domain Admin / Enterprise Admin context rather
        # than the local WinRM automation account (which gets Access is denied).
        if "netdom" in script.lower():
            task["vars"] = {
                "ansible_become": True,
                "ansible_become_method": "runas",
                "ansible_become_user": "{{ domain_username }}",
                "ansible_become_password": "{{ domain_password }}",
            }
    else:
        task = {"name": f"{label} | exec_script (bash)", "ansible.builtin.shell": script, "become": bool(p.get("become", True))}
    if env_vars:
        task["environment"] = dict(env_vars)
    return [task]


KNOWN_PRIMITIVES = {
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
    "copy_file": _compile_copy_file,
    "set_file_permissions": _compile_set_file_permissions,
    "expose_service": _compile_expose_service,
    "configure_dns": _compile_configure_dns,
    "exec_script": _compile_exec_script,
}
_HANDLERS = KNOWN_PRIMITIVES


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
    handler = KNOWN_PRIMITIVES.get(primitive)
    if handler is None:
        raise ValueError(f"unknown primitive {primitive!r}; available: {', '.join(sorted(KNOWN_PRIMITIVES))}")
    return handler(params, label=label, os_family=os_family, secrets=secrets, env_vars=env_vars, supernet=supernet)


def compile_primitive_rollback(primitive: str, params: dict[str, Any], *, label: str, os_family: str) -> list[dict[str, Any]]:
    if primitive == "exec_script" and params.get("rollback_script"):
        mod = "ansible.windows.win_shell" if os_family == "windows" else "ansible.builtin.shell"
        t: dict[str, Any] = {"name": f"{label} | rollback exec_script", mod: str(params["rollback_script"])}
        if os_family == "linux":
            t["become"] = True
        return [t]
    if primitive in ("create_file", "copy_file") and params.get("path"):
        mod = "ansible.windows.win_file" if os_family == "windows" else "ansible.builtin.file"
        t = {"name": f"{label} | rollback {primitive}", mod: {"path": str(params["path"]), "state": "absent"}}
        if os_family != "windows":
            t["become"] = True
        return [t]
    if primitive in ("modify_registry", "configure_firewall", "create_scheduled_task", "configure_cron", "expose_service", "configure_dns", "configure_spn", "install_software"):
        return compile_primitive_step(primitive, {**params, "state": "absent"}, label=f"{label}:rollback", os_family=os_family)
    return []
