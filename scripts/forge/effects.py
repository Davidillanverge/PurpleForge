"""Checks derived from what a step is meant to achieve, not from what the spec author wrote.

``design_findings`` rejects vulnerabilities that cannot work and probes that cannot fail.
``effect_probes`` verifies in the live lab that each AD step really took effect.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from .models import LabSpecV2, ParsedSpec, ValidationProbeSpec, VulnerabilitySpec
from .primitives import normalize_ad_container, normalize_ad_right, ps_quote, ps_resolve_dn_lines

EFFECT_OK = "PF-EFFECT-OK"
EFFECT_MISSING = "PF-EFFECT-MISSING"

_LDAP_CLAUSE = re.compile(r"\(([\w.;:-]+?)[~<>]?=([^()]*)\)")
_WHOAMI_ONLY = re.compile(r"^\s*whoami(\.exe)?(\s+/\w+)*\s*(\|.*)?$", re.IGNORECASE)


def _domain_dn(fqdn: str) -> str:
    return ",".join(f"DC={p}" for p in fqdn.split(".") if p)


# --------------------------------------------------------------------------- Design time


def _object_containers(spec: LabSpecV2) -> set[str]:
    """Lower-cased DNs of every container that will hold a declared user or group."""
    refs: list[tuple[str | None, str]] = []
    if spec.active_directory:
        principals = spec.active_directory.principals
        refs += [(o.ou, o.domain) for o in (*principals.users, *principals.groups)]
    steps = [s for v in spec.vulnerabilities for s in v.steps] + [s for m in spec.machines for s in m.custom_configs]
    refs += [
        (s.params.get("ou"), str(s.params.get("domain") or ""))
        for s in steps
        if s.primitive in ("create_user", "create_group")
    ]
    return {normalize_ad_container(str(ou), _domain_dn(dom))[0].lower() for ou, dom in refs if ou}


def _acl_grants(spec: LabSpecV2, *, population: bool) -> Iterator[tuple[str, str, str, str]]:
    """Yield ``(where, principal, target, domain)`` for vulnerability (and population) permissions."""
    default = spec.active_directory.domains[0].fqdn if spec.active_directory else ""
    for v in spec.vulnerabilities:
        for i, s in enumerate(v.steps):
            if s.primitive == "set_ad_permission":
                yield (
                    f"vulnerabilities.{v.id}.steps.{i}",
                    str(s.params.get("principal", "")),
                    str(s.params.get("target_dn", "")),
                    str(s.params.get("domain") or default),
                )
    if population and spec.active_directory:
        for i, a in enumerate(spec.active_directory.principals.acls):
            yield f"active_directory.principals.acls.{i}", a.principal, a.target, a.domain or default


def design_findings(spec: LabSpecV2, *, population: bool = False) -> list[str]:
    """Problems that deploy cleanly but leave a vulnerability unexploitable or unverifiable.

    ``population`` also covers ``principals.acls``, which are often just background realism.
    """
    out: list[str] = []
    containers = _object_containers(spec)
    scripts = " ".join(
        str(s.params.get("script", ""))
        for s in [*(s for v in spec.vulnerabilities for s in v.steps), *(s for m in spec.machines for s in m.custom_configs)]
        if s.primitive == "exec_script"
    ).lower()

    for where, principal, target, domain in _acl_grants(spec, population=population):
        if not target.upper().startswith("OU="):
            continue
        dn = normalize_ad_container(target, _domain_dn(domain))[0].lower()
        if dn.startswith("ou=domain controllers,") or dn.split(",dc=", 1)[0] in scripts:
            continue  # DCs live there / a script may populate it
        if not any(c == dn or c.endswith("," + dn) for c in containers):
            out.append(
                f"{where}: '{principal}' gets rights on '{target}', but no declared user or group lives in that OU, "
                "so the permission controls nothing. Domain-joined machines are always created in CN=Computers: to "
                "grant rights over a machine, target its computer object (CN=<HOSTNAME>,CN=Computers,DC=...)."
            )

    probes = [
        *spec.validation_criteria.configuration,
        *spec.validation_criteria.scenario,
        *(p for v in spec.vulnerabilities for p in (*v.validation.config_checks, *v.validation.scenario_checks)),
    ]
    for p in probes:
        if p.driver == "ldap_query" and p.ldap_filter and not p.expect_output_contains:
            clauses = _LDAP_CLAUSE.findall(p.ldap_filter)
            concrete = [v for k, v in clauses if k.lower() not in ("objectclass", "objectcategory") and v.strip("* ")]
            if clauses and not concrete:
                out.append(
                    f"probe '{p.id}': filter '{p.ldap_filter}' matches any domain, so it passes even when the "
                    "vulnerability is missing. Filter on the specific object or value the step creates."
                )
        if p.driver == "winrm_ps" and _WHOAMI_ONLY.match(p.command or ""):
            out.append(
                f"probe '{p.id}': '{p.command}' describes the management account, not the account under attack, "
                "so it proves nothing about the vulnerability. Check the state the attack depends on, or omit the probe."
            )
    return out


# --------------------------------------------------------------------------- Live effect probes

_PS_HEAD = [
    "Import-Module ActiveDirectory",
    "$ErrorActionPreference = 'Stop'",
    f"function Miss($m) {{ Write-Output \"{EFFECT_MISSING}: $m\"; exit 0 }}",
    "$gc = \"$($env:COMPUTERNAME):3268\"",
    "function Find($raw) { $n = ($raw -split [regex]::Escape([string][char]92))[-1]; "
    "$f = \"SamAccountName -eq '$n' -or SamAccountName -eq '$n$' -or Name -eq '$n'\"; "
    "$o = Get-ADObject -Filter $f -Properties objectSid | Where-Object { $_.objectSid } | Select-Object -First 1; "
    "if (-not $o) { $o = Get-ADObject -Server $gc -Filter $f -Properties objectSid | Where-Object { $_.objectSid } | Select-Object -First 1 }; "
    "if (-not $o) { Miss \"'$raw' does not exist\" }; $o }",
    "function Aces($dn, $sid) { (Get-Acl \"AD:$dn\").GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | "
    "Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -eq $sid } }",
]


def _ps_permission(p: dict[str, Any]) -> list[str] | None:
    if str(p.get("access_type", "Allow")).lower() != "allow":
        return None
    lines = [
        f"$sid = (Find '{ps_quote(p.get('principal', ''))}').objectSid.Value",
        *ps_resolve_dn_lines(str(p.get("target_dn", ""))),
        "if (-not (Test-Path \"AD:$targetDn\")) { Miss \"target $targetDn does not exist\" }",
        "$aces = @(Aces $targetDn $sid)",
    ]
    for right in p.get("rights") or ["GenericAll"]:
        for name, guid in normalize_ad_right(str(right), p.get("extended_right_guid")):
            scope = f" -and @('{guid}', [string][Guid]::Empty) -contains [string]$_.ObjectType" if guid else ""
            lines.append(
                f"$r = [DirectoryServices.ActiveDirectoryRights]'{name}'; "
                f"if (-not ($aces | Where-Object {{ ($_.ActiveDirectoryRights -band $r) -eq $r{scope} }})) "
                f"{{ Miss \"no {name} ACE on $targetDn\" }}"
            )
    lines.append(
        "if ($targetDn -match '^OU=' -and -not (Get-ADObject -SearchBase $targetDn -ResultSetSize 1 "
        "-LDAPFilter '(|(objectClass=user)(objectClass=group))')) { Miss \"$targetDn holds no user, group or computer\" }"
    )
    return lines


def _ps_spn(p: dict[str, Any]) -> list[str] | None:
    if p.get("state") == "absent":
        return None
    lines = [f"$have = (Get-ADObject (Find '{ps_quote(p.get('account', ''))}').DistinguishedName -Properties servicePrincipalName).servicePrincipalName"]
    for spn in p.get("spns") or []:
        s = ps_quote(spn)
        lines.append(f"if ($have -notcontains '{s}') {{ Miss 'SPN {s} not registered' }}")
    return lines if len(lines) > 1 else None


def _ps_membership(p: dict[str, Any]) -> list[str] | None:
    group = str(p.get("group", ""))
    if group.lower() in ("domain users", "domain computers"):
        return None  # primary-group membership is not stored in `member`
    lines = [f"$have = (Get-ADGroup '{ps_quote(group)}' -Properties member).member"]
    for m in p.get("members") or []:
        name = ps_quote(m)
        lines.append(f"if ($have -notcontains (Find '{name}').DistinguishedName) {{ Miss '{name} is not a member' }}")
    return lines if len(lines) > 1 else None


def _ps_adcs_template(p: dict[str, Any]) -> list[str]:
    tpl = ps_quote(p.get("template_name", ""))
    lines = [
        "$pki = \"CN=Public Key Services,CN=Services,$((Get-ADRootDSE).configurationNamingContext)\"",
        f"$t = Get-ADObject -SearchBase $pki -LDAPFilter '(&(objectClass=pKICertificateTemplate)(cn={tpl}))' -Properties *",
        f"if (-not $t) {{ Miss 'template {tpl} does not exist' }}",
    ]
    name_flag = p.get("name_flag")
    if name_flag is None and p.get("enrollee_supplies_subject"):
        name_flag = 1
    if name_flag is not None:
        lines.append(f"if ($t.'msPKI-Certificate-Name-Flag' -ne {int(name_flag)}) {{ Miss 'unexpected name flag' }}")
    principals = [*(p.get("enroll_principals") or []), *([p["enroll_principal"]] if p.get("enroll_principal") else [])]
    for pr in principals:
        q = ps_quote(pr)
        lines.append(
            f"if (-not (Aces $t.DistinguishedName (Find '{q}').objectSid.Value | Where-Object "
            "{ [string]$_.ObjectType -eq '0e10c968-78fb-11d2-90d4-00c04f79dc55' -or $_.ActiveDirectoryRights -match 'GenericAll' })) "
            f"{{ Miss '{q} cannot enroll' }}"
        )
    if p.get("publish", True):
        lines.append(
            "if (-not (Get-ADObject -SearchBase $pki -LDAPFilter "
            f"'(&(objectClass=pKIEnrollmentService)(certificateTemplates={tpl}))')) {{ Miss 'no CA publishes {tpl}' }}"
        )
    return lines


_BUILDERS = {
    "set_ad_permission": _ps_permission,
    "configure_spn": _ps_spn,
    "add_group_member": _ps_membership,
    "configure_adcs_template": _ps_adcs_template,
}


def effect_probes(parsed: ParsedSpec, vuln: VulnerabilitySpec) -> list[ValidationProbeSpec]:
    """One live probe per AD step of ``vuln``, run on a DC of the affected domain."""
    machines = {m.id: m for m in parsed.spec.machines}
    out: list[ValidationProbeSpec] = []
    for idx, step in enumerate(vuln.steps):
        builder = _BUILDERS.get(step.primitive)
        if builder is None:
            continue
        host = machines.get(step.target or vuln.targets[0])
        domain = step.params.get("domain") or (host.domain if host else None)
        dc = next((m.id for m in parsed.spec.machines if m.role == "domain-controller" and m.domain == domain), None)
        body = builder(step.params) if dc else None
        if not body:
            continue
        out.append(
            ValidationProbeSpec(
                id=f"effect-{vuln.id}-{idx}",
                level="configuration",
                target=dc,
                driver="winrm_ps",
                command="\n".join([*_PS_HEAD, *body, f"Write-Output '{EFFECT_OK}'"]),
                expect_output_contains=EFFECT_OK,
                description=f"{step.primitive} took effect",
            )
        )
    return out
