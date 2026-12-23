"""Unified LabSpec v2 loader, IP allocator, validator, and DeploymentProfile parser.

Replaces both ``forge.spec.parser`` and ``forge.translator.load_spec_unvalidated`` with
a single ``load_spec(source, *, validate=False)`` pipeline.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from .core import SpecError
from .defense import reconcile_defense
from .effects import design_findings
from .models import (
    DeploymentProfile,
    LabSpecV2,
    ParsedSpec,
    ReconciliationReport,
)

ROLE_IP_OFFSET: dict[str, int] = {
    "domain-controller": 10,
    "member-server": 20,
    "app-server": 30,
    "database-server": 40,
    "standalone": 50,
    "pivot": 60,
    "workstation": 100,
}


class SpecValidationError(SpecError):
    """Structured error carrying all validation failures."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("LabSpec v2 validation failed:\n  - " + "\n  - ".join(errors))


# Scripts that reconfigure WinRM or the host firewall policy cut Ansible off mid-deploy (the platform owns
# that plumbing: WinRM HTTPS + Basic, RDP and firewall rules are set at first boot).
_CONTROL_PLANE_SCRIPT = re.compile(
    r"WSMan:|Disable-PSRemoting|\bwinrm\s+(set|delete|quickconfig)|Disable-NetFirewall|advfirewall\s+set\s+allprofiles",
    re.IGNORECASE,
)

# Raw T-SQL statements pasted directly into exec_script (which runs in PowerShell/bash, not SQL).
_RAW_TSQL_SCRIPT = re.compile(
    r"(?m)^\s*(EXEC\s+)?(sp_configure|RECONFIGURE|ALTER\s+LOGIN|CREATE\s+LOGIN|ALTER\s+SERVER\s+ROLE)\b",
    re.IGNORECASE,
)
_SQL_RUNNER = re.compile(r"\b(sqlcmd|Invoke-Sqlcmd|SqlConnection)\b", re.IGNORECASE)


def _check_control_plane_script(errors: list[str], where: str, step: Any) -> None:
    if step.primitive != "exec_script":
        return
    script = str((step.params or {}).get("script", ""))
    if _CONTROL_PLANE_SCRIPT.search(script):
        errors.append(
            f"{where}: exec_script must not change WinRM/WSMan, PSRemoting or the host firewall policy "
            "(the platform manages them; doing so locks Ansible out) — remove it"
        )
    if _RAW_TSQL_SCRIPT.search(script) and not _SQL_RUNNER.search(script):
        errors.append(
            f"{where}: exec_script runs in PowerShell/bash, not SQL — wrap T-SQL statements in "
            '`sqlcmd -S localhost -E -Q "..."` or `Invoke-Sqlcmd -Query "..."`'
        )


_PLATFORM_BACKEND = re.compile(r"elasticsearch|kibana|fleet|logstash|wazuh|caldera", re.I)


def _check_platform_backends(errors: list[str], spec: LabSpecV2) -> None:
    """Elastic/Wazuh/Caldera servers are operator-run; the platform only installs their agents from the deploy profile."""
    for m in spec.machines:
        for svc in m.services:
            if _PLATFORM_BACKEND.search(svc.name):
                errors.append(
                    f"machine '{m.id}' service '{svc.name}': Elastic/Wazuh/Caldera servers are operator-managed and "
                    "are not deployed by the platform (only their agents are, from the deployment profile) — remove it"
                )
    for a in spec.artifacts:
        if _PLATFORM_BACKEND.search(f"{a.id} {a.source}"):
            errors.append(
                f"artifact '{a.id}': Elastic/Wazuh/Caldera server artifacts are not deployed by the platform — remove it"
            )


def load_raw_spec(source: Path | str | dict[str, Any]) -> dict[str, Any]:
    if isinstance(source, dict):
        return source
    path = Path(source)
    if not path.is_file():
        raise SpecValidationError([f"spec file not found: {path}"])
    text = path.read_text(encoding="utf-8")
    data = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
    if not isinstance(data, dict):
        raise SpecValidationError([f"spec root must be a YAML/JSON mapping: {path}"])
    return data


def _resolve_network(spec: LabSpecV2, *, validate: bool) -> tuple[str, str, dict[str, str], list[str]]:
    errors: list[str] = []
    try:
        supernet = ipaddress.ip_network(spec.network.supernet, strict=False)
    except ValueError as exc:
        if validate:
            raise SpecValidationError([f"network.supernet invalid: {exc}"]) from exc
        supernet = ipaddress.ip_network("10.42.0.0/16")

    mgmt_cidr = spec.network.management_cidr or str(next(supernet.subnets(new_prefix=24)))
    mgmt_net = ipaddress.ip_network(mgmt_cidr, strict=False)
    bastion_ip = str(mgmt_net.network_address + 10)

    seg_by_id: dict[str, ipaddress.IPv4Network | ipaddress.IPv6Network] = {}
    for seg in spec.network.segments:
        if seg.id in seg_by_id:
            errors.append(f"duplicate network segment id: {seg.id}")
            continue
        try:
            net = ipaddress.ip_network(seg.cidr, strict=False)
        except ValueError as exc:
            errors.append(f"segment '{seg.id}' invalid CIDR {seg.cidr!r}: {exc}")
            continue
        if validate and not net.subnet_of(supernet):  # type: ignore[arg-type]
            errors.append(f"segment '{seg.id}' ({seg.cidr}) is outside supernet {spec.network.supernet}")
        seg_by_id[seg.id] = net

    used_ips: set[str] = {bastion_ip}
    resolved_ips: dict[str, str] = {}
    seen_machines: set[str] = set()

    for m in spec.machines:
        if m.id in seen_machines:
            errors.append(f"duplicate machine id: {m.id}")
        seen_machines.add(m.id)
        if validate and m.segment not in seg_by_id:
            errors.append(f"machine '{m.id}' references unknown segment '{m.segment}'")
        if m.ip:
            if validate and m.ip in used_ips:
                errors.append(f"machine '{m.id}' IP {m.ip} collides with another host or bastion")
            resolved_ips[m.id] = m.ip
            used_ips.add(m.ip)

    for m in spec.machines:
        if m.id in resolved_ips:
            continue
        net = seg_by_id.get(m.segment, mgmt_net)
        offset = ROLE_IP_OFFSET.get(m.role, 50)
        cand = str(net.network_address + offset)
        while cand in used_ips:
            offset += 1
            cand = str(net.network_address + offset)
        resolved_ips[m.id] = cand
        used_ips.add(cand)

    return mgmt_cidr, bastion_ip, resolved_ips, errors


def _validate_semantics(spec: LabSpecV2, errors: list[str]) -> None:
    machine_ids = {m.id for m in spec.machines}
    domain_fqdns = {d.fqdn for d in spec.active_directory.domains} if spec.active_directory else set()
    vuln_ids: set[str] = set()

    for m in spec.machines:
        if m.domain and m.domain not in domain_fqdns:
            errors.append(f"machine '{m.id}' references unknown AD domain '{m.domain}'")

    if spec.active_directory:
        for d in spec.active_directory.domains:
            if d.trust is None:
                for parent in domain_fqdns:
                    if parent != d.fqdn and d.fqdn.endswith("." + parent):
                        errors.append(
                            f"AD domain '{d.fqdn}' is a subdomain of '{parent}' without a "
                            f"`trust: {{type: parent-child, target: {parent}}}` block "
                            "(without it, its DC is promoted as an independent root forest)"
                        )

    for m in spec.machines:
        for step in m.custom_configs:
            _check_control_plane_script(errors, f"machine '{m.id}' custom_configs", step)
    for v in spec.vulnerabilities:
        for step in v.steps:
            _check_control_plane_script(errors, f"vulnerability '{v.id}'", step)
    _check_platform_backends(errors, spec)

    for v in spec.vulnerabilities:
        if v.id in vuln_ids:
            errors.append(f"duplicate vulnerability id: {v.id}")
        vuln_ids.add(v.id)
        for t in v.targets:
            if t not in machine_ids:
                errors.append(f"vulnerability '{v.id}' targets unknown machine '{t}'")

    for ch in spec.attack_chains:
        for st in ch.stages:
            if st.vulnerability_ref not in vuln_ids:
                errors.append(f"attack chain '{ch.id}' stage '{st.id}' references unknown vuln '{st.vulnerability_ref}'")
        for fl in ch.flags:
            if fl.machine not in machine_ids:
                errors.append(f"flag '{fl.id}' targets unknown machine '{fl.machine}'")


def load_spec(source: Path | str | dict[str, Any], *, validate: bool = False) -> ParsedSpec:
    """Load a ``LabSpecV2``, resolve IPs, reconcile defense, and optionally enforce semantic checks."""
    raw = load_raw_spec(source)
    try:
        spec = LabSpecV2.model_validate(raw)
    except ValidationError as exc:
        errs = [f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()]
        raise SpecValidationError(errs) from exc

    mgmt_cidr, bastion_ip, resolved_ips, errors = _resolve_network(spec, validate=validate)
    if validate:
        _validate_semantics(spec, errors)

    recon = reconcile_defense(spec)
    if validate:
        errors.extend(f.detail for f in recon.failures)
        if errors:
            raise SpecValidationError(errors)
    else:
        recon = ReconciliationReport(
            on_conflict=recon.on_conflict,
            resolved_controls=recon.resolved_controls,
            excluded_controls=recon.excluded_controls,
            warnings=recon.warnings,
            failures=[],
        )

    canonical = json.dumps(spec.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    spec_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    return ParsedSpec(
        spec=spec,
        spec_hash=spec_hash,
        management_cidr=mgmt_cidr,
        bastion_ip=bastion_ip,
        resolved_ips=resolved_ips,
        dependency_graph={v.id: list(v.depends_on) for v in spec.vulnerabilities},
        reconciliation=recon,
        warnings=[*(w.detail for w in recon.warnings), *design_findings(spec, population=True)],
    )


def parse_spec(source: Path | str | dict[str, Any]) -> ParsedSpec:
    """Strict semantic parse + validate (compat alias for ``load_spec(..., validate=True)``)."""
    return load_spec(source, validate=True)


def parse_deployment_profile(source: Path | str | dict[str, Any]) -> DeploymentProfile:
    raw = load_raw_spec(source)
    try:
        return DeploymentProfile.model_validate(raw)
    except ValidationError as exc:
        errs = [f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()]
        raise SpecValidationError(errs) from exc
