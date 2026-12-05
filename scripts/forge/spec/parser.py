"""Spec Parser for LabSpec v2 — schema validation, dependency graph, IP planning, reconciliation."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from .models import DeploymentProfile, LabSpecV2, ParsedSpec
from .reconciler import reconcile_defense

_MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


class SpecValidationError(ValueError):
    """Raised when a LabSpec v2 fails schema, semantic, dependency, or conflict validation."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("LabSpec v2 validation failed:\n" + "\n".join(f"  - {e}" for e in errors))


def export_json_schema() -> dict[str, Any]:
    """Generate JSON Schema Draft 2020-12 directly from ``LabSpecV2`` (single source of truth)."""
    schema = LabSpecV2.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["$id"] = "https://purpleforge.local/schema/lab-spec-v2.schema.json"
    return schema


def write_json_schema(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(export_json_schema(), indent=2) + "\n", encoding="utf-8")
    return path


def _safe_load_yaml_with_backslash_repair(text: str) -> Any:
    """Parse YAML, surgically escaping unescaped Windows/AD backslashes (e.g. ``CORP\\svc``)
    inside double-quoted scalars when PyYAML reports ``found unknown escape character``."""
    try:
        return yaml.safe_load(text)
    except yaml.scanner.ScannerError as exc:
        if "unknown escape character" not in str(exc):
            raise
        cur = text
        for _ in range(500):
            try:
                return yaml.safe_load(cur)
            except yaml.scanner.ScannerError as inner:
                if "unknown escape character" not in str(inner) or inner.problem_mark is None:
                    raise
                idx = inner.problem_mark.index
                # PyYAML points either at the backslash or the char right after it
                if 0 <= idx < len(cur) and cur[idx] == "\\":
                    pos = idx
                elif idx > 0 and cur[idx - 1] == "\\":
                    pos = idx - 1
                else:
                    raise
                cur = cur[:pos] + "\\" + cur[pos:]
        return yaml.safe_load(cur)


def load_raw_spec(source: Path | str | dict[str, Any]) -> dict[str, Any]:
    if isinstance(source, dict):
        return source
    p = Path(source)
    if not p.is_file():
        raise SpecValidationError([f"spec file not found: {source}"])
    text = p.read_text(encoding="utf-8")
    try:
        data = json.loads(text) if p.suffix.lower() == ".json" else _safe_load_yaml_with_backslash_repair(text)
    except Exception as exc:
        raise SpecValidationError([f"failed to parse {p}: {exc}"]) from exc
    if not isinstance(data, dict):
        raise SpecValidationError([f"{p}: top-level document must be an object/mapping"])
    return data


def parse_deployment_profile(source: Path | str | dict[str, Any]) -> DeploymentProfile:
    raw = load_raw_spec(source)
    try:
        return DeploymentProfile.model_validate(raw)
    except ValidationError as exc:
        raise SpecValidationError([f"profile.{e['loc']}: {e['msg']}" for e in exc.errors()]) from exc


def _resolve_networks_and_ips(
    spec: LabSpecV2, errors: list[str]
) -> tuple[str, str, dict[str, str]]:
    """Validate CIDRs, ensure no overlaps, compute management subnet/bastion IP, and assign machine IPs."""
    try:
        supernet = ipaddress.ip_network(spec.network.supernet, strict=False)
    except ValueError as exc:
        errors.append(f"network.supernet invalid CIDR {spec.network.supernet!r}: {exc}")
        return "", "", {}

    seg_nets: dict[str, ipaddress.IPv4Network] = {}
    for seg in spec.network.segments:
        if seg.id in seg_nets:
            errors.append(f"network.segments: duplicate segment id {seg.id!r}")
            continue
        try:
            net = ipaddress.ip_network(seg.cidr, strict=False)
            assert isinstance(net, ipaddress.IPv4Network)
        except (ValueError, AssertionError) as exc:
            errors.append(f"network.segments[{seg.id}]: invalid IPv4 CIDR {seg.cidr!r}: {exc}")
            continue
        if not net.subnet_of(supernet):  # type: ignore[arg-type]
            errors.append(f"network.segments[{seg.id}]: {net} is outside supernet {supernet}")
        for other_id, other_net in seg_nets.items():
            if net.overlaps(other_net):
                errors.append(f"network.segments[{seg.id}]: {net} overlaps with segment {other_id} ({other_net})")
        seg_nets[seg.id] = net

    # Management subnet for WireGuard bastion
    if spec.network.management_cidr:
        try:
            mgmt_net = ipaddress.ip_network(spec.network.management_cidr, strict=False)
        except ValueError as exc:
            errors.append(f"network.management_cidr invalid: {exc}")
            mgmt_net = None
    else:
        # Pick the first /24 in supernet that does not overlap any declared segment
        mgmt_net = None
        for cand in supernet.subnets(new_prefix=24):  # type: ignore[union-attr]
            if not any(cand.overlaps(n) for n in seg_nets.values()):
                mgmt_net = cand
                break
        if mgmt_net is None:
            errors.append(f"network: no free /24 available inside {supernet} for management bastion subnet")

    mgmt_cidr = str(mgmt_net) if mgmt_net else ""
    bastion_ip = str(mgmt_net.network_address + 4) if mgmt_net else ""

    for rule in spec.network.routing_rules:
        if rule.from_segment not in seg_nets:
            errors.append(f"network.routing_rules: unknown from_segment {rule.from_segment!r}")
        if rule.to_segment not in seg_nets:
            errors.append(f"network.routing_rules: unknown to_segment {rule.to_segment!r}")

    # Assign/validate machine IPs deterministically
    resolved_ips: dict[str, str] = {}
    used_ips: set[str] = set()
    next_host_offset: dict[str, int] = {sid: 10 for sid in seg_nets}

    for m in spec.machines:
        if m.segment not in seg_nets:
            errors.append(f"machines[{m.id}]: references unknown segment {m.segment!r}")
            continue
        net = seg_nets[m.segment]
        if m.ip:
            try:
                addr = ipaddress.ip_address(m.ip)
            except ValueError as exc:
                errors.append(f"machines[{m.id}]: invalid IP {m.ip!r}: {exc}")
                continue
            if addr not in net or addr == net.network_address or addr == net.broadcast_address:
                errors.append(f"machines[{m.id}]: IP {m.ip} is not a usable host inside segment {m.segment} ({net})")
                continue
            if m.ip in used_ips:
                errors.append(f"machines[{m.id}]: duplicate IP {m.ip}")
                continue
            used_ips.add(m.ip)
            resolved_ips[m.id] = m.ip
        else:
            # Deterministic allocation starting at .10
            assigned = None
            while next_host_offset[m.segment] < net.num_addresses - 2:
                cand_ip = str(net.network_address + next_host_offset[m.segment])
                next_host_offset[m.segment] += 1
                if cand_ip not in used_ips:
                    assigned = cand_ip
                    break
            if assigned is None:
                errors.append(f"machines[{m.id}]: segment {m.segment} ({net}) has no free IP addresses")
                continue
            used_ips.add(assigned)
            resolved_ips[m.id] = assigned

    return mgmt_cidr, bastion_ip, resolved_ips


def _build_dependency_graph(spec: LabSpecV2, errors: list[str]) -> dict[str, list[str]]:
    """Validate all cross-references and build an explicit dependency graph."""
    graph: dict[str, list[str]] = {}

    machines_by_id: dict[str, Any] = {}
    for m in spec.machines:
        if m.id in machines_by_id:
            errors.append(f"machines: duplicate machine id {m.id!r}")
        machines_by_id[m.id] = m
        graph[f"machine:{m.id}"] = [f"segment:{m.segment}"]

    # Active Directory checks
    domains_by_fqdn: dict[str, Any] = {}
    ad_users: set[str] = set()
    ad_groups: set[str] = set()
    if spec.active_directory is not None:
        netbios_seen: set[str] = set()
        for d in spec.active_directory.domains:
            if d.fqdn in domains_by_fqdn:
                errors.append(f"active_directory.domains: duplicate fqdn {d.fqdn!r}")
            if d.netbios in netbios_seen:
                errors.append(f"active_directory.domains: duplicate netbios {d.netbios!r}")
            domains_by_fqdn[d.fqdn] = d
            netbios_seen.add(d.netbios)
            graph[f"ad_domain:{d.fqdn}"] = []

        for d in spec.active_directory.domains:
            if d.trust:
                if d.trust.target == d.fqdn:
                    errors.append(f"active_directory.domains[{d.fqdn}]: cannot trust itself")
                elif d.trust.target not in domains_by_fqdn:
                    errors.append(f"active_directory.domains[{d.fqdn}]: trusts unknown domain {d.trust.target!r}")
                else:
                    graph[f"ad_domain:{d.fqdn}"].append(f"ad_domain:{d.trust.target}")

            dcs = [m for m in spec.machines if m.role == "domain-controller" and m.domain == d.fqdn]
            if not dcs:
                errors.append(f"active_directory.domains[{d.fqdn}]: no domain-controller machine assigned")
            for dc in dcs:
                if dc.os.family != "windows":
                    errors.append(f"machines[{dc.id}]: domain-controller must use os.family='windows'")
                graph[f"ad_domain:{d.fqdn}"].append(f"machine:{dc.id}")

        for g in spec.active_directory.principals.groups:
            if g.domain not in domains_by_fqdn:
                errors.append(f"active_directory.principals.groups[{g.name}]: unknown domain {g.domain!r}")
            ad_groups.add(g.name)
            graph[f"ad_group:{g.name}"] = [f"ad_domain:{g.domain}"]

        for u in spec.active_directory.principals.users:
            if u.domain not in domains_by_fqdn:
                errors.append(f"active_directory.principals.users[{u.username}]: unknown domain {u.domain!r}")
            if u.password_policy == "explicit" and not u.explicit_password:
                errors.append(f"active_directory.principals.users[{u.username}]: explicit policy needs explicit_password")
            ad_users.add(u.username)
            graph[f"ad_user:{u.username}"] = [f"ad_domain:{u.domain}"]

    # Machine domain, service, and artifact references
    artifacts_by_id: dict[str, Any] = {}
    for a in spec.artifacts:
        if a.id in artifacts_by_id:
            errors.append(f"artifacts: duplicate artifact id {a.id!r}")
        artifacts_by_id[a.id] = a
        for tid in a.target_machines:
            if tid not in machines_by_id:
                errors.append(f"artifacts[{a.id}]: unknown target machine {tid!r}")
        if a.kind == "inline_files" and not a.files:
            errors.append(f"artifacts[{a.id}]: kind='inline_files' requires non-empty files[]")
        if a.kind in ("http_archive", "http_file", "git_ref", "vendor_module") and not a.source:
            errors.append(f"artifacts[{a.id}]: kind={a.kind!r} requires source")
        graph[f"artifact:{a.id}"] = [f"machine:{tid}" for tid in a.target_machines if tid in machines_by_id]

    services_index: set[str] = set()
    for m in spec.machines:
        if m.domain is not None:
            if spec.active_directory is None or m.domain not in domains_by_fqdn:
                errors.append(f"machines[{m.id}]: references undeclared AD domain {m.domain!r}")
            else:
                graph[f"machine:{m.id}"].append(f"ad_domain:{m.domain}")
        elif m.role == "domain-controller":
            errors.append(f"machines[{m.id}]: domain-controller must declare domain")

        for svc in m.services:
            svc_key = f"service:{m.id}:{svc.name}"
            services_index.add(svc_key)
            deps = [f"machine:{m.id}"]
            if svc.artifact_ref:
                if svc.artifact_ref not in artifacts_by_id:
                    errors.append(f"machines[{m.id}].services[{svc.name}]: unknown artifact_ref {svc.artifact_ref!r}")
                else:
                    deps.append(f"artifact:{svc.artifact_ref}")
            graph[svc_key] = deps

    # Vulnerabilities (open-world — zero catalog lookup!)
    vulns_by_id: dict[str, Any] = {}
    for v in spec.vulnerabilities:
        if v.id in vulns_by_id:
            errors.append(f"vulnerabilities: duplicate id {v.id!r}")
        vulns_by_id[v.id] = v

        for tid in v.mitre_attack:
            if not _MITRE_RE.match(tid):
                errors.append(f"vulnerabilities[{v.id}]: invalid MITRE ATT&CK id {tid!r}")

        vdeps: list[str] = []
        for t in v.targets:
            if t not in machines_by_id:
                errors.append(f"vulnerabilities[{v.id}]: unknown target machine {t!r}")
            else:
                vdeps.append(f"machine:{t}")
                # OS / driver compatibility check when legacy implementation is used
                fam = machines_by_id[t].os.family
                if v.implementation is not None:
                    if v.implementation.driver in ("powershell", "registry") and fam != "windows":
                        errors.append(
                            f"vulnerabilities[{v.id}]: driver {v.implementation.driver!r} cannot target linux machine {t!r}"
                        )
                    if v.implementation.driver == "bash" and fam != "linux":
                        errors.append(
                            f"vulnerabilities[{v.id}]: driver 'bash' cannot target windows machine {t!r}"
                        )
                    if v.implementation.driver == "ad_declarative" and spec.active_directory is None:
                        errors.append(
                            f"vulnerabilities[{v.id}]: driver 'ad_declarative' requires active_directory block"
                        )

        # Validate typed depends_on references
        for dep in v.depends_on:
            if dep.startswith("machine:") and dep.removeprefix("machine:") not in machines_by_id:
                errors.append(f"vulnerabilities[{v.id}].depends_on: unknown {dep!r}")
            elif dep.startswith("service:") and dep not in services_index:
                errors.append(f"vulnerabilities[{v.id}].depends_on: unknown {dep!r}")
            elif dep.startswith("artifact:") and dep.removeprefix("artifact:") not in artifacts_by_id:
                errors.append(f"vulnerabilities[{v.id}].depends_on: unknown {dep!r}")
            elif dep.startswith("ad_user:") and dep.removeprefix("ad_user:") not in ad_users:
                errors.append(f"vulnerabilities[{v.id}].depends_on: unknown {dep!r}")
            elif dep.startswith("ad_group:") and dep.removeprefix("ad_group:") not in ad_groups:
                errors.append(f"vulnerabilities[{v.id}].depends_on: unknown {dep!r}")
            vdeps.append(dep)

        # Implementation / primitive steps presence checks
        if not v.steps and v.implementation is None:
            errors.append(f"vulnerabilities[{v.id}]: must declare primitive 'steps' or 'implementation'")
        elif v.implementation is not None:
            drv = v.implementation.driver
            if drv in ("powershell", "bash") and not v.implementation.script:
                errors.append(f"vulnerabilities[{v.id}]: driver {drv!r} requires implementation.script")
            elif drv == "ansible_tasks" and not v.implementation.tasks:
                errors.append(f"vulnerabilities[{v.id}]: driver 'ansible_tasks' requires implementation.tasks")
            elif drv == "file_template" and not v.implementation.files:
                errors.append(f"vulnerabilities[{v.id}]: driver 'file_template' requires implementation.files")

        graph[f"vuln:{v.id}"] = vdeps

    # Attack chains
    chain_ids: set[str] = set()
    for ch in spec.attack_chains:
        if ch.id in chain_ids:
            errors.append(f"attack_chains: duplicate chain id {ch.id!r}")
        chain_ids.add(ch.id)
        stage_ids: set[str] = set()
        orders: list[int] = []
        chain_deps: list[str] = []
        for st in ch.stages:
            if st.id in stage_ids:
                errors.append(f"attack_chains[{ch.id}]: duplicate stage id {st.id!r}")
            stage_ids.add(st.id)
            orders.append(st.order)
            if st.vulnerability_ref not in vulns_by_id:
                errors.append(
                    f"attack_chains[{ch.id}].stages[{st.id}]: unknown vulnerability_ref {st.vulnerability_ref!r}"
                )
            else:
                chain_deps.append(f"vuln:{st.vulnerability_ref}")
        if orders != sorted(set(orders)):
            errors.append(f"attack_chains[{ch.id}]: stage orders must be strictly increasing and unique")
        for fl in ch.flags:
            if fl.machine not in machines_by_id:
                errors.append(f"attack_chains[{ch.id}].flags[{fl.id}]: unknown machine {fl.machine!r}")
            if fl.stage not in stage_ids:
                errors.append(f"attack_chains[{ch.id}].flags[{fl.id}]: unknown stage {fl.stage!r}")
        graph[f"chain:{ch.id}"] = chain_deps

    return graph


def parse_spec(source: Path | str | dict[str, Any]) -> ParsedSpec:
    """Parse, validate schema + semantics + dependency graph + reconciliation -> ParsedSpec."""
    raw = load_raw_spec(source)
    try:
        spec = LabSpecV2.model_validate(raw)
    except ValidationError as exc:
        formatted = [f"{'.'.join(str(p) for p in e['loc']) or '<root>'}: {e['msg']}" for e in exc.errors()]
        raise SpecValidationError(formatted) from exc

    errors: list[str] = []
    warnings: list[str] = []

    mgmt_cidr, bastion_ip, resolved_ips = _resolve_networks_and_ips(spec, errors)
    dep_graph = _build_dependency_graph(spec, errors)
    reconciliation = reconcile_defense(spec)

    for fail in reconciliation.failures:
        errors.append(fail.detail)
    for warn in reconciliation.warnings:
        warnings.append(warn.detail)

    if errors:
        raise SpecValidationError(errors)

    canonical = spec.model_dump_json(by_alias=True)
    spec_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    return ParsedSpec(
        spec=spec,
        spec_hash=spec_hash,
        management_cidr=mgmt_cidr,
        bastion_ip=bastion_ip,
        resolved_ips=resolved_ips,
        dependency_graph=dep_graph,
        reconciliation=reconciliation,
        warnings=warnings,
    )
