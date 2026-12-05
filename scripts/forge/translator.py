"""Pure Deterministic Translator (LabSpec + Primitives -> Terraform + Ansible).

Design principle:
- Performs NO static semantic, dependency, or hardening-vs-vulnerability
  validation. Compatibility reasoning belongs to ``architect_crew.design_validator``;
  runtime diagnosis belongs to ``validation_crew.lab_monitor`` and ``lab_validator``.
- Deterministically resolves missing IPs and seed-derived secrets, resolves
  declared artifacts, and emits Terraform + lifecycle scripts + Ansible playbooks.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from forge.artifacts import ArtifactResolver, ResolvedArtifact
from forge.config import generate_configuration
from forge.core import REPO_ROOT
from forge.infra import derive_v2_secrets, generate_infrastructure
from forge.spec.models import (
    DeploymentProfile,
    LabSpecV2,
    ParsedSpec,
    ReconciliationReport,
)
from forge.spec.parser import load_raw_spec
from forge.spec.reconciler import reconcile_defense


@dataclass
class TranslationResult:
    parsed: ParsedSpec
    profile: DeploymentProfile
    out_dir: Path
    terraform_dir: Path
    ansible_dir: Path
    artifacts: list[ResolvedArtifact]


def load_spec_unvalidated(source: Path | str | dict[str, Any]) -> ParsedSpec:
    """Load a ``LabSpecV2`` for pure translation without running static semantic/conflict gates."""
    raw = load_raw_spec(source)
    spec = LabSpecV2.model_validate(raw)

    # Compute deterministic IPs if omitted (pure translation mechanics, not validation)
    supernet = ipaddress.ip_network(spec.network.supernet, strict=False)
    mgmt_cidr = spec.network.management_cidr or str(next(supernet.subnets(new_prefix=24)))
    mgmt_net = ipaddress.ip_network(mgmt_cidr, strict=False)
    bastion_ip = str(mgmt_net.network_address + 10)

    seg_by_id = {s.id: ipaddress.ip_network(s.cidr, strict=False) for s in spec.network.segments}
    used_ips: set[str] = {bastion_ip}
    resolved_ips: dict[str, str] = {}

    for m in spec.machines:
        if m.ip:
            resolved_ips[m.id] = m.ip
            used_ips.add(m.ip)

    role_offset = {
        "domain-controller": 10,
        "member-server": 20,
        "app-server": 30,
        "database-server": 40,
        "standalone": 50,
        "pivot": 60,
        "workstation": 100,
    }
    for m in spec.machines:
        if m.id in resolved_ips:
            continue
        net = seg_by_id.get(m.segment, mgmt_net)
        offset = role_offset.get(m.role, 50)
        cand = str(net.network_address + offset)
        while cand in used_ips:
            offset += 1
            cand = str(net.network_address + offset)
        resolved_ips[m.id] = cand
        used_ips.add(cand)

    # Passive control resolution only — never blocks translation
    recon = reconcile_defense(spec)
    passive_recon = ReconciliationReport(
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
        reconciliation=passive_recon,
        warnings=[],
    )


def translate_lab(
    spec_source: Path | str | dict[str, Any],
    profile: DeploymentProfile,
    out_dir: Path,
    *,
    repo_root: Path | None = None,
    spec_path: Path | None = None,
    allow_network: bool = False,
) -> TranslationResult:
    """Translate a LabSpec + primitive vulnerability recipes into Terraform + Ansible without static validation."""
    parsed = load_spec_unvalidated(spec_source)
    out_dir.mkdir(parents=True, exist_ok=True)
    secrets = derive_v2_secrets(parsed.spec)
    resolver = ArtifactResolver(repo_root or REPO_ROOT)
    resolved_artifacts = resolver.resolve_all(parsed.spec, out_dir, allow_network=allow_network)
    tf_dir = generate_infrastructure(parsed, profile, out_dir, secrets=secrets, spec_path=spec_path)
    ansible_dir = generate_configuration(parsed, resolved_artifacts, out_dir, secrets=secrets, profile=profile)
    return TranslationResult(
        parsed=parsed,
        profile=profile,
        out_dir=out_dir,
        terraform_dir=tf_dir,
        ansible_dir=ansible_dir,
        artifacts=resolved_artifacts,
    )
