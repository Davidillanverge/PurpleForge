"""Orchestrates Ansible inventory + phased playbooks + site.yml + lab-manifest-v2.json."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import jinja2

from forge.artifacts import ResolvedArtifact
from forge.core import TEMPLATES_DIR, dump_yaml
from forge.models import DeploymentProfile, ParsedSpec
from forge.secrets import derive_secrets

from .inventory import build_inventory
from .phases import (
    build_env_map,
    render_ad_principals,
    render_artifacts,
    render_base_linux,
    render_base_windows,
    render_defense_playbook,
    render_flags,
    render_services_and_apps,
    render_telemetry_and_bas,
    render_vulnerabilities,
)


def generate_configuration(
    parsed: ParsedSpec,
    resolved_artifacts: list[ResolvedArtifact],
    out_dir: Path,
    *,
    secrets: dict[str, Any] | None = None,
    profile: DeploymentProfile | None = None,
) -> Path:
    """Compile a parsed LabSpec v2 into deterministic Ansible inventory + phased playbooks."""
    sec = secrets or derive_secrets(parsed.spec)
    env_map = build_env_map(parsed.spec, sec)
    machines_by_id = {m.id: m for m in parsed.spec.machines}
    provider = profile.provider if profile else "aws"

    ansible_dir = out_dir / "ansible"
    inv_dir = ansible_dir / "inventory"
    gv_dir = inv_dir / "group_vars" / "all"
    pb_dir = ansible_dir / "playbooks"
    gv_dir.mkdir(parents=True, exist_ok=True)
    pb_dir.mkdir(parents=True, exist_ok=True)

    cfg_src = TEMPLATES_DIR / "ansible" / "ansible.cfg"
    if cfg_src.is_file():
        shutil.copy(cfg_src, ansible_dir / "ansible.cfg")

    inv, ad_groups = build_inventory(parsed, provider=provider)
    (inv_dir / "hosts.yml").write_text(dump_yaml(inv), encoding="utf-8")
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

    imports: list[dict[str, str]] = []

    if any(m.os.family == "windows" for m in parsed.spec.machines):
        ad_topo = TEMPLATES_DIR / "ansible" / "playbooks" / "ad-topology.yml"
        if ad_topo.is_file():
            shutil.copy(ad_topo, pb_dir / "00-ad-topology.yml")
            imports.append({"import_playbook": "00-ad-topology.yml"})

    for filename, plays in (
        ("01-base-linux.yml", render_base_linux(parsed.spec, sec, env_map)),
        ("01-base-windows.yml", render_base_windows(parsed.spec, sec, env_map)),
        ("02-services-apps.yml", render_services_and_apps(parsed.spec, out_dir)),
        ("02-artifacts.yml", render_artifacts(machines_by_id, resolved_artifacts)),
        ("03-ad-principals.yml", render_ad_principals(parsed.spec, sec)),
    ):
        if plays:
            (pb_dir / filename).write_text(dump_yaml(plays), encoding="utf-8")
            imports.append({"import_playbook": filename})

    if render_defense_playbook(parsed, ad_groups, out_dir):
        imports.append({"import_playbook": "04-defense-hardening.yml"})

    dc_count = len(ad_groups["domain_controllers"]) + len(ad_groups["domain_controllers_additional"]) + len(ad_groups["child_domain_controllers"])
    if dc_count > 1:
        repl_tpl = TEMPLATES_DIR / "ansible" / "playbooks" / "replication-convergence.yml.j2"
        if repl_tpl.is_file():
            (pb_dir / "04b-replication-convergence.yml").write_text(
                jinja2.Template(repl_tpl.read_text(encoding="utf-8"), keep_trailing_newline=True).render(), encoding="utf-8"
            )
            imports.append({"import_playbook": "04b-replication-convergence.yml"})

    for filename, plays in (
        ("05-vulnerabilities.yml", render_vulnerabilities(parsed, machines_by_id, env_map, sec)),
        ("06-flags.yml", render_flags(parsed.spec, machines_by_id, sec)),
    ):
        if plays:
            (pb_dir / filename).write_text(dump_yaml(plays), encoding="utf-8")
            imports.append({"import_playbook": filename})

    for fname in render_telemetry_and_bas(parsed, profile, out_dir):
        imports.append({"import_playbook": fname})

    (pb_dir / "site.yml").write_text(dump_yaml(imports or [{"name": "noop", "hosts": "all", "tasks": []}]), encoding="utf-8")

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
