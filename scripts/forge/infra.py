"""Terraform & lifecycle script generator (AWS, Azure, GCP, Proxmox)."""

from __future__ import annotations

import ipaddress
import json
import shutil
import tempfile
from pathlib import Path
from typing import Any

import jinja2

from .core import (
    ENDPOINT_PROBES,
    REPO_ROOT,
    TEMPLATES_DIR,
    WINDOWS_ADMIN_USERNAME,
    parse_auto_shutdown,
    parse_auto_shutdown_cron,
    parse_auto_shutdown_unix_cron,
)
from .models import DeploymentProfile, ParsedSpec
from .secrets import derive_secrets

_DEPLOY_RESOLVED_TF_PATHS = (
    "backend.hcl",
    "sizes.auto.tfvars.json",
    "region.auto.tfvars.json",
    "project.auto.tfvars.json",
    "host.auto.tfvars.json",
    "ssh_keys",
    ".terraform",
    ".terraform.lock.hcl",
)

SUPPORTED_PROVIDERS = ("aws", "azure", "gcp", "proxmox")


def recopy_terraform_tree(src: Path, dst: Path) -> None:
    """Replace ``dst`` with a fresh copy of ``src`` while preserving deploy-time state/keys."""
    stash: Path | None = None
    if dst.exists():
        stash = Path(tempfile.mkdtemp(prefix="pf-tf-preserve-"))
        for rel in _DEPLOY_RESOLVED_TF_PATHS:
            p = dst / rel
            if p.exists() or p.is_symlink():
                target = stash / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(p), str(target))
        shutil.rmtree(dst)
    shutil.copytree(
        src,
        dst,
        ignore=shutil.ignore_patterns(".terraform", ".terraform.lock.hcl", "__pycache__", "*.pyc"),
    )
    if stash is not None:
        for rel in _DEPLOY_RESOLVED_TF_PATHS:
            p = stash / rel
            if not (p.exists() or p.is_symlink()):
                continue
            target = dst / rel
            if target.exists() or target.is_symlink():
                shutil.rmtree(target) if target.is_dir() and not target.is_symlink() else target.unlink()
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(p), str(target))
        shutil.rmtree(stash, ignore_errors=True)


def _render_backend_hcl(provider: str, lab_id: str, dst: Path) -> None:
    backend = dst / "backend.hcl"
    if backend.exists() or provider == "proxmox":
        return
    if provider == "aws":
        backend.write_text(
            'bucket         = "purpleforge-tfstate"  # override after bootstrap\n'
            f'key            = "{lab_id}.tfstate"\n'
            'region         = "us-east-1"\n'
            'dynamodb_table = "purpleforge-tfstate-lock"\n'
            'encrypt        = true\n',
            encoding="utf-8",
        )
    elif provider == "azure":
        backend.write_text(
            'resource_group_name  = "purpleforge-tfstate-rg"\n'
            'storage_account_name = "purpleforgetfstate"  # override after bootstrap\n'
            'container_name       = "tfstate"\n'
            f'key                  = "{lab_id}.tfstate"\n',
            encoding="utf-8",
        )
    elif provider == "gcp":
        lab_slug = "".join(ch if (ch.isalnum() or ch == "-") else "-" for ch in lab_id.lower())
        backend.write_text(
            'bucket = "purpleforge-tfstate"  # override after bootstrap\n'
            f'prefix = "{lab_slug}"\n',
            encoding="utf-8",
        )


def _segment_map(parsed: ParsedSpec, *, include_vlan: bool = False) -> dict[str, dict[str, Any]]:
    machine_segments = {m.segment for m in parsed.spec.machines}
    out: dict[str, dict[str, Any]] = {}
    for idx, seg in enumerate(parsed.spec.network.segments):
        if seg.cidr == parsed.management_cidr and seg.id not in machine_segments:
            continue
        entry: dict[str, Any] = {"subnet_cidr": seg.cidr}
        if include_vlan:
            net = ipaddress.ip_network(seg.cidr, strict=False)
            entry["vlan_id"] = seg.vlan_id or (100 + idx)
            entry["gateway_ip"] = str(net.network_address + 254)
        out[seg.id] = entry
    return out


def _normalize_os_distro(distro: str) -> str:
    """Strip spec-only edition suffixes (-dc, -std, -datacenter, -standard) that have no image-map key."""
    import re
    return re.sub(r"-(dc|std|datacenter|standard)$", "", distro)


def _machine_payloads(
    parsed: ParsedSpec, profile: DeploymentProfile
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    windows: list[dict[str, Any]] = []
    linux: list[dict[str, Any]] = []
    for m in parsed.spec.machines:
        os_key = _normalize_os_distro(m.os.distro)
        img = profile.image_overrides.get(m.id) or profile.image_overrides.get(os_key)
        size = profile.sizing_overrides.get(m.id) or profile.sizing_overrides.get(m.role)
        base = {"name": m.id, "domain": m.segment, "role": m.role, "os": os_key, "ip": parsed.resolved_ips[m.id]}
        if m.os.family == "windows":
            if profile.provider in ("aws", "azure", "gcp"):
                windows.append({**base, "image_id": img, "vm_size": size})
            else:
                tmpl_id = int(img) if (isinstance(img, (int, str)) and str(img).isdigit()) else None
                windows.append({**base, "template_id": tmpl_id})
        else:
            linux.append(
                {
                    **base,
                    "segment": m.segment,
                    "os_family": m.os.family,
                    "image_id": str(img) if img is not None else None,
                    "vm_size": size,
                    "min_vcpu": m.resources.min_vcpu,
                    "min_ram_gb": m.resources.min_ram_gb,
                    "disk_gb": m.resources.disk_gb,
                }
            )
    return windows, linux


def wazuh_enabled(profile: DeploymentProfile) -> bool:
    """Wazuh has its own ``xdr`` slot (coexists with Elastic/MDE); ``edr``/``siem`` are accepted too."""
    tel = profile.telemetry or {}
    return any(
        isinstance(tel.get(k), dict) and tel[k].get("provider") == "wazuh" and tel[k].get("enabled", True)
        for k in ("xdr", "edr", "siem")
    )


def _zeek_enabled(profile: DeploymentProfile) -> bool:
    tel = profile.telemetry or {}
    net = tel.get("network") if isinstance(tel.get("network"), dict) else {}
    return net.get("provider") == "zeek" and bool(net.get("enabled", True))


def _suricata_enabled(profile: DeploymentProfile) -> bool:
    tel = profile.telemetry or {}
    return any(
        isinstance(tel.get(k), dict) and tel[k].get("provider") == "suricata" and bool(tel[k].get("enabled", True))
        for k in ("ids", "network")
    )


def _build_tfvars(
    parsed: ParsedSpec, profile: DeploymentProfile, windows: list[dict[str, Any]], linux: list[dict[str, Any]]
) -> dict[str, Any]:
    zeek = _zeek_enabled(profile)
    suricata = _suricata_enabled(profile)
    nsm_enabled = zeek or suricata
    common: dict[str, Any] = {
        "lab_name": parsed.spec.metadata.id,
        "supernet": parsed.spec.network.supernet,
        "management_cidr": parsed.management_cidr,
        "jumpbox_private_ip": parsed.bastion_ip,
        "domains": _segment_map(parsed, include_vlan=(profile.provider == "proxmox")),
        "machines": windows,
        "linux_machines": linux,
        "routing_rules": [r.model_dump() for r in parsed.spec.network.routing_rules],
        "admin_username": WINDOWS_ADMIN_USERNAME,
        "jumpbox_username": WINDOWS_ADMIN_USERNAME,
        "wireguard_port": 51820,
        "wireguard_allowed_cidrs": ["0.0.0.0/0"],
        "endpoint_probes": ENDPOINT_PROBES,
        "enable_zeek": zeek,
        "enable_suricata": suricata,
    }
    if profile.provider == "aws":
        cron, tz = parse_auto_shutdown_cron(profile.auto_shutdown)
        return {
            **common,
            "region": profile.region,
            "auto_shutdown_cron": cron,
            "auto_shutdown_timezone": tz,
            "bastion_ssh_allowed_cidrs": [],
            "bastion_instance_type": profile.bastion_size or ("t3.medium" if nsm_enabled else "t3.micro"),
            "jumpbox_username": "ubuntu",
        }
    if profile.provider == "gcp":
        cron, tz = parse_auto_shutdown_unix_cron(profile.auto_shutdown)
        return {
            **common,
            "region": profile.region,
            "auto_shutdown_cron": cron,
            "auto_shutdown_timezone": tz,
            "bastion_ssh_allowed_cidrs": [],
            "bastion_machine_type": profile.bastion_size or ("e2-medium" if nsm_enabled else "e2-micro"),
        }
    if profile.provider == "azure":
        t, tz = parse_auto_shutdown(profile.auto_shutdown)
        return {
            **common,
            "location": profile.region,
            "auto_shutdown_time": t,
            "auto_shutdown_timezone": tz,
            "bastion_ssh_allowed_cidrs": [],
            "bastion_size": profile.bastion_size or ("Standard_B2s" if nsm_enabled else "Standard_B1s"),
        }
    return common


def render_lifecycle_scripts(
    parsed: ParsedSpec, profile: DeploymentProfile, out_dir: Path, *, spec_path: Path | None = None
) -> list[Path]:
    provider = profile.provider
    roles = sorted({m.role for m in parsed.spec.machines})
    domains_ctx = {
        seg.id: {
            "vlan_id": seg.vlan_id or (100 + idx),
            "gateway_ip": str(ipaddress.ip_network(seg.cidr, strict=False).network_address + 254),
            "subnet": seg.cidr,
        }
        for idx, seg in enumerate(parsed.spec.network.segments)
    }

    tel = profile.telemetry or {}
    telemetry_elastic = any(
        isinstance(tel.get(k), dict) and tel[k].get("provider") == "elastic" and tel[k].get("enabled", True)
        for k in ("edr", "siem")
    )
    swg = tel.get("swg") if isinstance(tel.get("swg"), dict) else {}
    edr_tel = tel.get("edr") if isinstance(tel.get("edr"), dict) else {}
    bas = profile.bas or {}
    caldera = bas.get("caldera") if isinstance(bas.get("caldera"), dict) else None

    first_domain = (
        parsed.spec.active_directory.domains[0].fqdn
        if parsed.spec.active_directory and parsed.spec.active_directory.domains
        else "WORKGROUP"
    )
    default_spec_rel = f"generated/{parsed.spec.metadata.id}/spec.yml"
    spec_rel = (
        str(spec_path.relative_to(REPO_ROOT))
        if spec_path and spec_path.is_relative_to(REPO_ROOT)
        else (str(spec_path) if spec_path else default_spec_rel)
    )

    context = {
        "lab_name": parsed.spec.metadata.id,
        "provider": provider,
        "region": profile.region,
        "supernet": parsed.spec.network.supernet,
        "domain": first_domain,
        "wireguard_port": 51820,
        "roles_json": json.dumps(roles),
        "spec_rel": spec_rel,
        "domains_json": json.dumps(domains_ctx),
        "auto_shutdown": profile.auto_shutdown,
        "telemetry_elastic": telemetry_elastic,
        "telemetry_warp": swg.get("provider") == "cloudflare" and swg.get("enabled", True),
        "telemetry_mde": edr_tel.get("provider") == "microsoft-defender" and edr_tel.get("enabled", True),
        "telemetry_wazuh": wazuh_enabled(profile),
        "telemetry_zeek": _zeek_enabled(profile),
        "telemetry_suricata": _suricata_enabled(profile),
        "bas_caldera": caldera is not None and caldera.get("enabled", True),
    }

    suffix = {"proxmox": "-proxmox", "aws": "-aws", "gcp": "-gcp"}.get(provider, "")
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR)), keep_trailing_newline=True)
    written: list[Path] = []
    for name in ("deploy.sh", "start.sh", "stop.sh", "reset.sh", "rollback.sh", "restart.sh", "tunnel.sh", "teardown.sh"):
        stem = name[:-3]
        tpl_name = f"{stem}{suffix}.sh.j2"
        if not (TEMPLATES_DIR / tpl_name).exists():
            tpl_name = f"{stem}.sh.j2"
        if not (TEMPLATES_DIR / tpl_name).exists():
            continue
        path = out_dir / name
        path.write_text(env.get_template(tpl_name).render(**context), encoding="utf-8")
        path.chmod(0o755)
        written.append(path)
    return written


def generate_infrastructure(
    parsed: ParsedSpec,
    profile: DeploymentProfile,
    out_dir: Path,
    *,
    secrets: dict[str, Any] | None = None,
    spec_path: Path | None = None,
) -> Path:
    """Render provider-specific Terraform artifacts + lifecycle scripts."""
    if profile.provider not in SUPPORTED_PROVIDERS:
        raise ValueError(f"unsupported provider {profile.provider!r}; available: {', '.join(SUPPORTED_PROVIDERS)}")
    sec = secrets or derive_secrets(parsed.spec)
    src = TEMPLATES_DIR / "terraform" / profile.provider
    dst = out_dir / "terraform" / profile.provider
    recopy_terraform_tree(src, dst)

    windows, linux = _machine_payloads(parsed, profile)
    (dst / "terraform.tfvars.json").write_text(
        json.dumps(_build_tfvars(parsed, profile, windows, linux), indent=2) + "\n", encoding="utf-8"
    )
    (dst / "secrets.auto.tfvars.json").write_text(
        json.dumps(
            {
                "admin_password": sec["admin_password"],
                "ansible_password": sec["ansible_password"],
                "linux_ssh_password": sec["linux_ssh_password"],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    _render_backend_hcl(profile.provider, parsed.spec.metadata.id, dst)
    (out_dir / "deployment-profile.json").write_text(profile.model_dump_json(indent=2) + "\n", encoding="utf-8")
    render_lifecycle_scripts(parsed, profile, out_dir, spec_path=spec_path)
    return dst
