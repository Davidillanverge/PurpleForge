"""Infrastructure Generator (LabSpec v2 + DeploymentProfile -> Terraform + lifecycle scripts).

Clean provider abstraction (``ProviderBackend``) for AWS, Azure, and Proxmox
supporting both Windows (WinRM) and Linux (SSH) VMs behind the mandatory
WireGuard bastion (invariant #1). Zero legacy v1 dependencies.
"""

from __future__ import annotations

import ipaddress
import json
import random
import shutil
import tempfile
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

import jinja2

from forge.core import (
    ENDPOINT_PROBES,
    REPO_ROOT,
    TEMPLATES_DIR,
    WINDOWS_ADMIN_USERNAME,
    generate_password,
    parse_auto_shutdown,
    parse_auto_shutdown_cron,
)
from forge.spec.models import DeploymentProfile, LabSpecV2, ParsedSpec

ROCKYOU_CRACKABLE = (
    "Password1", "Welcome1", "Liverpool1", "Football1", "Princess1", "Baseball1",
    "Charlie1", "Michael1", "Letmein1", "Superman1", "Chocolate1", "Snowball1",
    "Butterfly1", "Sunshine1", "Cheese123", "Dragon123", "Monkey123", "Qwerty123",
    "Summer2008", "September1", "Thunder1", "Phoenix123", "Maverick1", "Tigger123",
)

# Deploy-time files under terraform/<provider>/ that MUST survive a regenerate
# so remote state pointers, SSH keys, and sizing overlays are never orphaned.
_DEPLOY_RESOLVED_TF_PATHS = (
    "backend.hcl",
    "sizes.auto.tfvars.json",
    "region.auto.tfvars.json",
    "host.auto.tfvars.json",
    "ssh_keys",
    ".terraform",
    ".terraform.lock.hcl",
)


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
    shutil.copytree(src, dst)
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


def render_azure_backend_config(lab_id: str, dst: Path) -> None:
    """Write placeholder ``backend.hcl`` for Azure remote state if not already resolved."""
    backend = dst / "backend.hcl"
    if backend.exists():
        return
    content = (
        'resource_group_name  = "purpleforge-tfstate-rg"\n'
        'storage_account_name = "purpleforgetfstate"  # placeholder — override after bootstrap\n'
        'container_name       = "tfstate"\n'
        f'key                  = "{lab_id}.tfstate"\n'
    )
    backend.write_text(content, encoding="utf-8")


def render_aws_backend_config(lab_id: str, dst: Path) -> None:
    """Write placeholder ``backend.hcl`` for AWS S3+DynamoDB remote state if not already resolved."""
    backend = dst / "backend.hcl"
    if backend.exists():
        return
    content = (
        'bucket         = "purpleforge-tfstate"  # placeholder — S3 bucket names are global, override after bootstrap\n'
        f'key            = "{lab_id}.tfstate"\n'
        'region         = "us-east-1"\n'
        'dynamodb_table = "purpleforge-tfstate-lock"\n'
        'encrypt        = true\n'
    )
    backend.write_text(content, encoding="utf-8")


def derive_v2_secrets(spec: LabSpecV2) -> dict[str, Any]:
    """Deterministically derive ALL lab secrets from ``spec.metadata.seed`` (invariant #5)."""
    rng = random.Random(spec.metadata.seed + 5000)
    admin_password = generate_password(rng=rng)
    ansible_password = generate_password(rng=rng)
    linux_ssh_password = generate_password(rng=rng)

    crack_rng = random.Random(spec.metadata.seed + 6000)
    crack_pool = list(ROCKYOU_CRACKABLE)
    crack_rng.shuffle(crack_pool)
    crack_idx = 0

    def next_password(policy: str, explicit: str | None) -> str:
        nonlocal crack_idx
        if policy == "explicit" and explicit:
            return explicit
        if policy == "crackable_wordlist":
            pw = crack_pool[crack_idx % len(crack_pool)]
            crack_idx += 1
            return pw
        return generate_password(rng=rng)

    ad_users: dict[str, str] = {}
    if spec.active_directory is not None:
        for u in spec.active_directory.principals.users:
            ad_users[f"{u.domain}\\{u.username}"] = next_password(u.password_policy, u.explicit_password)
            ad_users[u.username] = ad_users[f"{u.domain}\\{u.username}"]

    local_users: dict[str, dict[str, str]] = {}
    for m in spec.machines:
        if m.local_users:
            local_users[m.id] = {
                u.username: next_password(u.password_policy, u.explicit_password) for u in m.local_users
            }

    flags: dict[str, str] = {}
    flag_rng = random.Random(spec.metadata.seed + 7000)
    for ch in spec.attack_chains:
        for fl in ch.flags:
            token = f"{flag_rng.getrandbits(64):016x}"
            try:
                flags[fl.id] = fl.content_template.format(flag_id=fl.id, hash=token)
            except (KeyError, ValueError, IndexError):
                flags[fl.id] = fl.content_template.replace("{flag_id}", fl.id).replace("{hash}", token)

    return {
        "admin_password": admin_password,
        "ansible_password": ansible_password,
        "linux_ssh_password": linux_ssh_password,
        "ad_users": ad_users,
        "local_users": local_users,
        "flags": flags,
    }


def _machine_payloads(
    parsed: ParsedSpec, profile: DeploymentProfile, *, provider: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split machines into Windows and Linux payloads matching each provider's Terraform schema."""
    windows: list[dict[str, Any]] = []
    linux: list[dict[str, Any]] = []
    for m in parsed.spec.machines:
        img = profile.image_overrides.get(m.id) or profile.image_overrides.get(m.os.distro)
        size = profile.sizing_overrides.get(m.id) or profile.sizing_overrides.get(m.role)
        # Subnet key: always the machine's segment id (which _segment_map guarantees exists)
        subnet_key = m.segment
        if m.os.family == "windows":
            if provider == "aws":
                win_entry: dict[str, Any] = {
                    "name": m.id,
                    "domain": subnet_key,
                    "role": m.role,
                    "os": m.os.distro,
                    "ip": parsed.resolved_ips[m.id],
                    "image_id": img,
                }
            elif provider == "azure":
                win_entry = {
                    "name": m.id,
                    "domain": subnet_key,
                    "role": m.role,
                    "os": m.os.distro,
                    "ip": parsed.resolved_ips[m.id],
                    "image_id": img,
                    "vm_size": size,
                }
            else:  # proxmox
                tmpl_id = int(img) if (isinstance(img, (int, str)) and str(img).isdigit()) else None
                win_entry = {
                    "name": m.id,
                    "domain": subnet_key,
                    "role": m.role,
                    "os": m.os.distro,
                    "ip": parsed.resolved_ips[m.id],
                    "template_id": tmpl_id,
                }
            windows.append(win_entry)
        else:
            linux.append(
                {
                    "name": m.id,
                    "domain": subnet_key,
                    "segment": m.segment,
                    "role": m.role,
                    "os": m.os.distro,
                    "os_family": m.os.family,
                    "ip": parsed.resolved_ips[m.id],
                    "image_id": str(img) if img is not None else None,
                    "vm_size": size,
                    "min_vcpu": m.resources.min_vcpu,
                    "min_ram_gb": m.resources.min_ram_gb,
                    "disk_gb": m.resources.disk_gb,
                }
            )
    return windows, linux


def _segment_map(parsed: ParsedSpec, *, include_vlan: bool = False) -> dict[str, dict[str, Any]]:
    """Build segment subnet map consumed by Terraform network.tf (one subnet per segment)."""
    out: dict[str, dict[str, Any]] = {}
    for idx, seg in enumerate(parsed.spec.network.segments):
        entry: dict[str, Any] = {"subnet_cidr": seg.cidr}
        if include_vlan:
            net = ipaddress.ip_network(seg.cidr, strict=False)
            entry["vlan_id"] = seg.vlan_id or (100 + idx)
            entry["gateway_ip"] = str(net.network_address + 254)
        out[seg.id] = entry
    return out


def render_lifecycle_scripts(
    parsed: ParsedSpec,
    profile: DeploymentProfile,
    out_dir: Path,
    *,
    spec_path: Path | None = None,
) -> list[Path]:
    """Render deterministic lifecycle scripts (deploy/start/stop/reset/rollback/restart/teardown)."""
    provider = profile.provider
    roles = sorted({m.role for m in parsed.spec.machines})
    domains_ctx: dict[str, dict[str, Any]] = {}
    for idx, seg in enumerate(parsed.spec.network.segments):
        net = ipaddress.ip_network(seg.cidr, strict=False)
        domains_ctx[seg.id] = {
            "vlan_id": seg.vlan_id or (100 + idx),
            "gateway_ip": str(net.network_address + 254),
            "subnet": seg.cidr,
        }

    tel = profile.telemetry or {}
    telemetry_elastic = any(
        isinstance(tel.get(k), dict) and tel[k].get("provider") == "elastic" and tel[k].get("enabled", True)
        for k in ("edr", "siem")
    )
    swg = tel.get("swg") if isinstance(tel.get("swg"), dict) else {}
    telemetry_warp = swg.get("provider") == "cloudflare" and swg.get("enabled", True)
    edr_tel = tel.get("edr") if isinstance(tel.get("edr"), dict) else {}
    telemetry_mde = edr_tel.get("provider") == "microsoft-defender" and edr_tel.get("enabled", True)

    bas = profile.bas or {}
    caldera = bas.get("caldera") if isinstance(bas.get("caldera"), dict) else None
    bas_caldera = caldera is not None and caldera.get("enabled", True)

    first_domain = (
        parsed.spec.active_directory.domains[0].fqdn
        if parsed.spec.active_directory and parsed.spec.active_directory.domains
        else "WORKGROUP"
    )
    spec_rel = (
        str(spec_path.relative_to(REPO_ROOT))
        if spec_path and spec_path.is_relative_to(REPO_ROOT)
        else (str(spec_path) if spec_path else f"specs/{parsed.spec.metadata.id}.spec.yml")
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
        "telemetry_warp": telemetry_warp,
        "telemetry_mde": telemetry_mde,
        "bas_caldera": bas_caldera,
    }
    template_suffix = {"proxmox": "-proxmox", "aws": "-aws"}.get(provider, "")
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR)), keep_trailing_newline=True)

    written: list[Path] = []
    for name in ("deploy.sh", "start.sh", "stop.sh", "reset.sh", "rollback.sh", "restart.sh", "teardown.sh"):
        stem = name[: -len(".sh")]
        tpl_name = f"{stem}{template_suffix}.sh.j2"
        if not (TEMPLATES_DIR / tpl_name).exists():
            tpl_name = f"{stem}.sh.j2"
        if not (TEMPLATES_DIR / tpl_name).exists():
            continue
        template = env.get_template(tpl_name)
        path = out_dir / name
        path.write_text(template.render(**context), encoding="utf-8")
        path.chmod(0o755)
        written.append(path)
    return written


class ProviderBackend(ABC):
    name: str = ""

    def render(self, parsed: ParsedSpec, profile: DeploymentProfile, secrets: dict[str, Any], out_dir: Path) -> Path:
        src = TEMPLATES_DIR / "terraform" / self.name
        dst = out_dir / "terraform" / self.name
        recopy_terraform_tree(src, dst)

        windows, linux = _machine_payloads(parsed, profile, provider=self.name)
        tfvars = self._build_tfvars(parsed, profile, windows, linux)
        (dst / "terraform.tfvars.json").write_text(json.dumps(tfvars, indent=2) + "\n", encoding="utf-8")
        (dst / "secrets.auto.tfvars.json").write_text(
            json.dumps(
                {
                    "admin_password": secrets["admin_password"],
                    "ansible_password": secrets["ansible_password"],
                    "linux_ssh_password": secrets["linux_ssh_password"],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        self._render_backend(parsed.spec.metadata.id, dst)
        return dst

    @abstractmethod
    def _build_tfvars(
        self,
        parsed: ParsedSpec,
        profile: DeploymentProfile,
        windows: list[dict[str, Any]],
        linux: list[dict[str, Any]],
    ) -> dict[str, Any]: ...

    def _render_backend(self, lab_id: str, dst: Path) -> None:
        return None


class AwsBackend(ProviderBackend):
    name = "aws"

    def _build_tfvars(
        self,
        parsed: ParsedSpec,
        profile: DeploymentProfile,
        windows: list[dict[str, Any]],
        linux: list[dict[str, Any]],
    ) -> dict[str, Any]:
        cron, tz = parse_auto_shutdown_cron(profile.auto_shutdown)
        return {
            "lab_name": parsed.spec.metadata.id,
            "region": profile.region,
            "auto_shutdown_cron": cron,
            "auto_shutdown_timezone": tz,
            "supernet": parsed.spec.network.supernet,
            "management_cidr": parsed.management_cidr,
            "jumpbox_private_ip": parsed.bastion_ip,
            "domains": _segment_map(parsed),
            "machines": windows,
            "linux_machines": linux,
            "routing_rules": [r.model_dump() for r in parsed.spec.network.routing_rules],
            "admin_username": WINDOWS_ADMIN_USERNAME,
            "jumpbox_username": WINDOWS_ADMIN_USERNAME,
            "wireguard_port": 51820,
            "wireguard_allowed_cidrs": ["0.0.0.0/0"],
            "endpoint_probes": ENDPOINT_PROBES,
            "bastion_ssh_allowed_cidrs": [],
        }

    def _render_backend(self, lab_id: str, dst: Path) -> None:
        render_aws_backend_config(lab_id, dst)


class AzureBackend(ProviderBackend):
    name = "azure"

    def _build_tfvars(
        self,
        parsed: ParsedSpec,
        profile: DeploymentProfile,
        windows: list[dict[str, Any]],
        linux: list[dict[str, Any]],
    ) -> dict[str, Any]:
        t, tz = parse_auto_shutdown(profile.auto_shutdown)
        return {
            "lab_name": parsed.spec.metadata.id,
            "location": profile.region,
            "auto_shutdown_time": t,
            "auto_shutdown_timezone": tz,
            "supernet": parsed.spec.network.supernet,
            "management_cidr": parsed.management_cidr,
            "jumpbox_private_ip": parsed.bastion_ip,
            "domains": _segment_map(parsed),
            "machines": windows,
            "linux_machines": linux,
            "routing_rules": [r.model_dump() for r in parsed.spec.network.routing_rules],
            "admin_username": WINDOWS_ADMIN_USERNAME,
            "jumpbox_username": WINDOWS_ADMIN_USERNAME,
            "wireguard_port": 51820,
            "wireguard_allowed_cidrs": ["0.0.0.0/0"],
            "endpoint_probes": ENDPOINT_PROBES,
            "bastion_ssh_allowed_cidrs": [],
            "bastion_size": profile.bastion_size or "Standard_B1s",
        }

    def _render_backend(self, lab_id: str, dst: Path) -> None:
        render_azure_backend_config(lab_id, dst)


class ProxmoxBackend(ProviderBackend):
    name = "proxmox"

    def _build_tfvars(
        self,
        parsed: ParsedSpec,
        profile: DeploymentProfile,
        windows: list[dict[str, Any]],
        linux: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return {
            "lab_name": parsed.spec.metadata.id,
            "supernet": parsed.spec.network.supernet,
            "management_cidr": parsed.management_cidr,
            "jumpbox_private_ip": parsed.bastion_ip,
            "domains": _segment_map(parsed, include_vlan=True),
            "machines": windows,
            "linux_machines": linux,
            "routing_rules": [r.model_dump() for r in parsed.spec.network.routing_rules],
            "admin_username": WINDOWS_ADMIN_USERNAME,
            "jumpbox_username": WINDOWS_ADMIN_USERNAME,
            "wireguard_port": 51820,
            "wireguard_allowed_cidrs": ["0.0.0.0/0"],
            "endpoint_probes": ENDPOINT_PROBES,
        }


BACKENDS: dict[str, ProviderBackend] = {
    "aws": AwsBackend(),
    "azure": AzureBackend(),
    "proxmox": ProxmoxBackend(),
}


def generate_infrastructure(
    parsed: ParsedSpec,
    profile: DeploymentProfile,
    out_dir: Path,
    *,
    secrets: dict[str, Any] | None = None,
    spec_path: Path | None = None,
) -> Path:
    """Render provider-specific Terraform artifacts + lifecycle scripts for a parsed LabSpec v2."""
    backend = BACKENDS.get(profile.provider)
    if backend is None:
        raise ValueError(f"unsupported provider {profile.provider!r}; available: {', '.join(sorted(BACKENDS))}")
    sec = secrets or derive_v2_secrets(parsed.spec)
    tf_dir = backend.render(parsed, profile, sec, out_dir)
    # Persist deployment profile so lifecycle/state commands know provider + region
    (out_dir / "deployment-profile.json").write_text(profile.model_dump_json(indent=2) + "\n", encoding="utf-8")
    render_lifecycle_scripts(parsed, profile, out_dir, spec_path=spec_path)
    return tf_dir
