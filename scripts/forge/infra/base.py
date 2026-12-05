"""Infrastructure Generator (LabSpec v2 + DeploymentProfile -> Terraform).

Clean provider abstraction (``ProviderBackend``) eliminating duplicated Terraform
rendering across AWS, Azure, and Proxmox while supporting BOTH Windows (WinRM)
and Linux (SSH) VMs behind the mandatory WireGuard bastion (invariant #1).
"""

from __future__ import annotations

import ipaddress
import json
import random
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from forge.core import ENDPOINT_PROBES, TEMPLATES_DIR, WINDOWS_ADMIN_USERNAME, generate_password
from forge.planning import parse_auto_shutdown
from forge.render import parse_auto_shutdown_cron, recopy_terraform_tree, render_aws_backend_config, render_backend_config
from forge.spec.models import DeploymentProfile, LabSpecV2, ParsedSpec

ROCKYOU_CRACKABLE = (
    "Password1", "Welcome1", "Liverpool1", "Football1", "Princess1", "Baseball1",
    "Charlie1", "Michael1", "Letmein1", "Superman1", "Chocolate1", "Snowball1",
    "Butterfly1", "Sunshine1", "Cheese123", "Dragon123", "Monkey123", "Qwerty123",
    "Summer2008", "September1", "Thunder1", "Phoenix123", "Maverick1", "Tigger123",
)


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
            flags[fl.id] = fl.content_template.format(flag_id=fl.id, hash=token)

    return {
        "admin_password": admin_password,
        "ansible_password": ansible_password,
        "linux_ssh_password": linux_ssh_password,
        "ad_users": ad_users,
        "local_users": local_users,
        "flags": flags,
    }


def _machine_payloads(parsed: ParsedSpec, profile: DeploymentProfile) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split machines into Windows and Linux lists with resolved IPs, sizing, and images."""
    windows: list[dict[str, Any]] = []
    linux: list[dict[str, Any]] = []
    for m in parsed.spec.machines:
        entry = {
            "name": m.id,
            "domain": m.domain or m.segment,
            "segment": m.segment,
            "role": m.role,
            "os": m.os.distro,
            "os_family": m.os.family,
            "ip": parsed.resolved_ips[m.id],
            "image_id": profile.image_overrides.get(m.id) or profile.image_overrides.get(m.os.distro),
            "vm_size": profile.sizing_overrides.get(m.id) or profile.sizing_overrides.get(m.role),
            "min_vcpu": m.resources.min_vcpu,
            "min_ram_gb": m.resources.min_ram_gb,
            "disk_gb": m.resources.disk_gb,
        }
        if m.os.family == "windows":
            windows.append(entry)
        else:
            linux.append(entry)
    return windows, linux


def _segment_map(parsed: ParsedSpec, *, include_vlan: bool = False) -> dict[str, dict[str, Any]]:
    """Build domain/segment subnet map consumed by Terraform network.tf."""
    out: dict[str, dict[str, Any]] = {}
    for idx, seg in enumerate(parsed.spec.network.segments):
        entry: dict[str, Any] = {"subnet_cidr": seg.cidr}
        if include_vlan:
            net = ipaddress.ip_network(seg.cidr, strict=False)
            entry["vlan_id"] = seg.vlan_id or (100 + idx)
            entry["gateway_ip"] = str(net.network_address + 254)
        out[seg.id] = entry
    # Also alias AD domains to the segment hosting their DCs (keeps existing network.tf compatible)
    if parsed.spec.active_directory is not None:
        seg_by_id = {s.id: s for s in parsed.spec.network.segments}
        for d in parsed.spec.active_directory.domains:
            dc = next((m for m in parsed.spec.machines if m.role == "domain-controller" and m.domain == d.fqdn), None)
            if dc and dc.segment in seg_by_id and d.fqdn not in out:
                out[d.fqdn] = dict(out[dc.segment])
    return out


class ProviderBackend(ABC):
    name: str = ""

    def render(self, parsed: ParsedSpec, profile: DeploymentProfile, secrets: dict[str, Any], out_dir: Path) -> Path:
        src = TEMPLATES_DIR / "terraform" / self.name
        dst = out_dir / "terraform" / self.name
        recopy_terraform_tree(src, dst)

        windows, linux = _machine_payloads(parsed, profile)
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
        render_backend_config(lab_id, dst)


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
) -> Path:
    """Render provider-specific Terraform artifacts for a parsed LabSpec v2."""
    backend = BACKENDS.get(profile.provider)
    if backend is None:
        raise ValueError(f"unsupported provider {profile.provider!r}; available: {', '.join(sorted(BACKENDS))}")
    sec = secrets or derive_v2_secrets(parsed.spec)
    return backend.render(parsed, profile, sec, out_dir)
