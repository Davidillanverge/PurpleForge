"""Deterministic secret & flag derivation from ``spec.metadata.seed``."""

from __future__ import annotations

import random
from typing import Any

from .core import generate_password
from .models import LabSpecV2

ROCKYOU_CRACKABLE = (
    "Password1", "Welcome1", "Liverpool1", "Football1", "Princess1", "Baseball1",
    "Charlie1", "Michael1", "Letmein1", "Superman1", "Chocolate1", "Snowball1",
    "Butterfly1", "Sunshine1", "Cheese123", "Dragon123", "Monkey123", "Qwerty123",
    "Summer2008", "September1", "Thunder1", "Phoenix123", "Maverick1", "Tigger123",
)


def derive_secrets(spec: LabSpecV2) -> dict[str, Any]:
    """Deterministically derive ALL lab secrets from ``spec.metadata.seed``."""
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
        if explicit and explicit.strip():
            return explicit.strip()
        if policy == "crackable_wordlist":
            pw = crack_pool[crack_idx % len(crack_pool)]
            crack_idx += 1
            return pw
        return generate_password(rng=rng)

    ad_users: dict[str, str] = {}
    if spec.active_directory is not None:
        for u in spec.active_directory.principals.users:
            pw = next_password(u.password_policy, u.explicit_password)
            ad_users[f"{u.domain}\\{u.username}"] = pw
            ad_users[u.username] = pw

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


derive_v2_secrets = derive_secrets
