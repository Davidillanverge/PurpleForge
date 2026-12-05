"""PurpleForge v2 core: paths, shared constants, SpecError, and pure helpers.

Leaf of the dependency graph — imports nothing else in ``forge``, so any
module in ``scripts/forge/`` can safely import from here.
"""

from __future__ import annotations

import copy
import hashlib
import json
import random
import secrets
import string
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCHEMA_V2_PATH = REPO_ROOT / "specs" / "schema" / "lab-spec-v2.schema.json"
PROFILES_DIR = REPO_ROOT / "profiles"
PRIMITIVES_DIR = REPO_ROOT / "catalog" / "primitives"
THEMES_DIR = REPO_ROOT / "catalog" / "themes"
CATALOG_SCHEMA_DIR = REPO_ROOT / "catalog" / "schema"
THEME_SCHEMA_PATH = CATALOG_SCHEMA_DIR / "theme.schema.json"
DEFENSE_PROFILES_DIR = REPO_ROOT / "catalog" / "defense" / "profiles"
HARDENING_DIR = REPO_ROOT / "catalog" / "defense" / "hardening"
EDR_DIR = REPO_ROOT / "catalog" / "defense" / "edr"
CONTROL_CIS_RULES_PATH = HARDENING_DIR / "control-cis-rules.yml"
GENERATED_DIR = REPO_ROOT / "generated"
TEMPLATES_DIR = REPO_ROOT / "templates"

# Single source of truth for the automation accounts every generated VM gets.
WINDOWS_ADMIN_USERNAME = "purpleforge"
WINRM_AUTOMATION_USERNAME = "ansible"

# WinRM-over-HTTPS port Ansible drives every Windows host on.
WINRM_PORT = 5986
SSH_PORT = 22

# Connectivity probes per node role: single source of truth for which
# protocol/port proves a node is reachable. Published by Terraform as
# ``lab_endpoints`` and consumed by deploy/start/reset scripts.
ENDPOINT_PROBES: dict[str, list[dict[str, Any]]] = {
    "bastion": [{"proto": "ssh", "port": SSH_PORT, "required": True}],
    "domain-controller": [
        {"proto": "winrm-https", "port": WINRM_PORT, "required": True},
        {"proto": "ldap", "port": 389, "required": False},
        {"proto": "kerberos", "port": 88, "required": False},
        {"proto": "smb", "port": 445, "required": False},
        {"proto": "wmi-rpc", "port": 135, "required": False},
    ],
    "member-server": [
        {"proto": "winrm-https", "port": WINRM_PORT, "required": True},
        {"proto": "smb", "port": 445, "required": False},
        {"proto": "wmi-rpc", "port": 135, "required": False},
    ],
    "workstation": [
        {"proto": "winrm-https", "port": WINRM_PORT, "required": True},
        {"proto": "smb", "port": 445, "required": False},
        {"proto": "wmi-rpc", "port": 135, "required": False},
    ],
    "standalone": [
        {"proto": "winrm-https", "port": WINRM_PORT, "required": True},
        {"proto": "smb", "port": 445, "required": False},
        {"proto": "wmi-rpc", "port": 135, "required": False},
    ],
    # Linux roles (SSH over WireGuard tunnel)
    "linux": [{"proto": "ssh", "port": SSH_PORT, "required": True}],
    "app-server": [{"proto": "ssh", "port": SSH_PORT, "required": True}],
    "database-server": [{"proto": "ssh", "port": SSH_PORT, "required": True}],
    "pivot": [{"proto": "ssh", "port": SSH_PORT, "required": True}],
}

# azurerm_dev_test_global_vm_shutdown_schedule.timezone only accepts legacy
# Windows timezone IDs, not IANA names.
IANA_TO_WINDOWS_TIMEZONE: dict[str, str] = {
    "Europe/Madrid": "Romance Standard Time",
    "Europe/Paris": "Romance Standard Time",
    "Europe/Brussels": "Romance Standard Time",
    "Europe/Copenhagen": "Romance Standard Time",
    "Europe/Berlin": "W. Europe Standard Time",
    "Europe/Amsterdam": "W. Europe Standard Time",
    "Europe/Rome": "W. Europe Standard Time",
    "Europe/Vienna": "W. Europe Standard Time",
    "Europe/London": "GMT Standard Time",
    "Europe/Dublin": "GMT Standard Time",
    "Europe/Lisbon": "GMT Standard Time",
    "Europe/Warsaw": "Central European Standard Time",
    "Europe/Athens": "GTB Standard Time",
    "Europe/Helsinki": "FLE Standard Time",
    "Europe/Bucharest": "GTB Standard Time",
    "Europe/Moscow": "Russian Standard Time",
    "America/New_York": "Eastern Standard Time",
    "America/Chicago": "Central Standard Time",
    "America/Denver": "Mountain Standard Time",
    "America/Los_Angeles": "Pacific Standard Time",
    "America/Sao_Paulo": "E. South America Standard Time",
    "Asia/Tokyo": "Tokyo Standard Time",
    "Asia/Shanghai": "China Standard Time",
    "Asia/Kolkata": "India Standard Time",
    "Asia/Singapore": "Singapore Standard Time",
    "Australia/Sydney": "AUS Eastern Standard Time",
    "UTC": "UTC",
}


class SpecError(Exception):
    """Raised for validation/semantic/reconciliation failures that should stop generation."""


def load_yaml(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return data if isinstance(data, dict) else {}


def load_v2_schema() -> dict[str, Any]:
    with SCHEMA_V2_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """``override`` wins; lists in ``override`` fully replace lists in ``base``."""
    result = copy.deepcopy(base)
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def yaml_scalar(value: Any) -> str:
    """Render a Python scalar as a YAML-safe literal."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return json.dumps(str(value))


def stable_octet(name: str) -> int:
    """Deterministic 10..209 second-octet derived from lab id."""
    digest = hashlib.sha256(name.encode("utf-8")).digest()
    return 10 + (digest[0] % 200)


def parse_auto_shutdown(value: str) -> tuple[str, str]:
    """``"20:00 Europe/Madrid"`` -> ``("2000", "Romance Standard Time")`` for Azure."""
    time_part, tz_part = value.split(" ", 1)
    try:
        windows_tz = IANA_TO_WINDOWS_TIMEZONE[tz_part]
    except KeyError:
        raise SpecError(
            f"auto_shutdown: IANA timezone '{tz_part}' has no known Windows "
            "timezone equivalent — add it to IANA_TO_WINDOWS_TIMEZONE in scripts/forge/core.py."
        ) from None
    return time_part.replace(":", ""), windows_tz


def parse_auto_shutdown_cron(value: str) -> tuple[str, str]:
    """``"20:00 Europe/Madrid"`` -> ``("cron(0 20 * * ? *)", "Europe/Madrid")`` for AWS."""
    time_part, tz_part = value.split(" ", 1)
    hh, mm = time_part.split(":")
    return f"cron({int(mm)} {int(hh)} * * ? *)", tz_part


def generate_password(length: int = 20, rng: random.Random | None = None) -> str:
    """Password meeting Windows complexity rules without cmd.exe-hostile characters."""
    choice = rng.choice if rng is not None else secrets.choice
    symbols = "!@#*-_=+"
    alphabet = string.ascii_letters + string.digits + symbols
    while True:
        pw = "".join(choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in pw)
            and any(c.isupper() for c in pw)
            and any(c.isdigit() for c in pw)
            and any(c in symbols for c in pw)
        ):
            return pw
