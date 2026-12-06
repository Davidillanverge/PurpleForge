"""Defense profiles, CIS/STIG baseline mappings, and hardening <-> vulnerability reconciliation.

Replaces the 9 static YAML files previously under ``catalog/defense/`` with one
concise, typed Python module.
"""

from __future__ import annotations

import copy
from typing import Any

from .models import ConflictEntry, LabSpecV2, ReconciliationReport

_ENUM_OFF_VALUES: dict[str, str] = {
    "smb_signing": "disable",
    "ldap_signing": "disable",
}

PROFILE_DEFAULTS: dict[str, dict[str, Any]] = {
    "none": {},
    "realistic": {
        "laps": True,
        "lsa_protection": True,
        "smb_signing": "enable",
        "ldap_signing": "enable",
        "disable_llmnr_nbtns_mdns": True,
        "ntlmv2_only": False,
        "credential_guard": False,
    },
    "hardened": {
        "laps": True,
        "lsa_protection": True,
        "credential_guard": True,
        "smb_signing": "enforce",
        "ldap_signing": "enforce",
        "disable_llmnr_nbtns_mdns": True,
        "ntlmv2_only": True,
    },
}

# Baseline -> (role_by_os, tags_by_role) for vendor/ansible-lockdown roles.
BASELINE_ROLES: dict[str, dict[str, Any]] = {
    "cis-l1": {
        "role_by_os": {
            "windows-server-2019": "Windows-2019-CIS",
            "windows-server-2022": "Windows-2022-CIS",
            "windows-server-2025": "Windows-2025-CIS",
            "windows-10-22h2": "Windows-10-CIS",
            "windows-11-23h2": "Windows-11-CIS",
        },
        "tags_by_role": {
            "domain-controller": ["level1-domaincontroller"],
            "member-server": ["level1-memberserver"],
            "standalone": ["level1-memberserver"],
            "workstation": ["level1"],
        },
    },
    "cis-l2": {
        "role_by_os": {
            "windows-server-2019": "Windows-2019-CIS",
            "windows-server-2022": "Windows-2022-CIS",
            "windows-server-2025": "Windows-2025-CIS",
            "windows-10-22h2": "Windows-10-CIS",
            "windows-11-23h2": "Windows-11-CIS",
        },
        "tags_by_role": {
            "domain-controller": ["level1-domaincontroller", "level2-domaincontroller"],
            "member-server": ["level1-memberserver", "level2-memberserver"],
            "standalone": ["level1-memberserver", "level2-memberserver"],
            "workstation": ["level1", "level2"],
        },
    },
    "stig": {
        "role_by_os": {
            "windows-server-2019": "Windows-2019-STIG",
            "windows-server-2022": "Windows-2022-STIG",
            "windows-10-22h2": "Windows-10-STIG",
            "windows-11-23h2": "Windows-11-STIG",
        },
        "tags_by_role": {
            "domain-controller": ["cat1", "cat2"],
            "member-server": ["cat1", "cat2"],
            "standalone": ["cat1", "cat2"],
            "workstation": ["cat1", "cat2"],
        },
    },
}

# Maps excluded pf_controls keys to ansible-lockdown per-rule skip vars.
CONTROL_CIS_SKIP_RULES: dict[str, dict[str, tuple[str, list[str]]]] = {
    "smb_signing": {
        "windows-server-2019": ("l1", ["win19cis_rule_2_3_8_1", "win19cis_rule_2_3_9_2"]),
        "windows-server-2022": ("l1", ["win22cis_rule_2_3_8_1", "win22cis_rule_2_3_9_2"]),
        "windows-server-2025": ("l1", ["win25cis_rule_2_3_8_1", "win25cis_rule_2_3_9_2"]),
    },
    "ldap_signing": {
        "windows-server-2019": ("l1", ["win19cis_rule_2_3_5_5", "win19cis_rule_2_3_11_8"]),
        "windows-server-2022": ("l1", ["win22cis_rule_2_3_5_5", "win22cis_rule_2_3_11_8"]),
        "windows-server-2025": ("l1", ["win25cis_rule_2_3_5_5", "win25cis_rule_2_3_11_8"]),
    },
    "ntlmv2_only": {
        "windows-server-2019": ("l1", ["win19cis_rule_2_3_11_7"]),
        "windows-server-2022": ("l1", ["win22cis_rule_2_3_11_7"]),
        "windows-server-2025": ("l1", ["win25cis_rule_2_3_11_7"]),
    },
    "lsa_protection": {
        "windows-server-2019": ("l1", ["win19cis_rule_18_4_4"]),
        "windows-server-2022": ("l1", ["win22cis_rule_18_4_4"]),
        "windows-server-2025": ("l1", ["win25cis_rule_18_4_4"]),
    },
    "disable_llmnr_nbtns_mdns": {
        "windows-server-2019": ("l1", ["win19cis_rule_18_6_4_1"]),
        "windows-server-2022": ("l1", ["win22cis_rule_18_6_4_1"]),
        "windows-server-2025": ("l1", ["win25cis_rule_18_6_4_1"]),
    },
}


def resolve_cis_skip_vars(baseline: str, distro: str, excluded_controls: list[str]) -> list[str]:
    if baseline not in ("cis-l1", "cis-l2"):
        return []
    allowed_levels = {"l1"} if baseline == "cis-l1" else {"l1", "l2"}
    skip: list[str] = []
    for ctrl in excluded_controls:
        key = ctrl.removeprefix("hardening.controls.")
        row = (CONTROL_CIS_SKIP_RULES.get(key) or {}).get(distro)
        if row and row[0] in allowed_levels:
            for rule in row[1]:
                if rule not in skip:
                    skip.append(rule)
    return skip


def _control_is_active(controls: dict[str, Any], key: str, baseline: str) -> bool:
    if key.startswith("hardening.controls."):
        name = key.removeprefix("hardening.controls.")
        if name not in controls:
            return baseline in ("cis-l1", "cis-l2", "stig")
        val = controls[name]
        if isinstance(val, bool):
            return val
        if isinstance(val, str):
            return val.lower() not in ("disable", "disabled", "none", "off", "false")
        return bool(val)
    if key.startswith("hardening.baseline:"):
        return baseline == key.removeprefix("hardening.baseline:")
    return False


def reconcile_defense(spec: LabSpecV2) -> ReconciliationReport:
    """Resolve defense defaults and cross-check every vulnerability's ``neutralized_by``."""
    base_controls = copy.deepcopy(PROFILE_DEFAULTS.get(spec.defense.profile, {}))
    base_controls.update(spec.defense.hardening.controls)
    baseline = spec.defense.hardening.baseline
    on_conflict = spec.defense.on_conflict

    excluded: list[ConflictEntry] = []
    warnings: list[ConflictEntry] = []
    failures: list[ConflictEntry] = []

    for vuln in spec.vulnerabilities:
        for ref in vuln.neutralized_by:
            if not _control_is_active(base_controls, ref, baseline):
                continue
            if on_conflict == "fail":
                failures.append(
                    ConflictEntry(
                        vulnerability_id=vuln.id,
                        control=ref,
                        action="fail",
                        detail=f"hardening control '{ref}' neutralizes vulnerability '{vuln.id}' (on_conflict=fail)",
                    )
                )
            elif on_conflict == "exclude-control":
                if ref.startswith("hardening.controls."):
                    name = ref.removeprefix("hardening.controls.")
                    base_controls[name] = _ENUM_OFF_VALUES.get(name, False)
                excluded.append(
                    ConflictEntry(
                        vulnerability_id=vuln.id,
                        control=ref,
                        action="excluded",
                        detail=f"excluded control '{ref}' to preserve vulnerability '{vuln.id}'",
                    )
                )
            else:
                warnings.append(
                    ConflictEntry(
                        vulnerability_id=vuln.id,
                        control=ref,
                        action="warn",
                        detail=f"control '{ref}' may neutralize vulnerability '{vuln.id}'",
                    )
                )

    return ReconciliationReport(
        on_conflict=on_conflict,
        resolved_controls=base_controls,
        excluded_controls=excluded,
        warnings=warnings,
        failures=failures,
    )
