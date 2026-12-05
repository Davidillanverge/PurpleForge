"""Generic hardening <-> vulnerability reconciliation for LabSpec v2.

Zero hardcoded vulnerability IDs: reconciliation compares each vulnerability's
declared ``neutralized_by`` entries against the resolved hardening controls and
baseline, applying ``defense.on_conflict`` (warn | exclude-control | fail).
"""

from __future__ import annotations

import copy
from typing import Any

from .models import ConflictEntry, LabSpecV2, ReconciliationReport

_ENUM_OFF_VALUES: dict[str, str] = {
    "smb_signing": "disable",
    "ldap_signing": "disable",
}

_PROFILE_DEFAULTS: dict[str, dict[str, Any]] = {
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
        target_bl = key.removeprefix("hardening.baseline:")
        return baseline == target_bl
    return False


def reconcile_defense(spec: LabSpecV2) -> ReconciliationReport:
    """Resolve defense defaults and cross-check every vulnerability's ``neutralized_by``."""
    base_controls = copy.deepcopy(_PROFILE_DEFAULTS.get(spec.defense.profile, {}))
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
                        detail=f"control '{ref}' may neutralize vulnerability '{vuln.id}' (on_conflict=warn)",
                    )
                )

    return ReconciliationReport(
        on_conflict=on_conflict,
        resolved_controls=base_controls,
        excluded_controls=excluded,
        warnings=warnings,
        failures=failures,
    )
