"""Deterministic run outcomes — shared by CrewAI flows, CLI brains, ForgeJobs, and MCP.

The lab's next state is computed from what actually happened (persisted tool calls/results,
approvals, and v2 validation/state files on disk), never from an agent's self-report.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from db.states import LabState


class EventLike(Protocol):
    type: str
    data: dict[str, Any]


@dataclass
class Outcome:
    target: LabState
    reason: str
    error: str | None = None


def _calls_and_results(events: Sequence[EventLike]) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    calls = {str(e.data.get("id")): e.data for e in events if e.type == "tool_call"}
    results = {str(e.data.get("id")): e.data for e in events if e.type == "tool_result"}
    return calls, results


def forge_call_succeeded(events: Sequence[EventLike], subcommand: str) -> bool:
    """Did a `forge <subcommand>` call actually run and exit 0?"""
    calls, results = _calls_and_results(events)
    for cid, call in calls.items():
        if call.get("name") == "forge" and (call.get("arguments") or {}).get("subcommand") == subcommand:
            res = results.get(cid) or {}
            if (res.get("data") or {}).get("exit_code") == 0:
                return True
    return False


def approved_action_ran(events: Sequence[EventLike]) -> bool:
    """Did any human-approved (= potentially infra-touching) tool call execute?"""
    _, results = _calls_and_results(events)
    approved = {str(e.data.get("id")) for e in events if e.type == "approval_resolved" and e.data.get("approved")}
    return any(cid in results for cid in approved)


def deploy_outcome(events: Sequence[EventLike], error: str | None = None) -> Outcome:
    if forge_call_succeeded(events, "deploy"):
        return Outcome(LabState.DEPLOYED, "forge deploy exited 0 (clean snapshot taken by deploy.sh)")
    if approved_action_ran(events):
        why = error or "forge deploy did not succeed"
        return Outcome(LabState.FAILED, f"deploy failed after touching infrastructure: {why}", error=why)
    return Outcome(LabState.READY, "deploy never touched infrastructure (no approved action ran) — re-approve to retry")


def teardown_outcome(events: Sequence[EventLike], previous_state: LabState | None, error: str | None = None) -> Outcome:
    if forge_call_succeeded(events, "teardown"):
        return Outcome(LabState.DESTROYED, "forge teardown exited 0 (cost-zero verified)")
    if approved_action_ran(events):
        why = error or "forge teardown did not succeed"
        return Outcome(LabState.FAILED, f"teardown incomplete — resources may remain: {why}", error=why)
    if previous_state in (LabState.DEPLOYED, LabState.VALIDATED, LabState.STOPPED):
        return Outcome(previous_state, "teardown never touched infrastructure (no approved action ran)")
    return Outcome(LabState.FAILED, "teardown never ran — the lab still needs one", error="teardown not executed")


@dataclass
class ValidationSummary:
    """Summary parsed from a v2 ``validation-*.json`` report."""

    overall_status: str
    total: int
    passed: int
    pending: dict[str, list[str]]
    written_at: float

    @property
    def all_ok(self) -> bool:
        return self.overall_status == "passed"

    def describe(self) -> str:
        parts = [f"overall={self.overall_status}", f"passed {self.passed}/{self.total}"]
        for status, ids in self.pending.items():
            parts.append(f"{status}: {', '.join(ids)}")
        return " · ".join(parts)


def load_validation_summary(lab_dir: Path) -> ValidationSummary | None:
    """Read the newest v2 validation report (``validation-final.json``, ``validation-ad_hoc.json``, etc.)."""
    candidates = [
        p
        for p in (
            lab_dir / "validation-final.json",
            lab_dir / "validation-post_deploy.json",
            lab_dir / "validation-post_change.json",
            lab_dir / "validation-ad_hoc.json",
        )
        if p.is_file()
    ]
    if not candidates:
        return None
    path = max(candidates, key=lambda p: p.stat().st_mtime)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        mtime = path.stat().st_mtime
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or "overall_status" not in data:
        return None
    vulns = [v for v in data.get("vulnerabilities") or [] if isinstance(v, dict)]
    pending: dict[str, list[str]] = {}
    passed = 0
    for v in vulns:
        st = str(v.get("overall_status") or "unable_to_verify")
        if st == "passed":
            passed += 1
        else:
            pending.setdefault(st, []).append(str(v.get("vulnerability_id") or "?"))
    return ValidationSummary(
        overall_status=str(data["overall_status"]),
        total=len(vulns),
        passed=passed,
        pending=pending,
        written_at=mtime,
    )


def planned_vuln_count(lab_dir: Path) -> int | None:
    try:
        manifest = json.loads((lab_dir / "lab-manifest-v2.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return len(manifest.get("vulnerabilities") or [])


def validate_outcome(events: Sequence[EventLike], lab_dir: Path | None = None, since: float | None = None) -> Outcome:
    """VALIDATED requires a fresh v2 validation report with ``overall_status == 'passed'``."""
    ran = forge_call_succeeded(events, "validate")
    if lab_dir is None:
        if ran:
            return Outcome(LabState.VALIDATED, "forge validate exited 0")
        return Outcome(LabState.DEPLOYED, "validation did not complete — the lab is unchanged")
    summary = load_validation_summary(lab_dir)
    fresh = summary is not None and (since is None or summary.written_at >= since - 1)
    if not fresh:
        why = "forge validate did not complete" if not ran else "no validation report was written"
        return Outcome(LabState.DEPLOYED, f"{why} — the lab is unchanged", error=why)
    assert summary is not None
    if summary.all_ok:
        return Outcome(LabState.VALIDATED, f"3-level validation passed: {summary.describe()}")
    return Outcome(
        LabState.DEPLOYED,
        f"validation incomplete — {summary.describe()}",
        error=f"validación incompleta: {summary.describe()}",
    )


def stop_outcome(events: Sequence[EventLike]) -> Outcome:
    if forge_call_succeeded(events, "stop"):
        return Outcome(LabState.STOPPED, "forge stop exited 0 (VMs powered off, Terraform state untouched)")
    return Outcome(LabState.DEPLOYED, "forge stop did not succeed — VMs may still be running", error="stop failed")


def start_outcome(events: Sequence[EventLike]) -> Outcome:
    if forge_call_succeeded(events, "start"):
        return Outcome(LabState.DEPLOYED, "forge start exited 0 (VMs on, WireGuard tunnel up, connectivity OK)")
    return Outcome(LabState.STOPPED, "forge start did not succeed — some VMs may be running", error="start failed")
