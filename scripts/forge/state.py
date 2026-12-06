"""Actual State Discovery & Desired-vs-Actual Drift Reconciliation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import (
    ActualStateSnapshot,
    DiscoveredMachine,
    DriftItem,
    DriftReport,
    ParsedSpec,
    ValidationReport,
)

ACTUAL_STATE_FILENAME = "actual-state.json"


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _extract_tf_map(tf_out: dict[str, Any], key: str) -> dict[str, Any]:
    val = tf_out.get(key)
    if isinstance(val, dict) and "value" in val and isinstance(val["value"], dict):
        return val["value"]
    return val if isinstance(val, dict) else {}


def load_actual_state(lab_dir: Path) -> ActualStateSnapshot | None:
    raw = _read_json(lab_dir / ACTUAL_STATE_FILENAME)
    return ActualStateSnapshot.model_validate(raw) if raw is not None else None


def save_actual_state(lab_dir: Path, snapshot: ActualStateSnapshot) -> Path:
    lab_dir.mkdir(parents=True, exist_ok=True)
    out = lab_dir / ACTUAL_STATE_FILENAME
    out.write_text(snapshot.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return out


def discover_actual_state(
    lab_dir: Path,
    parsed: ParsedSpec,
    *,
    validation: ValidationReport | None = None,
    provider: str | None = None,
) -> ActualStateSnapshot:
    tf_out = _read_json(lab_dir / "terraform-outputs.json") or {}
    conn = _read_json(lab_dir / "connectivity.json") or {}
    profile_data = _read_json(lab_dir / "deployment-profile.json") or {}
    prev = load_actual_state(lab_dir)

    machines: dict[str, DiscoveredMachine] = {}
    for out_key in ("hosts", "windows_hosts", "linux_hosts"):
        for name, ip in _extract_tf_map(tf_out, out_key).items():
            dm = machines.setdefault(name, DiscoveredMachine(id=name, deployed=True))
            dm.ip = str(ip)
            dm.deployed = True

    if isinstance(conn.get("hosts"), dict):
        for name, info in conn["hosts"].items():
            dm = machines.setdefault(name, DiscoveredMachine(id=name, deployed=True))
            if isinstance(info, dict):
                if info.get("ip"):
                    dm.ip = str(info["ip"])
                if info.get("reachable") is True:
                    dm.reachable = True

    vuln_statuses: dict[str, Any] = {}
    stage_statuses: dict[str, Any] = {}
    cfg_statuses: dict[str, Any] = {}

    if validation is not None:
        for ev in validation.infrastructure:
            if not ev.target:
                continue
            dm = machines.setdefault(ev.target, DiscoveredMachine(id=ev.target))
            if ev.driver == "reachability":
                if ev.status == "passed":
                    dm.deployed = dm.reachable = True
                else:
                    dm.notes.append(f"reachability {ev.status}: {ev.summary}")
            elif ev.driver == "tcp_probe":
                port_part = ev.probe_id.rsplit("-", 1)[-1]
                if port_part.isdigit():
                    port = int(port_part)
                    if ev.status == "passed":
                        dm.deployed = dm.reachable = True
                        if port not in dm.open_ports:
                            dm.open_ports.append(port)
                    elif ev.status == "failed" and port not in dm.failed_ports:
                        dm.failed_ports.append(port)
        for ev in validation.configuration:
            cfg_statuses[ev.probe_id] = ev.status
        for vr in validation.vulnerabilities:
            vuln_statuses[vr.vulnerability_id] = vr.overall_status
        for st in validation.stages:
            stage_statuses[f"{st.chain_id}:{st.stage_id}"] = st.status

    deployed = bool(tf_out) or any(m.deployed or m.reachable for m in machines.values())
    bastion_ip = tf_out["bastion_public_ip"].get("value") if isinstance(tf_out.get("bastion_public_ip"), dict) else (tf_out.get("bastion_public_ip") if isinstance(tf_out.get("bastion_public_ip"), str) else None)
    resolved_provider = provider or profile_data.get("provider") or (prev.provider if prev else None)

    return ActualStateSnapshot(
        lab_id=parsed.spec.metadata.id,
        deployed=deployed,
        provider=resolved_provider,
        spec_hash_deployed=parsed.spec_hash if deployed else (prev.spec_hash_deployed if prev else None),
        bastion_ip=bastion_ip,
        terraform_outputs=tf_out,
        machines=machines,
        vulnerability_statuses=vuln_statuses,
        stage_statuses=stage_statuses,
        config_probe_statuses=cfg_statuses,
    )


def reconcile_states(
    parsed: ParsedSpec,
    actual: ActualStateSnapshot | None,
    *,
    validation: ValidationReport | None = None,
) -> DriftReport:
    spec = parsed.spec
    items: list[DriftItem] = []

    if actual is None or not actual.deployed:
        for m in spec.machines:
            items.append(DriftItem(category="infrastructure", resource=f"machine:{m.id}", expected=f"deployed at {parsed.resolved_ips[m.id]} ({m.os.distro})", actual="not deployed", severity="critical", suggested_scope="infra_change"))
        return DriftReport(
            lab_id=spec.metadata.id, desired_spec_hash=parsed.spec_hash,
            actual_captured_at=actual.captured_at if actual else None,
            deployed=False, in_sync=False, requires_infra_change=True, requires_hot_change=False,
            items=items, summary=f"lab not deployed ({len(items)} machines pending initial deployment)",
        )

    desired_ids = {m.id for m in spec.machines}
    for m in spec.machines:
        want_ip = parsed.resolved_ips[m.id]
        dm = actual.machines.get(m.id)
        if dm is None or not dm.deployed:
            items.append(DriftItem(category="infrastructure", resource=f"machine:{m.id}", expected=f"deployed at {want_ip}", actual="missing", severity="critical", suggested_scope="infra_change"))
            continue
        if dm.ip and dm.ip != want_ip:
            items.append(DriftItem(category="infrastructure", resource=f"machine:{m.id}:ip", expected=want_ip, actual=dm.ip, severity="high", suggested_scope="infra_change"))
        if not dm.reachable:
            items.append(DriftItem(category="infrastructure", resource=f"machine:{m.id}:reachability", expected="reachable over WireGuard", actual="unreachable", severity="critical", suggested_scope="infra_change"))
        for port in dm.failed_ports:
            items.append(DriftItem(category="configuration", resource=f"service:{m.id}:port:{port}", expected=f"listening on tcp/{port}", actual="closed/unreachable", severity="high", suggested_scope="hot_change"))

    for extra_id in sorted(set(actual.machines.keys()) - desired_ids):
        items.append(DriftItem(category="infrastructure", resource=f"machine:{extra_id}", expected="absent", actual="still deployed (unexpected resource)", severity="medium", suggested_scope="infra_change"))

    cfg_statuses = dict(actual.config_probe_statuses)
    if validation is not None:
        for ev in validation.configuration:
            cfg_statuses[ev.probe_id] = ev.status
    for pid, status in sorted(cfg_statuses.items()):
        if status in ("failed", "partially_satisfied"):
            items.append(DriftItem(category="configuration", resource=f"config_probe:{pid}", expected="passed", actual=status, severity="high", suggested_scope="hot_change"))

    vuln_statuses = dict(actual.vulnerability_statuses)
    stage_statuses = dict(actual.stage_statuses)
    if validation is not None:
        for vr in validation.vulnerabilities:
            vuln_statuses[vr.vulnerability_id] = vr.overall_status
        for st in validation.stages:
            stage_statuses[f"{st.chain_id}:{st.stage_id}"] = st.status

    for v in spec.vulnerabilities:
        st = vuln_statuses.get(v.id)
        if st in ("failed", "partially_satisfied"):
            items.append(DriftItem(category="scenario", resource=f"vulnerability:{v.id}", expected="passed (present and exploitable)", actual=st, severity="critical" if v.severity == "critical" else "high", suggested_scope=v.change_scope))
        elif st is None and actual.spec_hash_deployed != parsed.spec_hash:
            items.append(DriftItem(category="scenario", resource=f"vulnerability:{v.id}", expected="applied and verified", actual="new or unverified in desired spec", severity="medium", suggested_scope=v.change_scope))

    for ch in spec.attack_chains:
        for st in ch.stages:
            key = f"{ch.id}:{st.id}"
            status = stage_statuses.get(key)
            if status in ("failed", "partially_satisfied"):
                items.append(DriftItem(category="scenario", resource=f"attack_stage:{key}", expected="passed", actual=status, severity="high", suggested_scope="hot_change"))

    req_infra = any(i.suggested_scope == "infra_change" for i in items)
    req_hot = any(i.suggested_scope == "hot_change" for i in items)
    in_sync = not items
    return DriftReport(
        lab_id=spec.metadata.id, desired_spec_hash=parsed.spec_hash, actual_captured_at=actual.captured_at,
        deployed=True, in_sync=in_sync, requires_infra_change=req_infra, requires_hot_change=req_hot,
        items=items,
        summary="desired and actual states are in sync" if in_sync else f"detected {len(items)} drift item(s) (infra_change={req_infra}, hot_change={req_hot})",
    )
