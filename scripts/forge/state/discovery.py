"""Actual State Discovery — combines Terraform outputs, live connectivity, and ValidationReport evidence.

Never assumes Terraform state alone represents the actual state of the laboratory.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from forge.spec.models import ParsedSpec
from forge.validation.models import ValidationReport

from .models import ActualStateSnapshot, DiscoveredMachine

ACTUAL_STATE_FILENAME = "actual-state.json"


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def load_actual_state(lab_dir: Path) -> ActualStateSnapshot | None:
    raw = _read_json(lab_dir / ACTUAL_STATE_FILENAME)
    if raw is None:
        return None
    return ActualStateSnapshot.model_validate(raw)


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
    """Build an ``ActualStateSnapshot`` from Terraform outputs + live connectivity + direct validation."""
    tf_out = _read_json(lab_dir / "terraform-outputs.json") or {}
    conn = _read_json(lab_dir / "connectivity.json") or {}
    prev = load_actual_state(lab_dir)

    machines: dict[str, DiscoveredMachine] = {}

    # 1. Infrastructure facts from terraform-outputs.json (e.g. hosts / endpoints)
    tf_hosts = tf_out.get("hosts", {}).get("value") if isinstance(tf_out.get("hosts"), dict) else tf_out.get("hosts")
    if isinstance(tf_hosts, dict):
        for name, ip in tf_hosts.items():
            machines[name] = DiscoveredMachine(id=name, ip=str(ip), deployed=True)

    # 2. Connectivity facts from deploy/start connectivity.json
    if isinstance(conn.get("hosts"), dict):
        for name, info in conn["hosts"].items():
            dm = machines.setdefault(name, DiscoveredMachine(id=name, deployed=True))
            if isinstance(info, dict):
                if info.get("ip"):
                    dm.ip = str(info["ip"])
                if info.get("reachable") is True:
                    dm.reachable = True

    # 3. Direct live validation evidence (infra + config + scenario)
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
                    dm.deployed = True
                    dm.reachable = True
                else:
                    dm.notes.append(f"reachability {ev.status}: {ev.summary}")
            elif ev.driver == "tcp_probe":
                port_part = ev.probe_id.rsplit("-", 1)[-1]
                if port_part.isdigit():
                    port = int(port_part)
                    if ev.status == "passed":
                        dm.deployed = True
                        dm.reachable = True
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
    bastion_ip = None
    if isinstance(tf_out.get("bastion_public_ip"), dict):
        bastion_ip = tf_out["bastion_public_ip"].get("value")
    elif isinstance(tf_out.get("bastion_public_ip"), str):
        bastion_ip = tf_out["bastion_public_ip"]

    return ActualStateSnapshot(
        lab_id=parsed.spec.metadata.id,
        deployed=deployed,
        provider=provider or (prev.provider if prev else None),
        spec_hash_deployed=parsed.spec_hash if deployed else (prev.spec_hash_deployed if prev else None),
        bastion_ip=bastion_ip,
        terraform_outputs=tf_out,
        machines=machines,
        vulnerability_statuses=vuln_statuses,
        stage_statuses=stage_statuses,
        config_probe_statuses=cfg_statuses,
    )
