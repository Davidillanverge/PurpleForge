"""State Reconciler — deterministic diff between Desired State (LabSpecV2) and Actual State."""

from __future__ import annotations

from forge.spec.models import ParsedSpec
from forge.validation.models import ValidationReport

from .models import ActualStateSnapshot, DriftItem, DriftReport


def reconcile_states(
    parsed: ParsedSpec,
    actual: ActualStateSnapshot | None,
    *,
    validation: ValidationReport | None = None,
) -> DriftReport:
    """Compare Desired State (``parsed``) against Actual State (``actual`` + live ``validation``)."""
    spec = parsed.spec
    items: list[DriftItem] = []

    if actual is None or not actual.deployed:
        for m in spec.machines:
            items.append(
                DriftItem(
                    category="infrastructure",
                    resource=f"machine:{m.id}",
                    expected=f"deployed at {parsed.resolved_ips[m.id]} ({m.os.distro})",
                    actual="not deployed",
                    severity="critical",
                    suggested_scope="infra_change",
                )
            )
        return DriftReport(
            lab_id=spec.metadata.id,
            desired_spec_hash=parsed.spec_hash,
            actual_captured_at=actual.captured_at if actual else None,
            deployed=False,
            in_sync=False,
            requires_infra_change=True,
            requires_hot_change=False,
            items=items,
            summary=f"lab not deployed ({len(items)} machines pending initial deployment)",
        )

    desired_ids = {m.id for m in spec.machines}
    actual_ids = set(actual.machines.keys())

    # 1. Infrastructure drift: missing, extra, IP mismatch, unreachable, service ports down
    for m in spec.machines:
        want_ip = parsed.resolved_ips[m.id]
        dm = actual.machines.get(m.id)
        if dm is None or not dm.deployed:
            items.append(
                DriftItem(
                    category="infrastructure",
                    resource=f"machine:{m.id}",
                    expected=f"deployed at {want_ip}",
                    actual="missing",
                    severity="critical",
                    suggested_scope="infra_change",
                )
            )
            continue
        if dm.ip and dm.ip != want_ip:
            items.append(
                DriftItem(
                    category="infrastructure",
                    resource=f"machine:{m.id}:ip",
                    expected=want_ip,
                    actual=dm.ip,
                    severity="high",
                    suggested_scope="infra_change",
                )
            )
        if not dm.reachable:
            items.append(
                DriftItem(
                    category="infrastructure",
                    resource=f"machine:{m.id}:reachability",
                    expected="reachable over WireGuard",
                    actual="unreachable",
                    severity="critical",
                    suggested_scope="infra_change",
                )
            )
        for port in dm.failed_ports:
            items.append(
                DriftItem(
                    category="configuration",
                    resource=f"service:{m.id}:port:{port}",
                    expected=f"listening on tcp/{port}",
                    actual="closed/unreachable",
                    severity="high",
                    suggested_scope="hot_change",
                )
            )

    for extra_id in sorted(actual_ids - desired_ids):
        items.append(
            DriftItem(
                category="infrastructure",
                resource=f"machine:{extra_id}",
                expected="absent",
                actual="still deployed (unexpected resource)",
                severity="medium",
                suggested_scope="infra_change",
            )
        )

    # 2. Configuration drift from validation probes
    cfg_statuses = dict(actual.config_probe_statuses)
    if validation is not None:
        for ev in validation.configuration:
            cfg_statuses[ev.probe_id] = ev.status
    for pid, status in sorted(cfg_statuses.items()):
        if status in ("failed", "partially_satisfied"):
            items.append(
                DriftItem(
                    category="configuration",
                    resource=f"config_probe:{pid}",
                    expected="passed",
                    actual=status,
                    severity="high",
                    suggested_scope="hot_change",
                )
            )

    # 3. Scenario drift: vulnerabilities and attack chain stages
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
            items.append(
                DriftItem(
                    category="scenario",
                    resource=f"vulnerability:{v.id}",
                    expected="passed (present and exploitable)",
                    actual=st,
                    severity="critical" if v.severity == "critical" else "high",
                    suggested_scope=v.change_scope,
                )
            )
        elif st is None and actual.spec_hash_deployed != parsed.spec_hash:
            items.append(
                DriftItem(
                    category="scenario",
                    resource=f"vulnerability:{v.id}",
                    expected="applied and verified",
                    actual="new or unverified in desired spec",
                    severity="medium",
                    suggested_scope=v.change_scope,
                )
            )

    for ch in spec.attack_chains:
        for st in ch.stages:
            key = f"{ch.id}:{st.id}"
            status = stage_statuses.get(key)
            if status in ("failed", "partially_satisfied"):
                items.append(
                    DriftItem(
                        category="scenario",
                        resource=f"attack_stage:{key}",
                        expected="passed",
                        actual=status,
                        severity="high",
                        suggested_scope="hot_change",
                    )
                )

    req_infra = any(i.suggested_scope == "infra_change" for i in items)
    req_hot = any(i.suggested_scope == "hot_change" for i in items)
    in_sync = not items
    summary = (
        "desired and actual states are in sync"
        if in_sync
        else f"detected {len(items)} drift item(s) (infra_change={req_infra}, hot_change={req_hot})"
    )
    return DriftReport(
        lab_id=spec.metadata.id,
        desired_spec_hash=parsed.spec_hash,
        actual_captured_at=actual.captured_at,
        deployed=True,
        in_sync=in_sync,
        requires_infra_change=req_infra,
        requires_hot_change=req_hot,
        items=items,
        summary=summary,
    )
