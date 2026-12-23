"""Independent ``report-writer`` agent & structured Lab Guide generator.

Produces a complete, structured laboratory guide (Markdown) grounded strictly in
the lab's real ``spec.yml``, seed-derived secrets, ``deployment-profile.json``,
``terraform-outputs.json``, and execution/validation evidence.

Required guide sections (always present):
1. Lab Summary
2. Connecting to the Lab (step by step)
3. Network Architecture
4. Infrastructure: Machines, Services & Local Accounts
5. Domain Accounts, Groups, OUs & ACLs (with passwords)
6. Defenses & Controls
7. BAS Tools (Breach & Attack Simulation)
8. Blue Team Tools (Telemetry, SIEM & Detection)
9. Exploitation Guide (walkthrough, mitigation & flags)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from crewai import Agent, Crew, Process, Task

from crew.schemas import ReportOutput, ReportType
from crew.toolsets import report_writer_tools
from forge.deploy_guide import with_deploy_guide
from forge.core import WINDOWS_ADMIN_USERNAME, WINRM_AUTOMATION_USERNAME, WINRM_PORT
from forge.models import DeploymentProfile, ParsedSpec
from forge.secrets import derive_secrets
from forge.spec import load_spec

REQUIRED_SECTIONS = (
    "1. Lab Summary",
    "2. Connecting to the Lab",
    "3. Network Architecture",
    "4. Infrastructure: Machines, Services & Local Accounts",
    "5. Domain Accounts, Groups, OUs & ACLs",
    "6. Defenses & Controls",
    "7. BAS Tools (Breach & Attack Simulation)",
    "8. Blue Team Tools (Telemetry, SIEM & Detection)",
    "9. Exploitation Guide",
)


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _load_lab_context(
    repo_root: Path | None,
    lab_id: str,
    evidence: dict[str, Any],
) -> tuple[ParsedSpec | None, dict[str, Any] | None, DeploymentProfile | None, dict[str, Any]]:
    """Load real spec, derived secrets, deployment profile, and terraform outputs if present."""
    if repo_root is None:
        return None, None, None, {}
    gen_dir = Path(repo_root) / "generated" / lab_id
    spec_candidates: list[Path] = []
    if evidence.get("spec_path"):
        spec_candidates.append(Path(repo_root) / str(evidence["spec_path"]))
    spec_candidates.extend([gen_dir / "spec.yml", gen_dir / "spec.json"])

    parsed: ParsedSpec | None = None
    secrets: dict[str, Any] | None = None
    for cand in spec_candidates:
        if cand.is_file():
            try:
                parsed = load_spec(cand, validate=False)
                secrets = derive_secrets(parsed.spec)
                break
            except Exception:  # noqa: BLE001
                pass

    profile: DeploymentProfile | None = None
    prof_raw = _read_json(gen_dir / "deployment-profile.json")
    if prof_raw:
        try:
            profile = DeploymentProfile.model_validate(prof_raw)
        except Exception:  # noqa: BLE001
            pass

    tf_outputs = _read_json(gen_dir / "terraform-outputs.json")
    return parsed, secrets, profile, tf_outputs


def _extract_bastion_public_ip(tf_outputs: dict[str, Any]) -> str | None:
    val = tf_outputs.get("bastion_public_ip")
    if isinstance(val, dict):
        val = val.get("value")
    return str(val) if isinstance(val, str) and val else None


def _render_lab_guide_markdown(
    report_type: ReportType,
    lab_id: str,
    evidence: dict[str, Any],
    parsed: ParsedSpec | None,
    secrets: dict[str, Any] | None,
    profile: DeploymentProfile | None,
    tf_outputs: dict[str, Any],
) -> tuple[str, list[str]]:
    """Build the full 9-section Markdown guide strictly from real lab artifacts."""
    spec = parsed.spec if parsed else None
    sec = secrets or {}
    bastion_pub = _extract_bastion_public_ip(tf_outputs)
    gaps: list[str] = [k for k, v in sorted(evidence.items()) if v is None]
    if parsed is None:
        gaps.append("spec.yml (not found at generated/<lab_id>/spec.yml)")

    lab_name = spec.metadata.name if spec else lab_id
    title = f"Lab Guide — {lab_name} (`{lab_id}`)"
    lines: list[str] = [f"# {title}", ""]

    # ------------------------------------------------------------------ 1. Summary
    lines.append("## 1. Lab Summary")
    lines.append("")
    lines.append(f"- **Lab ID**: `{lab_id}`")
    lines.append(f"- **Name**: {lab_name}")
    if spec and spec.metadata.description:
        lines.append(f"- **Description**: {spec.metadata.description}")
    if spec:
        lines.append(f"- **Difficulty**: `{spec.metadata.difficulty}` · **Seed (`seed`)**: `{spec.metadata.seed}`")
        lines.append(f"- **Spec Hash**: `{parsed.spec_hash[:16]}...`")
    if profile:
        lines.append(
            f"- **Provider / Region**: `{profile.provider}` / `{profile.region}` · "
            f"**Auto-shutdown**: `{profile.auto_shutdown}` · **Budget alert**: `${profile.budget_alert_usd:.0f}`"
        )
    else:
        lines.append("- **Provider / Region**: *pending deployment (`deployment-profile.json` not generated)*")
    status = evidence.get("status") or ("deployed" if bastion_pub else "designed")
    lines.append(f"- **Run status**: `{status}` (`{report_type}`)")
    if spec:
        total_flags = sum(len(c.flags) for c in spec.attack_chains)
        lines.append(
            f"- **Scope**: {len(spec.machines)} machine(s), {len(spec.vulnerabilities)} vulnerability(ies), "
            f"{len(spec.attack_chains)} attack chain(s), {total_flags} flag(s)."
        )
    lines.append("")

    # ------------------------------------------------------------------ 2. Connection
    lines.append("## 2. Connecting to the Lab")
    lines.append("")
    lines.append("The lab is isolated in **`vpn-only`** mode (no internal VM has a public IP). Follow these steps to connect:")
    lines.append("")
    lines.append("### Step 1 — Bring up the WireGuard tunnel")
    lines.append("```bash")
    lines.append(f"cd generated/{lab_id}")
    tf_provider = profile.provider if profile else "<provider>"
    lines.append(f"./start.sh   # or if already running: sudo wg-quick up ./terraform/{tf_provider}/ssh_keys/pf-lab.conf")
    lines.append("```")
    if bastion_pub:
        lines.append(f"- **WireGuard bastion public IP**: `{bastion_pub}:51820`")
    else:
        lines.append("- **Bastion public IP**: available in `terraform-outputs.json` after running `./deploy.sh`.")
    if parsed:
        lines.append(f"- **Bastion private IP**: `{parsed.bastion_ip}` (management subnet `{parsed.management_cidr}`)")
    lines.append("")
    lines.append("### Step 2 — Verify connectivity to internal machines")
    lines.append("```bash")
    if parsed:
        for m in parsed.spec.machines:
            ip = parsed.resolved_ips[m.id]
            port = WINRM_PORT if m.os.family == "windows" else 22
            lines.append(f"nc -zv {ip} {port}   # {m.id} ({m.role})")
    else:
        lines.append("cat connectivity.json")
    lines.append("```")
    lines.append("")
    lines.append("### Step 3 — Administrative access to machines")
    if parsed and sec:
        win_ms = [m for m in parsed.spec.machines if m.os.family == "windows"]
        lin_ms = [m for m in parsed.spec.machines if m.os.family == "linux"]
        if win_ms:
            m0 = win_ms[0]
            ip0 = parsed.resolved_ips[m0.id]
            lines.append("```bash")
            lines.append(f"# RDP to {m0.id} ({ip0}):")
            lines.append(f"xfreerdp /v:{ip0} /u:Administrator /p:'{sec.get('admin_password', '')}' /cert:ignore")
            lines.append(f"# WinRM HTTPS ({WINRM_PORT}) with automation account:")
            lines.append(f"evil-winrm -i {ip0} -S -P {WINRM_PORT} -u {WINRM_AUTOMATION_USERNAME} -p '{sec.get('ansible_password', '')}'")
            lines.append("```")
        if lin_ms:
            m0 = lin_ms[0]
            ip0 = parsed.resolved_ips[m0.id]
            lines.append("```bash")
            lines.append(f"# SSH to {m0.id} ({ip0}):")
            lines.append(f"ssh {WINDOWS_ADMIN_USERNAME}@{ip0}   # password: {sec.get('linux_ssh_password', '')}")
            lines.append("```")
    lines.append("")
    lines.append("### Step 4 — Lifecycle (stop, reset, destroy)")
    lines.append("```bash")
    lines.append(f"cd generated/{lab_id}")
    lines.append("./stop.sh                  # Stop VMs to pause cost")
    lines.append("./reset.sh --snapshot      # Restore clean pre-attack state")
    lines.append("./teardown.sh              # Destroy everything to verified zero-cost")
    lines.append("```")
    lines.append("")

    # ------------------------------------------------------------------ 3. Network Architecture
    lines.append("## 3. Network Architecture")
    lines.append("")
    if parsed:
        net = parsed.spec.network
        lines.append(f"- **Isolation**: `{net.isolation}`")
        lines.append(f"- **Supernet**: `{net.supernet}` · **Management (Bastion)**: `{parsed.management_cidr}` (`{parsed.bastion_ip}`)")
        lines.append("")
        lines.append("### Network segments")
        lines.append("| Segment | CIDR | VLAN | Purpose |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for seg in net.segments:
            lines.append(f"| `{seg.id}` | `{seg.cidr}` | `{seg.vlan_id or '—'}` | {seg.purpose} |")
        lines.append("")
        if net.routing_rules:
            lines.append("### Inter-segment routing / firewall rules")
            lines.append("| Source | Destination | Protocol | Allowed ports | Denied ports | Description |")
            lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
            for r in net.routing_rules:
                allow = ", ".join(str(p) for p in r.allowed_ports) or "—"
                deny = ", ".join(str(p) for p in r.denied_ports) or "—"
                lines.append(f"| `{r.from_segment}` | `{r.to_segment}` | `{r.protocol}` | `{allow}` | `{deny}` | {r.description or '—'} |")
            lines.append("")
    else:
        lines.append("*No spec loaded to detail the network.*")
        lines.append("")

    # ------------------------------------------------------------------ 4. Infrastructure
    lines.append("## 4. Infrastructure: Machines, Services & Local Accounts")
    lines.append("")
    if parsed:
        lines.append("### Machines")
        lines.append("| Machine | IP | OS | Role | Segment | Domain | Services (ports) |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
        for m in parsed.spec.machines:
            svcs = ", ".join(
                f"{s.name} ({'/'.join(str(p) for p in s.ports)})" if s.ports else s.name for s in m.services
            ) or "—"
            lines.append(
                f"| `{m.id}` | `{parsed.resolved_ips[m.id]}` | `{m.os.distro}` | `{m.role}` | `{m.segment}` | `{m.domain or 'WORKGROUP'}` | {svcs} |"
            )
        lines.append("")
        if sec:
            lines.append("### Administration / automation credentials")
            lines.append("| Account | Usage | Password |")
            lines.append("| :--- | :--- | :--- |")
            lines.append(f"| `Administrator` | Windows / Domain Administrator | `{sec.get('admin_password', '')}` |")
            lines.append(f"| `{WINRM_AUTOMATION_USERNAME}` | Ansible WinRM Account | `{sec.get('ansible_password', '')}` |")
            lines.append(f"| `{WINDOWS_ADMIN_USERNAME}` | Linux SSH Account | `{sec.get('linux_ssh_password', '')}` |")
            lines.append("")
        local_rows = []
        for m in parsed.spec.machines:
            if m.role == "domain-controller":
                continue
            for u in m.local_users:
                pw = sec.get("local_users", {}).get(m.id, {}).get(u.username, "—")
                grps = ", ".join(u.groups) or "—"
                local_rows.append(f"| `{m.id}` | `{u.username}` | `{pw}` | `{u.password_policy}` | {grps} |")
        if local_rows:
            lines.append("### Local accounts per machine")
            lines.append("| Machine | Username | Password | Policy | Groups |")
            lines.append("| :--- | :--- | :--- | :--- | :--- |")
            lines.extend(local_rows)
            lines.append("")
    else:
        lines.append("*No machines recorded in the spec.*")
        lines.append("")

    # ------------------------------------------------------------------ 5. Active Directory
    lines.append("## 5. Domain Accounts, Groups, OUs & ACLs")
    lines.append("")
    if parsed and parsed.spec.active_directory:
        ad = parsed.spec.active_directory
        for d in ad.domains:
            trust_str = f"{d.trust.type} ({d.trust.direction}) → `{d.trust.target}`" if d.trust else "None"
            lines.append(f"### Domain `{d.fqdn}` (NetBIOS: `{d.netbios}` · Functional level: `{d.functional_level}` · Trust: {trust_str})")
            if d.ous:
                lines.append("- **OUs**: " + ", ".join(f"`{ou}`" for ou in d.ous))
            lines.append("")
        if ad.principals.groups:
            lines.append("### Domain groups")
            lines.append("| Group | Domain | OU | Members | Description |")
            lines.append("| :--- | :--- | :--- | :--- | :--- |")
            for g in ad.principals.groups:
                mems = ", ".join(f"`{x}`" for x in g.members) or "—"
                lines.append(f"| `{g.name}` | `{g.domain}` | `{g.ou or '—'}` | {mems} | {g.description or '—'} |")
            lines.append("")
        if ad.principals.users:
            lines.append("### Domain users (with passwords)")
            lines.append("| Username | Password | Policy | Groups | SPNs | AD Flags | OU |")
            lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
            for u in ad.principals.users:
                pw = sec.get("ad_users", {}).get(f"{u.domain}\\{u.username}", "—")
                grps = ", ".join(f"`{g}`" for g in u.groups) or "—"
                spns = ", ".join(f"`{s}`" for s in u.spns) or "—"
                ad_flags = []
                if u.dont_require_preauth:
                    ad_flags.append("AS-REP")
                if u.trusted_for_delegation:
                    ad_flags.append("UnconstrainedDeleg")
                flags_str = ", ".join(ad_flags) or "—"
                lines.append(
                    f"| `{u.username}` | `{pw}` | `{u.password_policy}` | {grps} | {spns} | {flags_str} | `{u.ou or '—'}` |"
                )
            lines.append("")
        if ad.principals.acls:
            lines.append("### Declared ACLs")
            lines.append("| Principal | Target | Rights |")
            lines.append("| :--- | :--- | :--- |")
            for a in ad.principals.acls:
                lines.append(f"| `{a.principal}` | `{a.target}` | `{', '.join(a.rights)}` |")
            lines.append("")
    else:
        lines.append("*This lab does not include Active Directory (workgroup / Linux environment).*")
        lines.append("")

    # ------------------------------------------------------------------ 6. Defenses & Controls
    lines.append("## 6. Defenses & Controls")
    lines.append("")
    if parsed:
        d = parsed.spec.defense
        recon = parsed.reconciliation
        lines.append(f"- **Defensive profile**: `{d.profile}` · **Baseline**: `{d.hardening.baseline}` · **Conflict policy**: `{d.on_conflict}`")
        lines.append("")
        if recon.resolved_controls:
            lines.append("### Effective controls (`pf_controls`)")
            scalar_controls = {k: v for k, v in sorted(recon.resolved_controls.items()) if not isinstance(v, dict)}
            nested_controls = {k: v for k, v in sorted(recon.resolved_controls.items()) if isinstance(v, dict)}
            if scalar_controls:
                lines.append("| Control | Status / Value |")
                lines.append("| :--- | :--- |")
                for k, v in scalar_controls.items():
                    lines.append(f"| `{k}` | `{v}` |")
                lines.append("")
            for k, sub in nested_controls.items():
                lines.append(f"#### Detailed policy: `{k}`")
                for sub_k, sub_v in sub.items():
                    if isinstance(sub_v, dict):
                        pairs = ", ".join(f"`{ik}={iv}`" for ik, iv in sub_v.items())
                        lines.append(f"- **{sub_k}**: {pairs}")
                    else:
                        lines.append(f"- **{sub_k}**: `{sub_v}`")
                lines.append("")
        if recon.excluded_controls:
            lines.append("### Controls excluded by reconciliation (to preserve vulnerabilities)")
            for c in recon.excluded_controls:
                lines.append(f"- `{c.control}` (for `{c.vulnerability_id}`): {c.detail}")
            lines.append("")
        if d.edr:
            lines.append("### Configured EDR")
            for e in d.edr:
                settings_str = ", ".join(f"`{sk}={sv}`" for sk, sv in (e.settings or {}).items()) if isinstance(e.settings, dict) else f"`{e.settings}`"
                lines.append(f"- **`{e.product}`**: mode `{e.mode}`, targets `{e.targets}`" + (f" — {settings_str}" if settings_str else ""))
            lines.append("")
        if d.deception:
            lines.append(f"### Deception: `{d.deception}`")
            lines.append("")
    else:
        lines.append("*No defense information available.*")
        lines.append("")

    # ------------------------------------------------------------------ 7. BAS Tools
    lines.append("## 7. BAS Tools (Breach & Attack Simulation)")
    lines.append("")
    bas = (profile.bas or {}) if profile else {}
    caldera = bas.get("caldera") if isinstance(bas.get("caldera"), dict) else None
    if caldera and caldera.get("enabled", True):
        lines.append("- **MITRE Caldera (Sandcat agent)**: **ENABLED** (`08-bas.yml`)")
        lines.append(f"  - Configuration: `{json.dumps(caldera)}`")
        lines.append("  - Sandcat agents are deployed automatically on the lab's Windows hosts and report to the Caldera server configured in `PF_CALDERA_SERVER`.")
    else:
        lines.append("- **MITRE Caldera**: *Not enabled in `deployment-profile.json`.*")
        lines.append("  - To enable it, add `\"bas\": {\"caldera\": {\"enabled\": true}}` in the deployment profile and set `PF_CALDERA_SERVER` and `PF_CALDERA_GROUP`.")
    lines.append("")

    # ------------------------------------------------------------------ 8. Blue Team Tools
    lines.append("## 8. Blue Team Tools (Telemetry, SIEM & Detection)")
    lines.append("")
    tel = (profile.telemetry or {}) if profile else {}
    if tel:
        for k, v in sorted(tel.items()):
            lines.append(f"- **{k.upper()}**: `{json.dumps(v)}`")
    else:
        lines.append("- **External telemetry (Elastic SIEM / Wazuh / MDE / Cloudflare WARP / Zeek / Suricata)**: *Not enabled in `deployment-profile.json`.*")
    lines.append("- **Native Windows auditing (`pf_controls`)**: enabled for `Logon/Logoff` (4624/4625/4769), `Account Management` (4720/4728/4738), `Policy Change` (4719), and `Process Creation` (4688) events.")
    if parsed:
        mitres = sorted({t for v in parsed.spec.vulnerabilities for t in v.mitre_attack})
        if mitres:
            lines.append(f"- **MITRE ATT&CK techniques to monitor in this lab**: {', '.join(f'`{t}`' for t in mitres)}")
    lines.append("")

    # ------------------------------------------------------------------ 9. Exploitation Guide
    lines.append("## 9. Exploitation Guide")
    lines.append("")
    if parsed:
        vulns_by_id = {v.id: v for v in parsed.spec.vulnerabilities}
        if parsed.spec.attack_chains:
            for ch in parsed.spec.attack_chains:
                lines.append(f"### Chain: {ch.name} (`{ch.id}` · difficulty `{ch.difficulty}`)")
                lines.append(f"- **Initial access**: {ch.initial_access}")
                lines.append(f"- **Objective**: {ch.objective}")
                lines.append("")
                for st in sorted(ch.stages, key=lambda x: x.order):
                    v = vulns_by_id.get(st.vulnerability_ref)
                    lines.append(f"#### Stage {st.order}: {st.title} (`{st.vulnerability_ref}`)")
                    if st.description:
                        lines.append(st.description)
                    if st.preconditions:
                        lines.append("- **Preconditions**: " + "; ".join(st.preconditions))
                    if st.grants:
                        lines.append("- **Grants**: " + "; ".join(st.grants))
                    if v:
                        mitre = ", ".join(f"`{t}`" for t in v.mitre_attack) or "—"
                        lines.append(f"- **Severity**: `{v.severity}` · **MITRE ATT&CK**: {mitre} · **Target(s)**: {', '.join(f'`{t}`' for t in v.targets)}")
                        if v.steps:
                            lines.append("- **Injected vulnerable configuration**:")
                            for idx, step in enumerate(v.steps, 1):
                                if step.description:
                                    desc = step.description
                                else:
                                    params_fmt = ", ".join(
                                        f"`{pk}`=`{str(pv).replace(chr(10), ' ')[:80]}`"
                                        for pk, pv in (step.params or {}).items()
                                    )
                                    desc = f"`{step.primitive}` ({params_fmt})"
                                lines.append(f"  {idx}. {desc}")
                        lines.append(f"- **Recommended mitigation**: {v.mitigate.summary}")
                    lines.append("")
                if ch.flags:
                    lines.append("#### Chain flags")
                    lines.append("| Flag | Machine | Path | Stage | Value |")
                    lines.append("| :--- | :--- | :--- | :--- | :--- |")
                    for fl in ch.flags:
                        val = sec.get("flags", {}).get(fl.id, "—")
                        lines.append(f"| `{fl.id}` | `{fl.machine}` | `{fl.path}` | `{fl.stage}` | `{val}` |")
                    lines.append("")
        elif parsed.spec.vulnerabilities:
            for v in parsed.spec.vulnerabilities:
                lines.append(f"### `{v.id}` — {v.name} (`{v.severity}`)")
                lines.append(f"- **Targets**: {', '.join(f'`{t}`' for t in v.targets)} · **MITRE**: {', '.join(f'`{t}`' for t in v.mitre_attack) or '—'}")
                lines.append(f"- **Mitigation**: {v.mitigate.summary}")
                lines.append("")
        else:
            lines.append("*No vulnerabilities or attack chains are declared in `spec.yml`.*")
            lines.append("")
    else:
        lines.append("*No attack chains or vulnerabilities loaded.*")
        lines.append("")

    # ------------------------------------------------------------------ 10. Validation Results & Diagnosis
    vr = evidence.get("validation_report") or evidence.get("final_validation")
    if vr is None and parsed is not None:
        # Auto-load persisted validation-final.json when rendering standalone
        pass
    diag = evidence.get("monitor_diagnosis")
    has_diag = isinstance(diag, dict) and diag.get("failure_category") not in (None, "", "none")
    if vr or has_diag or evidence.get("error") or gaps:
        lines.append("## 10. Validation Results")
        lines.append("")
        if evidence.get("error"):
            lines.append(f"- **Recorded error**: `{evidence['error']}`")
        if has_diag and isinstance(diag, dict):
            lines.append(f"- **Failure category**: `{diag.get('failure_category')}` · **Root cause**: {diag.get('root_cause')}")
            if diag.get("suggested_fix"):
                lines.append(f"- **Suggested fix**: {diag['suggested_fix']}")
        if isinstance(vr, dict):
            lines.append(f"- **Overall status**: `{vr.get('overall_status', 'unknown')}` — {vr.get('summary', '')}")
            lines.append("")
            infra_probes = vr.get("infrastructure") or []
            if infra_probes:
                lines.append("### Infrastructure & Service Probes")
                lines.append("| Probe | Target | Driver | Status | Summary |")
                lines.append("| :--- | :--- | :--- | :--- | :--- |")
                for pr in infra_probes:
                    if isinstance(pr, dict):
                        lines.append(
                            f"| `{pr.get('probe_id', '—')}` | `{pr.get('target', '—')}` | `{pr.get('driver', '—')}` "
                            f"| `{pr.get('status', '—')}` | {str(pr.get('summary', '')).replace('|', '/')} |"
                        )
                lines.append("")
            vuln_res = vr.get("vulnerabilities") or []
            if vuln_res:
                lines.append("### Vulnerability Configuration & Exploitability")
                lines.append("| Vulnerability | Config | Exploitability (Scenario) | Overall |")
                lines.append("| :--- | :--- | :--- | :--- |")
                for vres in vuln_res:
                    if isinstance(vres, dict):
                        lines.append(
                            f"| `{vres.get('vulnerability_id', '—')}` | `{vres.get('config_status', '—')}` "
                            f"| `{vres.get('scenario_status', '—')}` | `{vres.get('overall_status', '—')}` |"
                        )
                lines.append("")
            stage_res = vr.get("stages") or []
            if stage_res:
                lines.append("### Attack Chain Stages")
                lines.append("| Chain | Stage | Status | Detail |")
                lines.append("| :--- | :--- | :--- | :--- |")
                for st in stage_res:
                    if isinstance(st, dict):
                        lines.append(
                            f"| `{st.get('chain_id', '—')}` | `{st.get('stage_id', '—')}` "
                            f"| `{st.get('status', '—')}` | {str(st.get('detail', '')).replace('|', '/')} |"
                        )
                lines.append("")
        if gaps:
            lines.append("- **Pending / unverified evidence** (omitted, not invented): " + ", ".join(f"`{g}`" for g in sorted(set(gaps))))
        lines.append("")

    return "\n".join(lines), gaps


def build_report_writer_agent(
    repo_root: Path,
    *,
    lab_id: str | None = None,
    llm: Any = None,
    max_iter: int = 8,
) -> Agent:
    return Agent(
        role="PurpleForge Lab Guide & Report Writer",
        goal=(
            "Produce a comprehensive, well-structured English Markdown laboratory guide strictly "
            "grounded in real PurpleForge specifications, derived credentials, state snapshots, "
            "and validation/execution evidence. Never fabricate missing results."
        ),
        backstory=(
            "You are a senior Purple Team documentation engineer. You turn lab specs, credentials, "
            "network topology, defensive controls, and attack chains into an actionable, step-by-step "
            "operator & student guide with zero invented data."
        ),
        tools=report_writer_tools(repo_root, lab_id=lab_id),
        llm=llm,
        max_iter=max_iter,
        allow_delegation=False,
        verbose=False,
    )


def render_deterministic_report(
    report_type: ReportType,
    lab_id: str,
    evidence: dict[str, Any],
    *,
    repo_root: Path | None = None,
) -> ReportOutput:
    """Deterministic structured Lab Guide renderer strictly from real lab files & evidence."""
    parsed, secrets, profile, tf_outputs = _load_lab_context(repo_root, lab_id, evidence)
    ev = dict(evidence)
    if repo_root is not None and not ev.get("validation_report") and not ev.get("final_validation"):
        lab_dir = Path(repo_root) / "generated" / lab_id
        for fname in ("validation-final.json", "validation-post_deploy.json"):
            vp = lab_dir / fname
            if vp.is_file():
                try:
                    ev["validation_report"] = json.loads(vp.read_text(encoding="utf-8"))
                    break
                except (OSError, ValueError):
                    pass
    sources = sorted(k for k, v in ev.items() if v is not None)
    if parsed is not None:
        sources.append("spec.yml")
    if profile is not None:
        sources.append("deployment-profile.json")
    if tf_outputs:
        sources.append("terraform-outputs.json")

    markdown, gaps = _render_lab_guide_markdown(report_type, lab_id, ev, parsed, secrets, profile, tf_outputs)
    lab_name = parsed.spec.metadata.name if parsed else lab_id
    title = f"Lab Guide — {lab_name} ({lab_id})"

    return ReportOutput(
        report_type=report_type,
        lab_id=lab_id,
        title=title,
        markdown=markdown,
        evidence_sources=sorted(set(sources)),
        unverified_gaps=sorted(set(gaps)),
        metadata={"mode": "deterministic_guide", "sections": list(REQUIRED_SECTIONS)},
    )


def _splice_section_9(baseline_md: str, raw_sec9: str) -> str | None:
    """Replace only '## 9. Exploitation Guide' inside the deterministic baseline."""
    marker9 = "## 9. Exploitation Guide"
    idx9 = baseline_md.find(marker9)
    if idx9 == -1:
        return None
    idx10 = baseline_md.find("\n## 10.", idx9)

    body = raw_sec9.strip()
    if body.startswith("```"):
        first_nl = body.find("\n")
        if first_nl != -1:
            body = body[first_nl + 1 :]
        if body.endswith("```"):
            body = body[:-3]
        body = body.strip()

    # Drop any preamble before '## 9.' if the model added conversational intro
    pos_h9 = body.find(marker9)
    if pos_h9 > 0:
        body = body[pos_h9:].strip()
    elif pos_h9 == -1:
        body = f"{marker9}\n\n{body}"

    # Drop any accidental '## 10.' that the model might have repeated
    pos_h10 = body.find("\n## 10.")
    if pos_h10 != -1:
        body = body[:pos_h10].rstrip()

    # Sanity check: reject empty/meta summaries
    if len(body) < 200 or ("```" not in body and "###" not in body):
        return None

    prefix = baseline_md[:idx9]
    suffix = baseline_md[idx10 + 1 :] if idx10 != -1 else ""
    if suffix:
        return f"{prefix}{body.rstrip()}\n\n{suffix}"
    return f"{prefix}{body.rstrip()}\n"


def run_report_writer(
    repo_root: Path,
    *,
    report_type: ReportType,
    lab_id: str,
    evidence: dict[str, Any],
    llm: Any = None,
    use_llm: bool = True,
) -> ReportOutput:
    """The full Lab Guide plus its appendix: how to deploy the lab in a new AWS or GCP account."""
    rep = _run_report_writer(
        repo_root, report_type=report_type, lab_id=lab_id, evidence=evidence, llm=llm, use_llm=use_llm
    )
    # Appended last: the LLM neither sees nor rewrites it, and splicing section 9 can't drop it.
    parsed, _, profile, _ = _load_lab_context(repo_root, lab_id, evidence)
    if parsed is not None:
        rep.markdown = with_deploy_guide(rep.markdown, parsed.spec, profile)
    return rep


def _run_report_writer(
    repo_root: Path,
    *,
    report_type: ReportType,
    lab_id: str,
    evidence: dict[str, Any],
    llm: Any = None,
    use_llm: bool = True,
) -> ReportOutput:
    """Run the structured Lab Guide generator (deterministic sections 1-8 & 10, LLM-enriched section 9)."""
    baseline = render_deterministic_report(report_type, lab_id, evidence, repo_root=repo_root)
    if not use_llm or llm is None:
        return baseline

    # Single-shot, tool-free agent that ONLY enriches section 9 (Exploitation Guide)
    # so sections 1-8 and 10 stay 100% deterministic, verbatim, and fast (~15s).
    agent = Agent(
        role="PurpleForge Exploitation Guide Writer",
        goal=(
            "Write a detailed, actionable English '## 9. Exploitation Guide' section "
            "with concrete pentesting commands strictly matching the real IPs, hostnames, "
            "domain, accounts, SPNs, vulnerabilities, and flags in the provided lab context."
        ),
        backstory=(
            "You are a senior Red/Purple Team operator writing the hands-on exploitation "
            "walkthrough for a training lab. You output clean Markdown only — never meta "
            "commentary, never invented hosts or passwords."
        ),
        tools=[],
        llm=llm,
        max_iter=1,
        allow_delegation=False,
        verbose=False,
    )
    task = Task(
        description=(
            f"Rewrite and enrich ONLY the `## 9. Exploitation Guide` section in English "
            f"for lab `{lab_id}`.\n\n"
            "STRICT RULES:\n"
            "- Return ONLY the Markdown content of `## 9. Exploitation Guide` (starting with "
            "`## 9. Exploitation Guide`), with NO introductory text, NO closing summary, and WITHOUT repeating "
            "sections 1-8 or 10.\n"
            "- Preserve ALL stages of every attack chain, objectives, mitigations, "
            "and the final flags table with their EXACT verbatim values.\n"
            "- For each stage, add ```bash``` blocks with concrete, realistic commands "
            "(e.g., `curl`, `impacket-GetUserSPNs`, `bloodyAD`, `evil-winrm`, `hashcat`, `netexec`, "
            "`impacket-secretsdump`) using the real IPs, hostnames, domain, users, passwords, and SPNs "
            "from the provided context.\n"
            "- Do NOT invent machines, accounts, credentials, or flags that do not appear in the context.\n\n"
            f"Real lab context (SOLE source of truth):\n```markdown\n{baseline.markdown[:18_000]}\n```"
        ),
        expected_output=(
            "Clean Markdown starting verbatim with '## 9. Exploitation Guide' containing the "
            "step-by-step walkthrough, real bash commands, mitigations, and the exact flags table."
        ),
        agent=agent,
    )
    crew = Crew(agents=[agent], tasks=[task], process=Process.sequential, verbose=False)
    try:
        result = crew.kickoff()
    except Exception as exc:
        baseline.metadata["mode"] = "deterministic_fallback"
        baseline.metadata["llm_fallback_error"] = str(exc)[:300]
        return baseline

    raw = (result.raw or "").strip() if result is not None else ""
    spliced = _splice_section_9(baseline.markdown, raw) if raw else None
    if spliced is not None:
        baseline.markdown = spliced
        baseline.metadata["mode"] = "llm_enriched_sec9"
    else:
        baseline.metadata["mode"] = "deterministic_fallback"
        baseline.metadata["llm_fallback_error"] = "LLM output did not contain a valid Section 9"
    return baseline


generate_report = run_report_writer
