"""Generic 3-level Validation Probe Executor — zero hardcoded vulnerability IDs.

Executes infrastructure, configuration, and scenario probes declared directly
in ``LabSpecV2`` and evaluates attack-chain viability with concrete evidence.
Terraform/Ansible exit 0 is NEVER treated as proof of validity.
"""

from __future__ import annotations

import json
import shutil
import socket
import ssl
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

import httpx

from forge.core import WINRM_PORT
from forge.effects import EFFECT_MISSING, effect_probes
from forge.models import (
    ParsedSpec,
    ProbeEvidence,
    StageValidationResult,
    ValidationProbeSpec,
    ValidationReport,
    ValidationStatus,
    VulnerabilityValidationResult,
)

LAB_UNREACHABLE = (
    "Lab unreachable: no host answers on its management port, so nothing was verified. "
    "Bring the WireGuard tunnel up (./start.sh in the lab directory) and validate again."
)

ProbeRunner = Callable[[ValidationProbeSpec, ParsedSpec, Path], ProbeEvidence]


def aggregate_statuses(statuses: list[ValidationStatus]) -> ValidationStatus:
    if not statuses:
        return "unable_to_verify"
    s = set(statuses)
    if s == {"passed"}:
        return "passed"
    if s == {"unable_to_verify"}:
        return "unable_to_verify"
    if "passed" in s and ({"failed", "partially_satisfied", "unable_to_verify"} & s):
        return "partially_satisfied"
    if "partially_satisfied" in s:
        return "partially_satisfied"
    if "failed" in s:
        return "failed"
    return "unable_to_verify"


def _tcp_connect(host: str, port: int, timeout: float = 3.0) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"tcp://{host}:{port} reachable"
    except OSError as exc:
        return False, f"tcp://{host}:{port} unreachable ({exc})"


def _ldap_endpoint(probe: ValidationProbeSpec, parsed: ParsedSpec) -> tuple[str, str]:
    """Return ``(server_ip, domain)`` for an LDAP probe.

    Only DCs serve LDAP, so a probe aimed at a member server (e.g. the CA host)
    is sent to a DC of that machine's own domain.
    """
    machines = parsed.spec.machines
    target = next((m for m in machines if m.id == probe.target), None)
    ad = parsed.spec.active_directory
    domain = (
        probe.params.get("domain")
        or (target.domain if target else None)
        or (ad.domains[0].fqdn if ad and ad.domains else "")
    )
    server = target
    if target is not None and target.role != "domain-controller":
        server = next((m for m in machines if m.role == "domain-controller" and m.domain == domain), target)
    host = server.id if server else (probe.target or "")
    return parsed.resolved_ips.get(host, host), domain


def _ldap_search(
    host: str, port: int | None, user: str, password: str, base_dn: str | None, domain_dn: str,
    ldap_filter: str, attributes: list[str],
) -> list[str]:
    """Search over LDAPS, falling back to plain LDAP only when TLS is unavailable.

    DCs that require LDAP signing reject simple binds on 389; DCs without a
    certificate cannot serve 636. Without an explicit base DN, an empty domain
    search is retried in the Configuration partition, where AD CS templates live.
    """
    import ldap3  # type: ignore[import-untyped]
    from ldap3.core.exceptions import LDAPSocketOpenError  # type: ignore[import-untyped]

    def search(ldap_port: int, use_ssl: bool) -> list[str]:
        tls = ldap3.Tls(validate=ssl.CERT_NONE) if use_ssl else None  # isolated lab, self-issued certs
        srv = ldap3.Server(host, port=ldap_port, use_ssl=use_ssl, tls=tls, get_info=ldap3.DSA, connect_timeout=5)
        with ldap3.Connection(srv, user=user, password=password, auto_bind=True, receive_timeout=15) as conn:
            conn.search(base_dn or domain_dn, ldap_filter, attributes=attributes)
            if not conn.entries and not base_dn:
                config_nc = (srv.info.other.get("configurationNamingContext") or [None])[0] if srv.info else None
                if config_nc:
                    conn.search(config_nc, ldap_filter, attributes=attributes)
            return [str(e.entry_dn) for e in conn.entries]

    if port is not None:
        return search(port, port in (636, 3269))
    try:
        return search(636, True)
    except LDAPSocketOpenError as tls_exc:
        try:
            return search(389, False)
        except Exception as exc:
            raise RuntimeError(f"LDAPS 636: {tls_exc}; LDAP 389: {exc}") from exc


def _default_probe_runner(probe: ValidationProbeSpec, parsed: ParsedSpec, lab_dir: Path) -> ProbeEvidence:
    """Execute one probe against a live lab over the WireGuard tunnel."""
    started = time.monotonic()
    target_ip = parsed.resolved_ips.get(probe.target or "", probe.target or "")

    def done(status: ValidationStatus, summary: str, raw: str = "", error: str | None = None) -> ProbeEvidence:
        return ProbeEvidence(
            probe_id=probe.id,
            level=probe.level,
            target=probe.target,
            driver=probe.driver,
            status=status,
            summary=summary,
            raw_output=raw[:4000],
            duration_ms=int((time.monotonic() - started) * 1000),
            error=error,
        )

    if probe.driver in ("reachability", "tcp_probe"):
        port = probe.port
        if port is None and probe.target:
            m = next((x for x in parsed.spec.machines if x.id == probe.target), None)
            port = WINRM_PORT if (m and m.os.family == "windows") else 22
        if not target_ip or port is None:
            return done("unable_to_verify", "missing target IP or port for tcp probe")
        ok, msg = _tcp_connect(target_ip, port)
        return done("passed" if ok else "failed", msg, raw=msg)

    if probe.driver == "port_isolation":
        if not target_ip:
            return done("unable_to_verify", "port_isolation requires target")
        issues: list[str] = []
        notes: list[str] = []
        for p in probe.allowed_ports:
            ok, msg = _tcp_connect(target_ip, p)
            notes.append(msg)
            if not ok:
                issues.append(f"allowed port {p} closed")
        for p in probe.denied_ports:
            ok, msg = _tcp_connect(target_ip, p)
            notes.append(msg)
            if ok:
                issues.append(f"denied port {p} unexpectedly open")
        if not probe.allowed_ports and not probe.denied_ports:
            return done("unable_to_verify", "port_isolation requires allowed_ports or denied_ports")
        if issues:
            return done("failed", "; ".join(issues), raw="\n".join(notes))
        return done("passed", "all allowed/denied port checks matched", raw="\n".join(notes))

    if probe.driver == "ldap_query":
        if not target_ip or not probe.ldap_filter:
            return done("unable_to_verify", "ldap_query requires target and ldap_filter")
        try:
            import ldap3  # type: ignore[import-untyped]  # noqa: F401
        except ImportError:
            return done("unable_to_verify", "ldap3 library not installed")
        secrets_file = lab_dir / "ansible" / "inventory" / "group_vars" / "all" / "secrets.yml"
        if not secrets_file.is_file():
            return done("unable_to_verify", f"credentials not found at {secrets_file}")
        creds = json.loads(secrets_file.read_text(encoding="utf-8"))
        pw = creds.get("pf_admin_password") or ""
        ldap_host, dom = _ldap_endpoint(probe, parsed)
        domain_dn = ",".join(f"DC={p}" for p in dom.split(".") if p)
        user = probe.params.get("username") or (f"Administrator@{dom}" if dom else "Administrator")
        try:
            entries = _ldap_search(
                ldap_host, probe.port, user, pw, probe.params.get("base_dn"), domain_dn,
                probe.ldap_filter, probe.params.get("attributes") or ["cn"],
            )
        except Exception as exc:
            return done("unable_to_verify", f"LDAP query error: {exc}", error=str(exc))
        raw_out = "\n".join(entries)
        if probe.expect_non_empty and not entries:
            return done("failed", "LDAP query returned zero entries", raw=raw_out)
        if probe.expect_output_contains and probe.expect_output_contains not in raw_out:
            return done("failed", f"expected {probe.expect_output_contains!r} not in LDAP output", raw=raw_out)
        return done("passed", f"LDAP query returned {len(entries)} entry(ies)", raw=raw_out)

    if probe.driver == "http_probe":
        if not probe.url:
            return done("unable_to_verify", "http_probe requires url")
        try:
            with httpx.Client(timeout=10.0, verify=False, follow_redirects=False) as client:  # noqa: S501 - isolated lab
                resp = client.get(probe.url)
        except httpx.HTTPError as exc:
            return done("failed", f"HTTP request failed: {exc}", error=str(exc))
        status_ok = probe.expect_status is None or resp.status_code == probe.expect_status
        body_ok = probe.expect_body_contains is None or probe.expect_body_contains in resp.text
        if status_ok and body_ok:
            return done("passed", f"HTTP {resp.status_code} matched expectations", raw=resp.text[:2000])
        return done(
            "failed",
            f"HTTP {resp.status_code} did not match expectations (want status={probe.expect_status}, body~={probe.expect_body_contains!r})",
            raw=resp.text[:2000],
        )

    if probe.driver == "winrm_ps":
        if not target_ip or not probe.command:
            return done("unable_to_verify", "winrm_ps requires target and command")
        secrets_file = lab_dir / "ansible" / "inventory" / "group_vars" / "all" / "secrets.yml"
        if not secrets_file.is_file():
            return done("unable_to_verify", f"credentials not found at {secrets_file}")
        creds = json.loads(secrets_file.read_text(encoding="utf-8"))
        pw = creds.get("pf_ansible_password") or creds.get("pf_admin_password") or ""
        # Prefer pywinrm over HTTPS 5986 (basic auth) — matches Ansible inventory settings
        # and works reliably on both DCs and hardened Windows member servers.
        try:
            import winrm  # type: ignore[import-untyped]
        except ImportError:
            winrm = None
        if winrm is not None:
            try:
                session = winrm.Session(
                    f"https://{target_ip}:5986/wsman",
                    auth=("ansible", pw),
                    transport="basic",
                    server_cert_validation="ignore",
                    read_timeout_sec=50,
                    operation_timeout_sec=40,
                )
                ps_cmd = probe.command
                if "AD:" in ps_cmd and "import-module activedirectory" not in ps_cmd.lower():
                    ps_cmd = "Import-Module ActiveDirectory -ErrorAction SilentlyContinue; " + ps_cmd
                res = session.run_ps(ps_cmd)
                stdout = (res.std_out or b"").decode("utf-8", errors="replace")
                stderr = (res.std_err or b"").decode("utf-8", errors="replace")
                out = (stdout + ("\n" + stderr if stderr else "")).strip()
                if res.status_code != 0:
                    return done("failed", f"winrm_ps exited {res.status_code}", raw=out, error=f"exit {res.status_code}")
                if probe.expect_output_contains and probe.expect_output_contains not in out:
                    return done("failed", f"expected output {probe.expect_output_contains!r} not found", raw=out)
                return done("passed", "winrm_ps check matched", raw=out)
            except Exception as exc:
                return done("unable_to_verify", f"winrm_ps HTTPS 5986 error: {exc}", error=str(exc))
        # Fallback to nxc/netexec if pywinrm is not installed
        nxc = shutil.which("nxc") or shutil.which("netexec")
        if not nxc:
            return done("unable_to_verify", "neither pywinrm nor nxc/netexec is installed on host")
        cmd = [nxc, "winrm", target_ip, "-u", "ansible", "-p", pw, "-X", probe.command]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        if proc.returncode != 0:
            return done("failed", f"winrm_ps exited {proc.returncode}", raw=out, error=f"exit {proc.returncode}")
        if probe.expect_output_contains and probe.expect_output_contains not in out:
            return done("failed", f"expected output {probe.expect_output_contains!r} not found", raw=out)
        return done("passed", "winrm_ps check matched", raw=out)

    if probe.driver == "ssh_bash":
        ssh = shutil.which("sshpass")
        if not ssh:
            return done("unable_to_verify", "sshpass not installed on host")
        if not target_ip or not probe.command:
            return done("unable_to_verify", "ssh_bash requires target and command")
        secrets_file = lab_dir / "ansible" / "inventory" / "group_vars" / "all" / "secrets.yml"
        if not secrets_file.is_file():
            return done("unable_to_verify", f"credentials not found at {secrets_file}")
        creds = json.loads(secrets_file.read_text(encoding="utf-8"))
        pw = creds.get("pf_linux_ssh_password") or ""
        cmd = [
            ssh, "-p", pw, "ssh",
            "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=5",
            f"purpleforge@{target_ip}", probe.command,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        expected_code = probe.expect_exit_code if probe.expect_exit_code is not None else 0
        if proc.returncode != expected_code:
            return done("failed", f"ssh_bash exited {proc.returncode} (want {expected_code})", raw=out)
        if probe.expect_output_contains and probe.expect_output_contains not in out:
            return done("failed", f"expected output {probe.expect_output_contains!r} not found", raw=out)
        return done("passed", "ssh_bash check matched", raw=out)

    if probe.driver in ("file_exists", "service_status"):
        m = next((x for x in parsed.spec.machines if x.id == probe.target), None)
        if m is None:
            return done("unable_to_verify", f"unknown target machine {probe.target!r}")
        if probe.driver == "file_exists":
            fpath = probe.params.get("path") or probe.params.get("file") or probe.params.get("file_path") or probe.command
            if not fpath:
                return done("unable_to_verify", "file_exists requires params.path")
            sub_cmd = f"Test-Path -LiteralPath '{fpath}'" if m.os.family == "windows" else f"test -e '{fpath}' && echo EXISTS"
            expect_txt = "True" if m.os.family == "windows" else "EXISTS"
        else:
            svc = probe.params.get("service") or probe.params.get("service_name") or probe.params.get("name") or probe.command
            if not svc:
                return done("unable_to_verify", "service_status requires params.service")
            sub_cmd = f"(Get-Service -Name '{svc}').Status" if m.os.family == "windows" else f"systemctl is-active '{svc}'"
            expect_txt = "Running" if m.os.family == "windows" else "active"
        sub_probe = probe.model_copy(
            update={
                "driver": "winrm_ps" if m.os.family == "windows" else "ssh_bash",
                "command": sub_cmd,
                "expect_output_contains": probe.expect_output_contains or expect_txt,
            }
        )
        return _default_probe_runner(sub_probe, parsed, lab_dir)

    return done("unable_to_verify", f"probe driver {probe.driver!r} requires agent/live verification")


class ValidationExecutor:
    """Runs 3-level validation (Infrastructure, Configuration, Scenario) for any LabSpec v2."""

    def __init__(
        self,
        lab_dir: Path,
        parsed: ParsedSpec,
        *,
        probe_runner: ProbeRunner | None = None,
    ) -> None:
        self.lab_dir = Path(lab_dir)
        self.parsed = parsed
        self._probe_runner = probe_runner or _default_probe_runner
        self._unreachable = False

    def _run_probe(self, probe: ValidationProbeSpec, parsed: ParsedSpec, lab_dir: Path) -> ProbeEvidence:
        if self._unreachable:
            return ProbeEvidence(
                probe_id=probe.id, level=probe.level, target=probe.target, driver=probe.driver,
                status="unable_to_verify", summary=LAB_UNREACHABLE,
            )
        ev = self._probe_runner(probe, parsed, lab_dir)
        if ev.status == "failed" and EFFECT_MISSING in ev.raw_output:
            reason = ev.raw_output.split(EFFECT_MISSING + ": ", 1)[-1].splitlines()[0]
            ev = ev.model_copy(update={"summary": f"step had no effect: {reason}"})
        return ev

    def run(self, *, phase: str = "ad_hoc") -> ValidationReport:
        spec = self.parsed.spec

        # 1. Infrastructure level: explicit criteria + default per-machine reachability & service ports
        infra_probes: list[ValidationProbeSpec] = list(spec.validation_criteria.infrastructure)
        existing_infra_ids = {p.id for p in infra_probes}
        for m in spec.machines:
            pid = f"infra-reach-{m.id}"
            if pid not in existing_infra_ids:
                infra_probes.append(
                    ValidationProbeSpec(
                        id=pid,
                        level="infrastructure",
                        target=m.id,
                        driver="reachability",
                        port=WINRM_PORT if m.os.family == "windows" else 22,
                        description=f"Verify management port reachable on {m.id}",
                    )
                )
            for svc in m.services:
                for port in svc.ports:
                    spid = f"infra-svc-{m.id}-{svc.name}-{port}"
                    if spid not in existing_infra_ids:
                        infra_probes.append(
                            ValidationProbeSpec(
                                id=spid,
                                level="infrastructure",
                                target=m.id,
                                driver="tcp_probe",
                                port=port,
                                description=f"Verify service {svc.name} listening on {m.id}:{port}",
                            )
                        )

        # No host answering means the tunnel (or the lab) is down, not that the lab is misconfigured.
        reach = {
            p.id: self._run_probe(p, self.parsed, self.lab_dir) for p in infra_probes if p.driver == "reachability"
        }
        self._unreachable = bool(reach) and all(e.status != "passed" for e in reach.values())
        infra_ev = [
            reach[p.id] if p.id in reach and not self._unreachable else self._run_probe(p, self.parsed, self.lab_dir)
            for p in infra_probes
        ]

        # 2. Configuration & 3. Scenario levels (global + per-vulnerability)
        config_ev = [self._run_probe(p, self.parsed, self.lab_dir) for p in spec.validation_criteria.configuration]
        scenario_ev = [self._run_probe(p, self.parsed, self.lab_dir) for p in spec.validation_criteria.scenario]

        vuln_results: list[VulnerabilityValidationResult] = []
        vuln_status_by_id: dict[str, ValidationStatus] = {}
        for v in spec.vulnerabilities:
            v_cfg_ev = [
                self._run_probe(p.model_copy(update={"level": "configuration"}), self.parsed, self.lab_dir)
                for p in (*v.validation.config_checks, *effect_probes(self.parsed, v))
            ]
            v_scn_ev = [
                self._run_probe(p.model_copy(update={"level": "scenario"}), self.parsed, self.lab_dir)
                for p in v.validation.scenario_checks
            ]
            config_ev.extend(v_cfg_ev)
            scenario_ev.extend(v_scn_ev)

            cfg_st = aggregate_statuses([e.status for e in v_cfg_ev]) if v_cfg_ev else "unable_to_verify"
            if any(e.probe_id.startswith("effect-") and e.status == "failed" for e in v_cfg_ev):
                cfg_st = "failed"  # the step did nothing: no declared probe can make up for that
            scn_st = aggregate_statuses([e.status for e in v_scn_ev]) if v_scn_ev else "unable_to_verify"
            evaluated = ([cfg_st] if v_cfg_ev else []) + ([scn_st] if v_scn_ev else [])
            ov = aggregate_statuses(evaluated) if evaluated else "unable_to_verify"
            vuln_status_by_id[v.id] = ov
            vuln_results.append(
                VulnerabilityValidationResult(
                    vulnerability_id=v.id,
                    config_status=cfg_st,
                    scenario_status=scn_st,
                    overall_status=ov,
                    evidence_ids=[e.probe_id for e in (*v_cfg_ev, *v_scn_ev)],
                    summary=f"config={cfg_st}, scenario={scn_st}",
                )
            )

        # Evaluate attack chain stages
        stages: list[StageValidationResult] = []
        for ch in spec.attack_chains:
            for st in ch.stages:
                vst = vuln_status_by_id.get(st.vulnerability_ref, "unable_to_verify")
                stages.append(
                    StageValidationResult(
                        chain_id=ch.id,
                        stage_id=st.id,
                        order=st.order,
                        vulnerability_ref=st.vulnerability_ref,
                        status=vst,
                        summary=f"stage {st.order} ({st.title}): {vst}",
                    )
                )

        all_ev = [*infra_ev, *config_ev, *scenario_ev]
        overall = aggregate_statuses([e.status for e in all_ev])
        passed = sum(1 for e in all_ev if e.status == "passed")
        failed = sum(1 for e in all_ev if e.status == "failed")
        unver = sum(1 for e in all_ev if e.status == "unable_to_verify")
        prefix = f"{LAB_UNREACHABLE} " if self._unreachable else ""
        summary = f"{prefix}overall={overall} ({passed}/{len(all_ev)} passed, {failed} failed, {unver} unable_to_verify)"

        report = ValidationReport(
            lab_id=spec.metadata.id,
            spec_hash=self.parsed.spec_hash,
            phase=phase,  # type: ignore[arg-type]
            overall_status=overall,
            infrastructure=infra_ev,
            configuration=config_ev,
            scenario=scenario_ev,
            vulnerabilities=vuln_results,
            stages=stages,
            summary=summary,
        )
        return report

    def save(self, report: ValidationReport, filename: str | None = None) -> Path:
        self.lab_dir.mkdir(parents=True, exist_ok=True)
        fname = filename or f"validation-{report.phase}.json"
        out = self.lab_dir / fname
        out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
        return out
