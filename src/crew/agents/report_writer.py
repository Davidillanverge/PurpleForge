"""Independent ``report-writer`` agent & structured Lab Guide generator.

Produces a complete, structured laboratory guide (Markdown) grounded strictly in
the lab's real ``spec.yml``, seed-derived secrets, ``deployment-profile.json``,
``terraform-outputs.json``, and execution/validation evidence.

Required guide sections (always present):
1. Resumen del laboratorio
2. Conexión con el laboratorio (paso a paso)
3. Arquitectura de red
4. Infraestructura: máquinas, servicios y cuentas locales
5. Cuentas de dominio, grupos, OUs y ACLs (con contraseñas)
6. Defensas y controles
7. Herramientas de BAS
8. Herramientas Blue Team
9. Guía de explotación (walkthrough, mitigación y flags)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from crewai import Agent, Crew, Process, Task

from crew.schemas import ReportOutput, ReportType
from crew.toolsets import report_writer_tools
from forge.core import WINDOWS_ADMIN_USERNAME, WINRM_AUTOMATION_USERNAME, WINRM_PORT
from forge.models import DeploymentProfile, ParsedSpec
from forge.secrets import derive_secrets
from forge.spec import load_spec

REQUIRED_SECTIONS = (
    "1. Resumen del laboratorio",
    "2. Conexión con el laboratorio",
    "3. Arquitectura de red",
    "4. Infraestructura: máquinas, servicios y cuentas locales",
    "5. Cuentas de dominio, grupos, OUs y ACLs",
    "6. Defensas y controles",
    "7. Herramientas de BAS",
    "8. Herramientas Blue Team",
    "9. Guía de explotación",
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
        gaps.append("spec.yml (no encontrado en generated/<lab_id>/spec.yml)")

    lab_name = spec.metadata.name if spec else lab_id
    title = f"Guía del Laboratorio — {lab_name} (`{lab_id}`)"
    lines: list[str] = [f"# {title}", ""]

    # ------------------------------------------------------------------ 1. Resumen
    lines.append("## 1. Resumen del laboratorio")
    lines.append("")
    lines.append(f"- **Lab ID**: `{lab_id}`")
    lines.append(f"- **Nombre**: {lab_name}")
    if spec and spec.metadata.description:
        lines.append(f"- **Descripción**: {spec.metadata.description}")
    if spec:
        lines.append(f"- **Dificultad**: `{spec.metadata.difficulty}` · **Semilla (`seed`)**: `{spec.metadata.seed}`")
        lines.append(f"- **Spec Hash**: `{parsed.spec_hash[:16]}...`")
    if profile:
        lines.append(
            f"- **Proveedor / Región**: `{profile.provider}` / `{profile.region}` · "
            f"**Auto-shutdown**: `{profile.auto_shutdown}` · **Alerta presupuesto**: `${profile.budget_alert_usd:.0f}`"
        )
    else:
        lines.append("- **Proveedor / Región**: *pendiente de despliegue (`deployment-profile.json` no generado)*")
    status = evidence.get("status") or ("deployed" if bastion_pub else "designed")
    lines.append(f"- **Estado del run**: `{status}` (`{report_type}`)")
    if spec:
        total_flags = sum(len(c.flags) for c in spec.attack_chains)
        lines.append(
            f"- **Alcance**: {len(spec.machines)} máquina(s), {len(spec.vulnerabilities)} vulnerabilidad(es), "
            f"{len(spec.attack_chains)} cadena(s) de ataque, {total_flags} flag(s)."
        )
    lines.append("")

    # ------------------------------------------------------------------ 2. Conexión
    lines.append("## 2. Conexión con el laboratorio")
    lines.append("")
    lines.append("El laboratorio está aislado en modo **`vpn-only`** (ninguna VM interna tiene IP pública). Sigue estos pasos para conectarte:")
    lines.append("")
    lines.append("### Paso 1 — Levantar el túnel WireGuard")
    lines.append("```bash")
    lines.append(f"cd generated/{lab_id}")
    lines.append("./start.sh   # o si ya está arrancado: sudo wg-quick up ./wg-client.conf")
    lines.append("```")
    if bastion_pub:
        lines.append(f"- **IP pública del bastión WireGuard**: `{bastion_pub}:51820`")
    else:
        lines.append("- **IP pública del bastión**: disponible en `terraform-outputs.json` tras ejecutar `./deploy.sh`.")
    if parsed:
        lines.append(f"- **IP privada del bastión**: `{parsed.bastion_ip}` (subred de gestión `{parsed.management_cidr}`)")
    lines.append("")
    lines.append("### Paso 2 — Verificar conectividad hacia las máquinas internas")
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
    lines.append("### Paso 3 — Acceso administrativo a las máquinas")
    if parsed and sec:
        win_ms = [m for m in parsed.spec.machines if m.os.family == "windows"]
        lin_ms = [m for m in parsed.spec.machines if m.os.family == "linux"]
        if win_ms:
            m0 = win_ms[0]
            ip0 = parsed.resolved_ips[m0.id]
            lines.append("```bash")
            lines.append(f"# RDP a {m0.id} ({ip0}):")
            lines.append(f"xfreerdp /v:{ip0} /u:Administrator /p:'{sec.get('admin_password', '')}' /cert:ignore")
            lines.append(f"# WinRM HTTPS ({WINRM_PORT}) con cuenta de automatización:")
            lines.append(f"evil-winrm -i {ip0} -S -P {WINRM_PORT} -u {WINRM_AUTOMATION_USERNAME} -p '{sec.get('ansible_password', '')}'")
            lines.append("```")
        if lin_ms:
            m0 = lin_ms[0]
            ip0 = parsed.resolved_ips[m0.id]
            lines.append("```bash")
            lines.append(f"# SSH a {m0.id} ({ip0}):")
            lines.append(f"ssh {WINDOWS_ADMIN_USERNAME}@{ip0}   # password: {sec.get('linux_ssh_password', '')}")
            lines.append("```")
    lines.append("")
    lines.append("### Paso 4 — Ciclo de vida (parar, restaurar, destruir)")
    lines.append("```bash")
    lines.append(f"cd generated/{lab_id}")
    lines.append("./stop.sh                  # Detener VMs para pausar coste")
    lines.append("./reset.sh --snapshot      # Restaurar al estado limpio pre-ataque")
    lines.append("./teardown.sh              # Destruir todo hasta coste-cero verificado")
    lines.append("```")
    lines.append("")

    # ------------------------------------------------------------------ 3. Arquitectura de red
    lines.append("## 3. Arquitectura de red")
    lines.append("")
    if parsed:
        net = parsed.spec.network
        lines.append(f"- **Aislamiento**: `{net.isolation}`")
        lines.append(f"- **Supernet**: `{net.supernet}` · **Gestión (Bastión)**: `{parsed.management_cidr}` (`{parsed.bastion_ip}`)")
        lines.append("")
        lines.append("### Segmentos de red")
        lines.append("| Segmento | CIDR | VLAN | Propósito |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for seg in net.segments:
            lines.append(f"| `{seg.id}` | `{seg.cidr}` | `{seg.vlan_id or '—'}` | {seg.purpose} |")
        lines.append("")
        if net.routing_rules:
            lines.append("### Reglas de enrutamiento / firewall inter-segmento")
            lines.append("| Origen | Destino | Protocolo | Puertos permitidos | Puertos denegados | Descripción |")
            lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
            for r in net.routing_rules:
                allow = ", ".join(str(p) for p in r.allowed_ports) or "—"
                deny = ", ".join(str(p) for p in r.denied_ports) or "—"
                lines.append(f"| `{r.from_segment}` | `{r.to_segment}` | `{r.protocol}` | `{allow}` | `{deny}` | {r.description or '—'} |")
            lines.append("")
    else:
        lines.append("*No hay spec cargado para detallar la red.*")
        lines.append("")

    # ------------------------------------------------------------------ 4. Infraestructura
    lines.append("## 4. Infraestructura: máquinas, servicios y cuentas locales")
    lines.append("")
    if parsed:
        lines.append("### Máquinas")
        lines.append("| Máquina | IP | SO | Rol | Segmento | Dominio | Servicios (puertos) |")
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
            lines.append("### Credenciales de administración / automatización")
            lines.append("| Cuenta | Uso | Contraseña |")
            lines.append("| :--- | :--- | :--- |")
            lines.append(f"| `Administrator` | Administrador Windows / Dominio | `{sec.get('admin_password', '')}` |")
            lines.append(f"| `{WINRM_AUTOMATION_USERNAME}` | Cuenta WinRM de Ansible | `{sec.get('ansible_password', '')}` |")
            lines.append(f"| `{WINDOWS_ADMIN_USERNAME}` | Cuenta SSH Linux | `{sec.get('linux_ssh_password', '')}` |")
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
            lines.append("### Cuentas locales por máquina")
            lines.append("| Máquina | Usuario | Contraseña | Política | Grupos |")
            lines.append("| :--- | :--- | :--- | :--- | :--- |")
            lines.extend(local_rows)
            lines.append("")
    else:
        lines.append("*No hay máquinas registradas en el spec.*")
        lines.append("")

    # ------------------------------------------------------------------ 5. Active Directory
    lines.append("## 5. Cuentas de dominio, grupos, OUs y ACLs")
    lines.append("")
    if parsed and parsed.spec.active_directory:
        ad = parsed.spec.active_directory
        for d in ad.domains:
            trust_str = f"{d.trust.type} ({d.trust.direction}) → `{d.trust.target}`" if d.trust else "Ninguno"
            lines.append(f"### Dominio `{d.fqdn}` (NetBIOS: `{d.netbios}` · Nivel funcional: `{d.functional_level}` · Trust: {trust_str})")
            if d.ous:
                lines.append("- **OUs**: " + ", ".join(f"`{ou}`" for ou in d.ous))
            lines.append("")
        if ad.principals.groups:
            lines.append("### Grupos de dominio")
            lines.append("| Grupo | Dominio | OU | Miembros | Descripción |")
            lines.append("| :--- | :--- | :--- | :--- | :--- |")
            for g in ad.principals.groups:
                mems = ", ".join(f"`{x}`" for x in g.members) or "—"
                lines.append(f"| `{g.name}` | `{g.domain}` | `{g.ou or '—'}` | {mems} | {g.description or '—'} |")
            lines.append("")
        if ad.principals.users:
            lines.append("### Usuarios de dominio (con contraseñas)")
            lines.append("| Usuario | Contraseña | Política | Grupos | SPNs | Flags AD | OU |")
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
            lines.append("### ACLs declaradas")
            lines.append("| Principal | Destino | Permisos |")
            lines.append("| :--- | :--- | :--- |")
            for a in ad.principals.acls:
                lines.append(f"| `{a.principal}` | `{a.target}` | `{', '.join(a.rights)}` |")
            lines.append("")
    else:
        lines.append("*Este laboratorio no incluye Active Directory (entorno workgroup / Linux).*")
        lines.append("")

    # ------------------------------------------------------------------ 6. Defensas y Controles
    lines.append("## 6. Defensas y controles")
    lines.append("")
    if parsed:
        d = parsed.spec.defense
        recon = parsed.reconciliation
        lines.append(f"- **Perfil defensivo**: `{d.profile}` · **Baseline**: `{d.hardening.baseline}` · **Política de conflictos**: `{d.on_conflict}`")
        lines.append("")
        if recon.resolved_controls:
            lines.append("### Controles efectivos (`pf_controls`)")
            scalar_controls = {k: v for k, v in sorted(recon.resolved_controls.items()) if not isinstance(v, dict)}
            nested_controls = {k: v for k, v in sorted(recon.resolved_controls.items()) if isinstance(v, dict)}
            if scalar_controls:
                lines.append("| Control | Estado / Valor |")
                lines.append("| :--- | :--- |")
                for k, v in scalar_controls.items():
                    lines.append(f"| `{k}` | `{v}` |")
                lines.append("")
            for k, sub in nested_controls.items():
                lines.append(f"#### Política detallada: `{k}`")
                for sub_k, sub_v in sub.items():
                    if isinstance(sub_v, dict):
                        pairs = ", ".join(f"`{ik}={iv}`" for ik, iv in sub_v.items())
                        lines.append(f"- **{sub_k}**: {pairs}")
                    else:
                        lines.append(f"- **{sub_k}**: `{sub_v}`")
                lines.append("")
        if recon.excluded_controls:
            lines.append("### Controles excluidos por reconciliación (para preservar vulnerabilidades)")
            for c in recon.excluded_controls:
                lines.append(f"- `{c.control}` (por `{c.vulnerability_id}`): {c.detail}")
            lines.append("")
        if d.edr:
            lines.append("### EDR configurado")
            for e in d.edr:
                settings_str = ", ".join(f"`{sk}={sv}`" for sk, sv in (e.settings or {}).items()) if isinstance(e.settings, dict) else f"`{e.settings}`"
                lines.append(f"- **`{e.product}`**: modo `{e.mode}`, objetivos `{e.targets}`" + (f" — {settings_str}" if settings_str else ""))
            lines.append("")
        if d.deception:
            lines.append(f"### Deception: `{d.deception}`")
            lines.append("")
    else:
        lines.append("*Sin información de defensas.*")
        lines.append("")

    # ------------------------------------------------------------------ 7. Herramientas de BAS
    lines.append("## 7. Herramientas de BAS (Breach & Attack Simulation)")
    lines.append("")
    bas = (profile.bas or {}) if profile else {}
    caldera = bas.get("caldera") if isinstance(bas.get("caldera"), dict) else None
    if caldera and caldera.get("enabled", True):
        lines.append("- **MITRE Caldera (agente Sandcat)**: **HABILITADO** (`08-bas.yml`)")
        lines.append(f"  - Configuración: `{json.dumps(caldera)}`")
        lines.append("  - Los agentes Sandcat se despliegan automáticamente en los hosts Windows del lab y reportan al servidor Caldera configurado en `PF_CALDERA_SERVER`.")
    else:
        lines.append("- **MITRE Caldera**: *No habilitado en `deployment-profile.json`.*")
        lines.append("  - Para activarlo, añade `\"bas\": {\"caldera\": {\"enabled\": true}}` en el perfil de despliegue y define `PF_CALDERA_SERVER` y `PF_CALDERA_GROUP`.")
    lines.append("")

    # ------------------------------------------------------------------ 8. Herramientas Blue Team
    lines.append("## 8. Herramientas Blue Team (Telemetría, SIEM y Detección)")
    lines.append("")
    tel = (profile.telemetry or {}) if profile else {}
    if tel:
        for k, v in sorted(tel.items()):
            lines.append(f"- **{k.upper()}**: `{json.dumps(v)}`")
    else:
        lines.append("- **Telemetría externa (Elastic SIEM / MDE / Cloudflare WARP)**: *No habilitada en `deployment-profile.json`.*")
    lines.append("- **Auditoría nativa Windows (`pf_controls`)**: activada para eventos de `Logon/Logoff` (4624/4625/4769), `Account Management` (4720/4728/4738), `Policy Change` (4719) y `Process Creation` (4688).")
    if parsed:
        mitres = sorted({t for v in parsed.spec.vulnerabilities for t in v.mitre_attack})
        if mitres:
            lines.append(f"- **Técnicas MITRE ATT&CK a monitorizar en este lab**: {', '.join(f'`{t}`' for t in mitres)}")
    lines.append("")

    # ------------------------------------------------------------------ 9. Guía de explotación
    lines.append("## 9. Guía de explotación")
    lines.append("")
    if parsed:
        vulns_by_id = {v.id: v for v in parsed.spec.vulnerabilities}
        if parsed.spec.attack_chains:
            for ch in parsed.spec.attack_chains:
                lines.append(f"### Cadena: {ch.name} (`{ch.id}` · dificultad `{ch.difficulty}`)")
                lines.append(f"- **Acceso inicial**: {ch.initial_access}")
                lines.append(f"- **Objetivo**: {ch.objective}")
                lines.append("")
                for st in sorted(ch.stages, key=lambda x: x.order):
                    v = vulns_by_id.get(st.vulnerability_ref)
                    lines.append(f"#### Etapa {st.order}: {st.title} (`{st.vulnerability_ref}`)")
                    if st.description:
                        lines.append(st.description)
                    if st.preconditions:
                        lines.append("- **Precondiciones**: " + "; ".join(st.preconditions))
                    if st.grants:
                        lines.append("- **Obtiene**: " + "; ".join(st.grants))
                    if v:
                        mitre = ", ".join(f"`{t}`" for t in v.mitre_attack) or "—"
                        lines.append(f"- **Severidad**: `{v.severity}` · **MITRE ATT&CK**: {mitre} · **Objetivo(s)**: {', '.join(f'`{t}`' for t in v.targets)}")
                        if v.steps:
                            lines.append("- **Configuración vulnerable inyectada**:")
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
                        lines.append(f"- **Mitigación recomendada**: {v.mitigate.summary}")
                    lines.append("")
                if ch.flags:
                    lines.append("#### Flags de la cadena")
                    lines.append("| Flag | Máquina | Ruta | Etapa | Valor |")
                    lines.append("| :--- | :--- | :--- | :--- | :--- |")
                    for fl in ch.flags:
                        val = sec.get("flags", {}).get(fl.id, "—")
                        lines.append(f"| `{fl.id}` | `{fl.machine}` | `{fl.path}` | `{fl.stage}` | `{val}` |")
                    lines.append("")
        elif parsed.spec.vulnerabilities:
            for v in parsed.spec.vulnerabilities:
                lines.append(f"### `{v.id}` — {v.name} (`{v.severity}`)")
                lines.append(f"- **Objetivos**: {', '.join(f'`{t}`' for t in v.targets)} · **MITRE**: {', '.join(f'`{t}`' for t in v.mitre_attack) or '—'}")
                lines.append(f"- **Mitigación**: {v.mitigate.summary}")
                lines.append("")
    else:
        lines.append("*No hay cadenas de ataque ni vulnerabilidades cargadas.*")
        lines.append("")

    # ------------------------------------------------------------------ 10. Evidencia / Diagnóstico (si aplica)
    if evidence.get("validation_report") or evidence.get("monitor_diagnosis") or evidence.get("error") or gaps:
        lines.append("## 10. Estado de validación / Diagnóstico")
        lines.append("")
        if evidence.get("error"):
            lines.append(f"- **Error registrado**: `{evidence['error']}`")
        if evidence.get("monitor_diagnosis"):
            diag = evidence["monitor_diagnosis"]
            if isinstance(diag, dict):
                lines.append(f"- **Categoría de fallo**: `{diag.get('failure_category')}` · **Causa raíz**: {diag.get('root_cause')}")
                if diag.get("suggested_fix"):
                    lines.append(f"- **Fix sugerido**: {diag['suggested_fix']}")
        if evidence.get("validation_report"):
            vr = evidence["validation_report"]
            if isinstance(vr, dict):
                lines.append(f"- **Validación global**: `{vr.get('overall_status')}` — {vr.get('summary', '')}")
        if gaps:
            lines.append("- **Evidencia pendiente / no verificada** (omitted, not invented): " + ", ".join(f"`{g}`" for g in sorted(set(gaps))))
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
            "Produce a comprehensive, well-structured Spanish Markdown laboratory guide strictly "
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
    sources = sorted(k for k, v in evidence.items() if v is not None)
    if parsed is not None:
        sources.append("spec.yml")
    if profile is not None:
        sources.append("deployment-profile.json")
    if tf_outputs:
        sources.append("terraform-outputs.json")

    markdown, gaps = _render_lab_guide_markdown(report_type, lab_id, evidence, parsed, secrets, profile, tf_outputs)
    lab_name = parsed.spec.metadata.name if parsed else lab_id
    title = f"Guía del Laboratorio — {lab_name} ({lab_id})"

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
    """Replace only '## 9. Guía de explotación' inside the deterministic baseline."""
    marker9 = "## 9. Guía de explotación"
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
    """Run the structured Lab Guide generator (deterministic sections 1-8 & 10, LLM-enriched section 9)."""
    baseline = render_deterministic_report(report_type, lab_id, evidence, repo_root=repo_root)
    if not use_llm or llm is None:
        return baseline

    # Single-shot, tool-free agent that ONLY enriches section 9 (Guía de explotación)
    # so sections 1-8 and 10 stay 100% deterministic, verbatim, and fast (~15s).
    agent = Agent(
        role="PurpleForge Exploitation Guide Writer",
        goal=(
            "Write a detailed, actionable Spanish '## 9. Guía de explotación' section "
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
            f"Reescribe y enriquece ÚNICAMENTE la sección `## 9. Guía de explotación` en español "
            f"para el laboratorio `{lab_id}`.\n\n"
            "REGLAS ESTRICTAS:\n"
            "- Devuelve SOLO el contenido Markdown de `## 9. Guía de explotación` (empezando por "
            "`## 9. Guía de explotación`), SIN texto introductorio ni resumen final y SIN repetir "
            "las secciones 1-8 ni la 10.\n"
            "- Conserva TODAS las etapas de cada cadena de ataque, los objetivos, las mitigaciones "
            "y la tabla final de flags con sus valores EXACTOS verbatim.\n"
            "- Para cada etapa, añade bloques ```bash``` con comandos concretos y realistas "
            "(ej. `curl`, `impacket-GetUserSPNs`, `bloodyAD`, `evil-winrm`, `hashcat`, `netexec`, "
            "`impacket-secretsdump`) usando las IPs, hostnames, dominio, usuarios, contraseñas y SPNs "
            "reales del contexto.\n"
            "- NO inventes máquinas, cuentas, credenciales ni flags que no aparezcan en el contexto.\n\n"
            f"Contexto real del laboratorio (ÚNICA fuente de verdad):\n```markdown\n{baseline.markdown[:18_000]}\n```"
        ),
        expected_output=(
            "Markdown limpio empezando exactamente por '## 9. Guía de explotación' con la guía "
            "paso a paso, comandos bash reales, mitigaciones y la tabla de flags exacta."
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
