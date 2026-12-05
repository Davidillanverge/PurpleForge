# PurpleForge — CLAUDE.md

PurpleForge diseña, compila, despliega, valida y gestiona dinámicamente
laboratorios de ciberseguridad y entornos CTF híbridos (**Windows Active
Directory + Linux**) en **AWS, Azure o Proxmox** a partir de especificaciones
declarativas `LabSpec v2` (`specs/<lab>.spec.yml`) + overlays de proveedor
(`DeploymentProfile` en `profiles/`).

Envuelve primitivas reutilizables fijadas en `vendor/` (`GOAD`, `Vulnerable-AD`,
`ansible-lockdown`) y `scripts/population.py` en vez de reinventar promoción de
AD ni hardening base.

- `README.md` — guía de uso y despliegue.
- `.claude/agents/README.md` — prompts de agentes usados por los CLI brains y MCP.
- `src/crew/` — **motor agéntico principal basado en CrewAI Flows + 4 Crews** (Python 3.12):
  - **`design_crew`**: `lab_designer` (infraestructura) → `ctf_designer` (contexto CTF, vulnerabilidades y cadenas coherentes).
  - **`architect_crew`**: `design_validator` (compatibilidad vulnerabilidades vs controles defensivos) → `spec_creator` (especificación del laboratorio) → `vuln_creator` (diseña vulnerabilidades componiendo primitivas atómicas de `catalog/primitives/`).
  - **`validation_crew`**: `lab_monitor` (primer despliegue detrás de `ApprovalGate` + diagnóstico de errores `spec_error` / `vulnerability_error` / `translator_error` con bucle acotado) → `lab_validator` (verifica configuración y explotabilidad real en 3 niveles).
  - **`deploy_crew`**: `lab_manager` (viabilidad de cambios humanos, conflictos y `ChangePlan` con primitivas; nunca ejecuta) → `deploy_operator` (ejecuta el plan aprobado con herramientas deterministas detrás de `ApprovalGate` fail-closed + `READONLY_BASH`).
  - **`report_writer`** independiente (solo evidencia real) + `llm_bridge.py` (resuelve `crewai.LLM` desde `ProviderConfig` del tenant en BD/UI o `.env`).
- `catalog/primitives/` — **catálogo de 22 primitivas genéricas atómicas** (`software`, `ad`, `windows`, `linux`, `filesystem`, `network`, `system`). Cero vulnerabilidades predefinidas: cada vulnerabilidad se construye componiendo primitivas.
- `src/core/` — contratos compartidos (`events.py`, `approvals.py`, `policies.py`, `security.py`, `outcomes.py`) consumidos por CrewAI, los CLI brains (`claude-subscription`, `copilot-subscription` sobre `src/agents/`), el servidor MCP (`src/mcp_server/`) y la API/BD (`src/api/`, `src/db/`).
- `scripts/forge/` — **traductor determinista puro (sin validación estática)** que convierte especificación + recetas de primitivas directamente en Terraform y Ansible:
  - `translator.py` — traductor puro (`load_spec_unvalidated`, `translate_lab`) sin validación estática de reglas de negocio ni conflictos.
  - `primitives/` — registro (`list_primitives`, `get_primitive`) y compilador determinista de primitivas (`compile_primitive_step`, `compile_primitive_rollback`) a tareas Ansible idempotentes.
  - `core.py` — rutas, constantes compartidas, `ENDPOINT_PROBES` (Windows + Linux), helpers de auto-shutdown y passwords.
  - `spec/` — `LabSpecV2`, `DeploymentProfile`, `SpecParser`, `reconcile_defense`.
  - `artifacts/` — `ArtifactResolver` con verificación SHA-256 y procedencia (infra/apps únicamente, estrictamente separado del dominio Red Team).
  - `infra/` — `ProviderBackend` (AWS / Azure / Proxmox), soporte Windows + Linux (`linux.tf`), `derive_v2_secrets` y scripts de ciclo de vida (`deploy.sh`, `teardown.sh`, `stop.sh`, `start.sh`, `restart.sh`, `reset.sh`, `rollback.sh`).
  - `config/` — compilador determinista de Ansible (`00-ad-topology.yml` → `01-base-*` → `02-services-apps.yml` → `02-artifacts.yml` → `03-ad-principals.yml` → `04-defense-hardening.yml` → `05-vulnerabilities.yml` → `06-flags.yml` → `07-telemetry.yml` → `08-bas.yml`) con drivers genéricos (`powershell`, `bash`, `ansible_tasks`, `file_template`, `registry`, `ad_declarative`) + `hot_change.py` (cambios incrementales y rollback).
  - `state/` — descubrimiento de estado real (`ActualStateSnapshot`) y cálculo de drift (`reconcile_states`).
  - `validation/` — `ValidationExecutor` de 3 niveles (`infrastructure`, `configuration`, `scenario`) y 4 estados (`passed`, `failed`, `partially_satisfied`, `unable_to_verify`).
  - `lifecycle.py` & `__init__.py` — CLI `forge` (`check`, `generate`, `guardrail`, `deploy`, `validate`, `state`, `stop`, `start`, `restart`, `reset`, `teardown`, `destroy`). **Nunca reimplementes la lógica determinista en prompts.**

## Reglas invariantes

1. **Aislamiento.** Ningún host vulnerable (Windows ni Linux) tiene IP pública ni
   RDP/WinRM/SSH a `0.0.0.0/0`. Todo acceso pasa por el bastión WireGuard en la
   subred de gestión (`network.isolation == "vpn-only"`). NSG/SG deny-by-default.
2. **Purple = ataque ∧ defensa.** Toda vulnerabilidad en `LabSpecV2` declara
   `mitigate.summary`, `mitre_attack`, `implementation` y `validation`. Los
   agentes de telemetría/BAS (`telemetry:` / `bas:` en `DeploymentProfile`)
   reciben credenciales solo en deploy-time.
3. **Reconciliación hardening ⟷ vulns.** Antes de generar, el hardening se
   cruza con las vulns (vía `neutralized_by`) y los conflictos se resuelven
   según `defense.on_conflict` (`warn` | `exclude-control` | `fail`). Nunca se
   aplica en silencio un control que anule una vulnerabilidad diseñada.
4. **Coste y ciclo de vida como código.** Todo `DeploymentProfile` exige
   `auto_shutdown` y `budget_alert_usd`. `terraform destroy` deja coste cero.
   Estado Terraform en backend remoto con locking (S3/DynamoDB o Azure Storage;
   local en Proxmox como relajación documentada).
5. **Determinismo.** `metadata.seed` deriva todos los secretos de infra, usuarios
   y flags (`derive_v2_secrets`). Regenerar produce artefactos idénticos sin
   reemplazar VMs.
6. **Uso autorizado.** Solo laboratorios aislados para pruebas autorizadas.

## Orden de despliegue

```
infra → topología AD (GOAD) → base OS/servicios/artefactos → población/principals AD →
hardening (ansible-lockdown + pf_controls + Defender AV) → convergencia replicación →
vulnerabilidades → flags → telemetría/BAS → SNAPSHOT del estado limpio
```

Hardening SIEMPRE antes de vulnerabilidades. El éxito de Terraform/Ansible nunca
se considera prueba suficiente de validez: la validación de 3 niveles
(`forge validate` / `lab-validator`) exige evidencia real.

## CLI determinista (`forge`)

```bash
forge check     specs/<lab>.spec.yml
forge generate  specs/<lab>.spec.yml [--profile profiles/aws-default.yml] [--provider aws|azure|proxmox] [--plan]
forge guardrail specs/<lab>.spec.yml
forge deploy    specs/<lab>.spec.yml
forge validate  specs/<lab>.spec.yml [--phase post_deploy|post_change|ad_hoc|final]
forge state     specs/<lab>.spec.yml
forge stop|start|restart|reset|teardown|destroy specs/<lab>.spec.yml
```

## Convenciones del repositorio

- **`specs/`** contiene únicamente `specs/schema/lab-spec-v2.schema.json` y los
  specs de referencia v2 (`citadel-hybrid.spec.yml`, `linux-webapp.spec.yml`).
  `generated/<lab>/` está gitignored y se regenera de forma determinista.
- **`profiles/`** contiene overlays `DeploymentProfile` independientes de la
  especificación del laboratorio (`aws-default.yml`, `azure-default.yml`,
  `proxmox-default.yml`).
- **`vendor/`** son submodules fijados (`GOAD`, `Vulnerable-AD`,
  `ansible-lockdown`). No se editan directamente; se envuelven desde
  `templates/` y `scripts/forge/config/compiler.py`.
- **Vulnerabilidades open-world**: no existe catálogo estático obligatorio; los
  agentes diseñan vulnerabilidades y cadenas de ataque directamente en
  `LabSpecV2` sin modificar el código fuente del motor.
