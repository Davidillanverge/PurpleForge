# PurpleForge — CLAUDE.md

PurpleForge compila un `lab-spec.yml` declarativo en automatización completa
(Terraform + Ansible + PowerShell) para desplegar laboratorios de Active
Directory instrumentados para Purple Team, en **Azure, AWS o Proxmox**.
Envuelve proyectos upstream fijados en `vendor/` (GOAD,
Vulnerable-AD, ansible-lockdown) en vez de reinventar despliegue/hardening de
Windows. La población ya no usa BadBlood: la genera `scripts/population.py`.

- `README.md` — uso.
- `.claude/agents/README.md` — definiciones de agentes (usadas por los CLI brains y MCP).
- `src/crew/` — **motor agéntico principal basado en CrewAI Flows + Crews** (Python 3.12):
  - `DesignFlow` + `crew-design` (`lab-designer` → `ctf-designer` → `spec-creator`) → genera `LabSpec v2` open-world, valida con `SpecParser`, genera Terraform/Ansible y produce reporte con `report-writer`.
  - `DeployFlow` + `crew-deploy` (`lab-validator` 3 niveles, `lab-manager` Desired vs Actual + `ChangePlan`, `deploy-operator` detrás de `ApprovalGate` fail-closed + `READONLY_BASH`) + `report-writer` independiente.
  - `llm_bridge.py`: resuelve `crewai.LLM` desde `ProviderConfig` del tenant en BD/UI (Anthropic / Gemini / Ollama, con fallback a `.env`).
- `src/core/` — contratos compartidos (`events.py`, `approvals.py`, `policies.py`, `security.py`, `outcomes.py`) consumidos por CrewAI, los CLI brains (`claude-subscription`, `copilot-subscription` sobre `src/agents/`), el servidor MCP (`src/mcp_server/`) y la API/BD (`src/api/`, `src/db/`).
- `scripts/forge/` — motor determinista:
  - **Arquitectura v2 open-world** (Windows + Linux, independiente de proveedor y sin catálogo obligatorio de vulnerabilidades): `spec/` (`LabSpecV2`, `DeploymentProfile`, `SpecParser`, `reconciler`), `artifacts/` (`ArtifactResolver` con SHA-256, separado del dominio Red Team), `infra/` (`ProviderBackend` AWS/Azure/Proxmox + `linux.tf`), `config/` (drivers genéricos `powershell`/`bash`/`file_template`/`registry`/`ad_declarative`/`ansible_tasks` + `hot_change.py`), `state/` (`ActualStateSnapshot` + `DriftReport`), `validation/` (`ValidationExecutor` 3 niveles: infra, config, escenario).
  - **Core determinista clásico**: `core`, `catalog`, `planning`, `render`, `lifecycle`, `validate`, `from_exercise` y `__init__` (CLI). **Nunca reimplementes la lógica determinista en prompts.**

## Reglas invariantes

1. **Aislamiento.** Ningún host vulnerable tiene IP pública ni RDP/WinRM a
   `0.0.0.0/0`. Todo acceso pasa por el bastión WireGuard en la subred de
   gestión. NSG/SG deny-by-default.
2. **Purple = ataque ∧ defensa.** Toda vuln del catálogo declara `mitigate` +
   `neutralized_by`. El lab se despliega siempre con su stack `defense:`, nunca
   solo la parte ofensiva. Alcance: **PREVENT/RESPOND/DETECT**. PREVENT/RESPOND =
   hardening + Defender AV + deception (`defense:`). DETECT = el bloque opcional
   `telemetry:` despliega y enrola **agentes** (elastic-agent/Fleet, WARP) en los
   hosts; los **backends, políticas y reglas los configura el operador** y sus
   credenciales son **deploy-time, no derivadas del seed** (la única excepción
   consciente a la independencia de cuenta). El harness NO hornea reglas ni mapea
   detección por-vuln: el bloque `detect`/`siem_rule` del schema de vulns sigue
   prohibido, y el bucle de cobertura de detección (matriz applied+exploitable+
   detected) es trabajo posterior — ver NON-AD-VULNS-ROADMAP.md 'Telemetry'.
3. **Reconciliación hardening ⟷ vulns.** Antes de generar, el hardening se
   cruza con las vulns (vía `neutralized_by`) y los conflictos se resuelven
   según `on_conflict` (`warn` | `exclude-control` | `fail`). Nunca se aplica en
   silencio un control que anule una vuln seleccionada.
4. **Coste y ciclo de vida como código.** Todo despliegue lleva `auto_shutdown`
   y `budget_alert_usd`. `terraform destroy` deja coste cero. Estado Terraform
   en backend remoto con locking (Azure Storage; local en Proxmox, relajación
   documentada), nunca en local para Azure.
5. **Determinismo.** `population.seed` se propaga a todo poblado/theming.
   Playbooks idempotentes.
6. **Uso autorizado.** Solo labs aislados para pruebas autorizadas. No genera
   nada dirigido a terceros sin autorización.

## Orden de despliegue (`/deploy`)

```
infra → topología AD → poblado/temática → hardening →
inyección de vulns (gaps) → EDR → SNAPSHOT del estado limpio
```

Hardening ANTES de inyectar vulns (los gaps ya reconciliados en el spec);
snapshot limpio ANTES de que `/validate` dispare cualquier ataque.

Determinista y sin IA: `forge generate` emite `deploy.sh`/`teardown.sh` en
`generated/<lab>/`, y `forge deploy` los ejecuta tras la puerta `guardrail`.
`site.yml` fija el orden hardening→vulns. `deploy.sh` encadena: `ensure_secrets`
(mintea admin/ansible) → backend de estado → auto-sizing (SKU más barato,
override `PF_VM_SIZE`) → `terraform apply` → túnel WireGuard → `site.yml`.
Validación: `forge validate --run`. Ciclo de vida: `forge stop` (apagado ordenado,
sin tocar el estado TF) / `forge start` (encendido + túnel + chequeo de
conectividad, sin `terraform apply`) / `forge reset` (reejecuta `site.yml` sobre
las VMs encendidas). Desmontaje: `forge teardown` (pide teclear el nombre del lab
o `--force`; tras un destroy verificado purga cachés y estado local).

> Nota: el snapshot de estado limpio se toma como último paso de `deploy.sh`
> (`snapshot_clean`, tras hardening+vulns y ANTES de cualquier ataque): un
> snapshot de disco por VM en Azure (`<lab>-<vm>-clean`) o `pf-clean` en Proxmox.
> `forge reset <spec> --snapshot` restaura ese estado (Azure: swap del disco OS desde el
> snapshot; Proxmox: `qm rollback`) para reiniciar entre ejercicios. `deploy.sh`
> y el paso de snapshot limpio ya se han ejercitado contra un despliegue real en
> AWS (crea un AMI por host Windows); `forge reset --snapshot` y `verify.yml` siguen
> renderizados pero sin ejercitar en vivo — trátalos con esa cautela.

## Convenciones del repositorio

- **`specs/`** es la única fuente de verdad editada a mano. `generated/<lab>/`
  es el resultado del harness: derivado, gitignored, regenerable con `forge
  generate`. Compartir un lab = compartir su `specs/<lab>.yml` (el determinismo
  garantiza artefactos idénticos, invariante #5).
- **`vendor/`** son submodules con versión fijada. No se editan; se envuelven
  desde `templates/` y las skills.
- **Añadir una vuln** = un `.yml` en `catalog/vulnerabilities/` con `mitigate`,
  `neutralized_by` y `mitre_attack` válido (sin bloque `detect`: la detección
  queda fuera de alcance). Debe validar contra
  `catalog/schema/vulnerability.schema.json`. Sin tocar el generador.
- **Independencia de cuenta.** La generación no hornea `subscription_id`/`tenant`;
  se resuelven al desplegar (`ARM_SUBSCRIPTION_ID` o login `az`). Estado remoto
  en storage account por-desplegador; región/SKU vía `PF_REGION`/`PF_VM_SIZE`/
  `PF_TFSTATE_RG` sin editar el spec.
- **Todos los secretos son deterministas del seed** (`ansible/inventory/
  group_vars/all/`): tanto las passwords de población (`population-secrets.yml`)
  como las dos llaves de infra (admin de dominio + ansible WinRM,
  `secrets.yml` / `secrets.auto.tfvars.json`, vía `derive_infra_secrets`) se
  derivan de `population.seed`. Por eso **el spec por sí solo reproduce el
  laboratorio completo** — todo lo que aparece en `lab-report.md` incluido — y
  regenerar es un no-op para Terraform (misma password siempre, sin reemplazo de
  VMs). `deploy.sh` no mintea nada: solo verifica que `generate` los produjo.
  Como `generated/` está gitignored, ningún secreto llega a git; compartir el
  spec basta para reproducirlos. Es aceptable porque el lab está aislado
  (invariante #1) y es de uso autorizado (invariante #6).
