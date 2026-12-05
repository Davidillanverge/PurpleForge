# PurpleForge

Plataforma agéntica y determinista para **diseñar, compilar, desplegar, validar y gestionar dinámicamente** laboratorios de ciberseguridad y entornos CTF híbridos (**Windows Active Directory + Linux**) en **AWS, Azure o Proxmox VE**.

PurpleForge combina:
1. **Arquitectura multi-agente en CrewAI Flows + 4 Crews** (`src/crew/`) para diseñar topologías, narrativas CTF, validar compatibilidad ataque/defensa, componer vulnerabilidades desde primitivas atómicas, diagnosticar fallos de despliegue y gestionar cambios en caliente.
2. **Catálogo de 22 primitivas atómicas genéricas** (`catalog/primitives/`): sin catálogo rígido de vulnerabilidades prefabricadas; cada vulnerabilidad se construye componiendo operaciones básicas de SO, AD, red y sistema de archivos.
3. **Traductor determinista puro sin validación estática** (`scripts/forge/translator.py`): convierte la especificación declarativa **`LabSpec v2`** (`specs/<lab>.spec.yml`) + un overlay de proveedor (`profiles/<provider>.yml`) directamente en artefactos **Terraform + Ansible + scripts de ciclo de vida**, envolviendo proyectos probados en `vendor/` (**GOAD**, **Vulnerable-AD**, **ansible-lockdown**).
4. **Servicio web autoalojado (FastAPI + HTMX + SSE)** con control de acceso por tokens, proveedores LLM y credenciales cloud cifradas por tenant, máquina de estados y **aprobaciones humanas obligatorias (fail-closed)** antes de cualquier cambio de infraestructura.

> **Solo uso autorizado.** PurpleForge despliega exclusivamente laboratorios aislados (acceso únicamente por túnel WireGuard) para formación, pruebas Purple Team y ejercicios en infraestructuras propias o explícitamente autorizadas.

---

## Tabla de contenidos

- [Despliegue rápido (Quick Start)](#despliegue-rápido-quick-start)
  - [Opción 1: Servicio completo con Docker Compose (recomendado)](#opción-1-servicio-completo-con-docker-compose-recomendado)
  - [Opción 2: Ejecución local en Python 3.12 (sin Docker)](#opción-2-ejecución-local-en-python-312-sin-docker)
  - [Opción 3: Solo CLI determinista (`forge`) sin IA](#opción-3-solo-cli-determinista-forge-sin-ia)
  - [Opción 4: Modo MCP (Claude Code / Cursor)](#opción-4-modo-mcp-claude-code--cursor)
- [Arquitectura general](#arquitectura-general)
- [Flujos de CrewAI (`src/crew/flows/`)](#flujos-de-crewai-srccrewflows)
  - [1. `BuildLabFlow` (creación, traducción y primer despliegue)](#1-buildlabflow-creación-traducción-y-primer-despliegue)
  - [2. `OperateLabFlow` (operación continua, cambios incrementales y teardown)](#2-operatelabflow-operación-continua-cambios-incrementales-y-teardown)
- [Crews y agentes](#crews-y-agentes)
- [Catálogo de primitivas atómicas (`catalog/primitives/`)](#catálogo-de-primitivas-atómicas-catalogprimitives)
- [Traductor determinista puro y CLI `forge`](#traductor-determinista-puro-y-cli-forge)
- [Validación en 3 niveles y reconciliación de estado](#validación-en-3-niveles-y-reconciliación-de-estado)
- [Despliegue en proveedores (AWS, Azure, Proxmox VE) e integraciones](#despliegue-en-proveedores-aws-azure-proxmox-ve-e-integraciones)
- [Modelo de seguridad e invariantes](#modelo-de-seguridad-e-invariantes)
- [API REST y cerebros disponibles](#api-rest-y-cerebros-disponibles)
- [Estructura del repositorio](#estructura-del-repositorio)
- [Desarrollo y tests](#desarrollo-y-tests)

---

## Despliegue rápido (Quick Start)

Clona el repositorio **con sus submódulos** (`vendor/` contiene GOAD, Vulnerable-AD y ansible-lockdown):

```bash
git clone --recurse-submodules <url-del-repo>
cd PurpleForge
# Si ya clonaste sin submódulos:
git submodule update --init --recursive
```

### Opción 1: Servicio completo con Docker Compose (recomendado)

Levanta la aplicación (**FastAPI + Web UI HTMX + CrewAI + Postgres 17 + Redis 7**) publicada únicamente en `127.0.0.1:8000`:

```bash
# 1. Crea tu .env a partir de la plantilla
cp .env.example .env

# 2. Genera los 3 secretos obligatorios y pégalos en .env
python3 - <<'EOF'
import json, secrets
print("POSTGRES_PASSWORD=" + secrets.token_urlsafe(24))
print("PF_SECRET_KEY=" + secrets.token_urlsafe(48))
print("PF_API_TOKENS=" + json.dumps({secrets.token_urlsafe(32): "admin"}))
EOF

# 3. Añade al menos una clave LLM en .env (o configúrala luego desde la UI en /settings/providers)
#    Por ejemplo: ANTHROPIC_API_KEY=...  o  GEMINI_API_KEY=...  o  Ollama local

# 4. Construye y arranca
docker compose up -d --build
```

Abre `http://127.0.0.1:8000` e inicia sesión con el token generado en `PF_API_TOKENS`.

- En Linux, si deseas que el contenedor escriba con tu mismo usuario en `./specs` y `./generated`, define `PF_UID=$(id -u)` y `PF_GID=$(id -g)` en `.env`.
- Desde la propia UI puedes configurar proveedores LLM (`/settings/providers`) y credenciales cloud/telemetría (`/settings/integrations`) cifradas con `PF_SECRET_KEY` y probar la conexión antes de desplegar.

### Opción 2: Ejecución local en Python 3.12 (sin Docker)

CrewAI requiere **Python 3.12** (`>=3.12,<3.14`):

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,app]" -c constraints.txt
```

Arranque rápido de desarrollo (SQLite local, sin autenticación solo para dev):

```bash
export PF_DATABASE_URL="sqlite+aiosqlite:///./pf.db"
export PF_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export PF_AUTH_DISABLED=true
export PF_AUTO_MIGRATE=true
# Proveedor LLM (ejemplo con Anthropic, Gemini u Ollama):
export PF_LLM_PROVIDERS="anthropic,ollama"
export ANTHROPIC_API_KEY="sk-ant-..."

uvicorn api.app:create_app --factory --app-dir src --reload --host 127.0.0.1 --port 8000
```

> Para compilar el CSS de Tailwind manualmente tras cambios en `src/ui/templates/`: `./src/ui/build_css.sh`.

### Opción 3: Solo CLI determinista (`forge`) sin IA

El traductor determinista funciona sin ningún LLM ni servicio web. Puedes probarlo inmediatamente con cualquiera de las dos especificaciones de referencia incluidas en `specs/`:

```bash
source .venv/bin/activate

# 1. Traducir un lab híbrido (Windows AD + Linux) para AWS
forge generate specs/citadel-hybrid.spec.yml --profile profiles/aws-default.yml

#    ...o un lab puro Linux webapp para Proxmox
forge generate specs/linux-webapp.spec.yml --profile profiles/proxmox-default.yml

# 2. Verificar invariantes de seguridad/aislamiento/presupuesto antes de gastar
forge guardrail specs/citadel-hybrid.spec.yml

# 3. Desplegar (requiere Terraform, Docker, WireGuard y credenciales del proveedor)
forge deploy specs/citadel-hybrid.spec.yml

# 4. Validar en 3 niveles (infraestructura, configuración, escenario)
forge validate specs/citadel-hybrid.spec.yml --phase post_deploy

# 5. Consultar estado real vs deseado (drift)
forge state specs/citadel-hybrid.spec.yml

# 6. Pausar / reanudar / restaurar / destruir a coste cero
forge stop specs/citadel-hybrid.spec.yml
forge start specs/citadel-hybrid.spec.yml
forge reset specs/citadel-hybrid.spec.yml            # re-aplica Ansible (o --snapshot)
forge teardown specs/citadel-hybrid.spec.yml         # destruye todo y verifica coste cero
```

### Opción 4: Modo MCP (Claude Code / Cursor)

Si prefieres usar tu propio cliente MCP (Claude Code / Cursor / Desktop) sin pagar API keys adicionales:

```bash
pip install -e ".[app,mcp]" -c constraints.txt
```

El repositorio incluye [`.mcp.json`](.mcp.json) ya configurado para levantar `python -m mcp_server` sobre `stdio`. Las herramientas `lab_deploy` y `lab_teardown` pasan por el mismo registro de ejecuciones, estado y política de seguridad.

---

## Arquitectura general

PurpleForge separa estrictamente el **razonamiento creativo/diagnóstico** (agentes CrewAI) de la **traducción y ejecución determinista** (`scripts/forge/`):

```mermaid
flowchart TD
    H["Usuario / API / Web UI"] --> DC

    subgraph DC["1. design_crew (Diseño conceptual)"]
        LD["lab_designer<br/>Topología, red, hosts, AD y defensas"] --> CD["ctf_designer<br/>Narrativa CTF, cadenas y flags"]
    end

    DC --> AC

    subgraph AC["2. architect_crew (Arquitectura y primitivas)"]
        DV["design_validator<br/>Compatibilidad vulns vs defensas"]
        SC["spec_creator<br/>Genera LabSpec v2 YAML"]
        VC["vuln_creator<br/>Compone vulns con primitivas"]
        DV --> SC --> VC
    end

    DV -. "Conflictos críticos<br/>(bucle acotado)" .-> DC

    AC --> TR["Traductor determinista puro<br/>scripts/forge/translator.py<br/>(SIN validación estática)<br/>LabSpec v2 -> Terraform + Ansible"]

    TR --> VCW

    subgraph VCW["3. validation_crew (Primer despliegue y validación)"]
        LM["lab_monitor<br/>ApprovalGate -> deploy + diagnóstico"] --> LV["lab_validator<br/>Sondas 3 niveles y explotabilidad"]
    end

    LM -. "spec_error / vulnerability_error<br/>(bucle acotado)" .-> AC
    LM -. "translator_error<br/>(parada inmediata)" .-> STOP["Escalado a ingeniería"]

    LV --> RW["report_writer<br/>Informe solo con evidencia real"]
    LV --> LIVE["Laboratorio en ejecución<br/>(actual-state.json)"]

    LIVE <--> DEP

    subgraph DEP["4. deploy_crew (Operación y cambios humanos)"]
        LMAN["lab_manager<br/>Viabilidad, conflictos y ChangePlan"] --> GATE{"ApprovalGate<br/>fail-closed"} --> DOP["deploy_operator<br/>Hot-change / infra / teardown"]
    end

    DOP --> LV
```

Principios clave de esta arquitectura:
- **Separación de responsabilidades**: ningún agente que diseña o planifica puede tocar infraestructura; el único que despliega o modifica máquinas pasa por `ApprovalGate` y comandos acotados.
- **Sin validación estática en el traductor**: `scripts/forge/translator.py` traduce fielmente lo que produjo `architect_crew` a Terraform y Ansible. La verificación real ocurre primero conceptualmente (`design_validator`) y después en ejecución real (`lab_monitor` + `lab_validator`).
- **Evidencia real obligatoria**: un exit code `0` de Terraform o Ansible **nunca** equivale a un laboratorio válido; `lab_validator` ejecuta sondas reales sobre el túnel WireGuard y `report_writer` solo puede citar evidencia persistida.

---

## Flujos de CrewAI (`src/crew/flows/`)

Toda la orquestación agéntica vive en dos `Flow` explícitos de CrewAI con estado tipado en Pydantic:

### 1. `BuildLabFlow` (creación, traducción y primer despliegue)

Definido en [`src/crew/flows/build_flow.py`](src/crew/flows/build_flow.py) (alias compatible: `DesignFlow`).

1. **`run_design`** (`design_crew`): `lab_designer` diseña la infraestructura (redes, VMs Windows/Linux, AD, controles defensivos) y `ctf_designer` crea un contexto CTF coherente (vulnerabilidades conceptuales, cadena de ataque y flags).
2. **`validate_design`** (`architect_crew.design_validator`): comprueba compatibilidad entre vulnerabilidades y defensas (hardening, firewall, servicios, dependencias de cadena).
   - Si hay conflictos irresolubles y quedan reintentos (`max_design_retries = 2`), realimenta los conflictos a `design_crew` y repite.
   - Si es compatible, continúa a la creación del spec.
3. **`architect_spec`** (`architect_crew.spec_creator` → `vuln_creator`):
   - `spec_creator` escribe `specs/<lab>.spec.yml` en formato `LabSpec v2`.
   - `vuln_creator` consulta el catálogo de primitivas (`pf_list_primitives`, `pf_get_primitive_schema`) y traduce cada vulnerabilidad conceptual en `steps:` compuestos de primitivas atómicas + sondas de validación.
4. **`translate`** (`scripts/forge/translator.py`): traduce el spec directamente a `generated/<lab>/` (Terraform + Ansible + scripts) sin validación estática.
   - Si `auto_deploy=False` (modo por defecto desde el botón *Design* de la UI), se detiene en estado `ready_for_approval` listo para revisión humana.
5. **`monitor_first_deploy`** (`validation_crew.lab_monitor`, cuando `auto_deploy=True`):
   - Pide aprobación humana en `ApprovalGate` (fail-closed) antes de desplegar.
   - Ejecuta el despliegue inicial y monitoriza errores.
   - Si falla, clasifica la causa raíz en `MonitorDiagnosis`:
     - `spec_error` o `vulnerability_error` → vuelve a `architect_crew` con el diagnóstico (hasta `max_remediation_retries = 2`).
     - `translator_error` → **parada inmediata** con reporte de bug del traductor (no entra en bucle infinito).
6. **`validate_exploitability`** (`validation_crew.lab_validator`): verifica que las vulnerabilidades están configuradas y son realmente explotables en los 3 niveles.
7. **`generate_report`** (`report_writer`): redacta el informe final estrictamente basado en evidencia real.

### 2. `OperateLabFlow` (operación continua, cambios incrementales y teardown)

Definido en [`src/crew/flows/operate_flow.py`](src/crew/flows/operate_flow.py) (alias compatible: `DeployFlow`). Modos soportados: `deploy`, `change`, `validate`, `teardown`.

1. **`discover_state`**: lee el `LabSpec v2` deseado, consulta el estado real (`actual-state.json` / outputs de Terraform) y calcula el `DriftReport`.
2. **`plan_change`** (`deploy_crew.lab_manager`): evalúa la viabilidad de la petición humana, analiza conflictos con las vulnerabilidades/defensas actuales y genera un `ChangePlan` tipado:
   - Si `feasible == False`, detiene el flujo devolviendo las razones y conflictos detectados.
   - Clasifica el cambio en `hot_change` (solo Ansible incremental sobre primitivas, sin tocar VMs), `infra_change` (Terraform + Ansible), `deploy`, `teardown` o `noop`.
3. **`approve_change`** (`ApprovalGate`): si `requires_human_approval == True` o el modo es `deploy`/`teardown`, exige aprobación humana explícita (fail-closed: sin aprobador o por timeout, se deniega).
4. **`execute_change`** (`deploy_crew.deploy_operator`): ejecuta exactamente el plan aprobado usando las herramientas deterministas (`forge`, compilación de hot-change, `READONLY_BASH` para inspección).
5. **`validate_post_change`** (`validation_crew.lab_validator`): tras `deploy`, `change` o `validate`, ejecuta las sondas de validación y genera evidencia actualizada.
6. **`generate_report`** (`report_writer`): emite el informe final con el estado antes/después y los resultados de las sondas.

---

## Crews y agentes

PurpleForge organiza **9 agentes especializados en 4 crews** más un **`report_writer` independiente**. Cada agente tiene un *toolset* estricto definido en [`src/crew/toolsets.py`](src/crew/toolsets.py):

| Crew | Agente | Responsabilidad | Herramientas permitidas (lane) |
|---|---|---|---|
| **`design_crew`** | `lab_designer` | Diseña la topología de red, VMs Windows/Linux, dominios AD y postura defensiva. | Solo lectura (`read_file`, `glob`, `grep`, `pf_list_primitives`) |
| **`design_crew`** | `ctf_designer` | Diseña narrativa CTF, vulnerabilidades conceptuales, cadenas de ataque y flags sobre la infra diseñada. | Solo lectura (`read_file`, `glob`, `grep`, `pf_list_primitives`) |
| **`architect_crew`** | `design_validator` | Comprueba compatibilidad entre vulnerabilidades, servicios, red y controles defensivos (`DesignValidationReport`). | Solo lectura (`read_file`, `glob`, `grep`, `pf_list_primitives`, `pf_get_primitive_schema`) |
| **`architect_crew`** | `spec_creator` | Crea el archivo `specs/<lab>.spec.yml` (`LabSpec v2`) y verifica el esquema base. | Lectura + escritura restringida a `specs/` + `pf_parse_spec` |
| **`architect_crew`** | `vuln_creator` | Construye cada vulnerabilidad componiendo primitivas de `catalog/primitives/` + sondas de validación. | Lectura + escritura restringida a `specs/` + catálogo de primitivas + `pf_parse_spec` |
| **`validation_crew`** | `lab_monitor` | Ejecuta el primer despliegue detrás de `ApprovalGate`, inspecciona logs y diagnostica `spec_error` / `vulnerability_error` / `translator_error`. | `forge` (con `ApprovalGate` + spec lock) + `READONLY_BASH` + lectura de estado/logs |
| **`validation_crew`** | `lab_validator` | Ejecuta validación en 3 niveles y confirma que las vulnerabilidades están aplicadas y son explotables. | `pf_validate_lab`, `pf_discover_state`, `READONLY_BASH`, lectura de evidencia |
| **`deploy_crew`** | `lab_manager` | Analiza viabilidad de cambios humanos, detecta conflictos con el lab activo y elabora el `ChangePlan`. **Nunca ejecuta.** | `pf_discover_state`, `pf_list_primitives`, `pf_get_primitive_schema`, `pf_parse_spec`, lectura |
| **`deploy_crew`** | `deploy_operator` | Ejecuta el `ChangePlan` aprobado (despliegue, hot-change, reconciliación o teardown). | `forge` (con `ApprovalGate` + spec lock), `pf_apply_hot_change`, `pf_discover_state`, `READONLY_BASH` |
| **Independiente** | `report_writer` | Redacta informes Markdown/JSON de diseño, despliegue, validación o cambio citando exclusivamente evidencia real. | Sin herramientas de mutación ni red (solo entrada de evidencia estructurada) |

---

## Catálogo de primitivas atómicas (`catalog/primitives/`)

PurpleForge **no tiene un catálogo de vulnerabilidades predefinidas**. En su lugar, expone **22 acciones primitivas genéricas y reutilizables** agrupadas en 7 categorías YAML bajo `catalog/primitives/`. El agente `vuln_creator` (o un autor humano) compone cualquier vulnerabilidad o misconfiguración encadenando estas primitivas, y `scripts/forge/primitives/compiler.py` las compila de forma determinista a tareas Ansible idempotentes (con soporte de rollback):

| Categoría | Primitivas | Descripción |
|---|---|---|
| **Software** (`software.yml`) | `install_software`, `configure_software` | Instalar paquetes/aplicaciones (Windows/Linux) y modificar su configuración. |
| **Active Directory** (`ad.yml`) | `create_user`, `create_group`, `add_group_member`, `set_ad_permission`, `configure_spn`, `configure_trust`, `configure_gpo`, `configure_adcs_template` | Operaciones atómicas sobre identidades, grupos, ACLs, SPNs, trusts, GPOs y plantillas ADCS. |
| **Windows** (`windows.yml`) | `modify_registry`, `configure_service`, `configure_firewall`, `create_scheduled_task` | Registro de Windows, servicios, reglas de firewall y tareas programadas. |
| **Linux** (`linux.yml`) | `create_local_user`, `configure_systemd_service`, `configure_cron` | Usuarios locales, unidades systemd y tareas cron. |
| **Filesystem** (`filesystem.yml`) | `create_file`, `set_file_permissions` | Crear/plantillar archivos y modificar permisos NTFS/POSIX. |
| **Network** (`network.yml`) | `expose_service`, `configure_dns` | Exponer puertos/servicios en red interna y configurar registros/zonas DNS. |
| **System** (`system.yml`) | `exec_script` | Válvula de escape auditada (PowerShell/Bash); exige el campo obligatorio `justification`. |

### Ejemplo de composición en `LabSpec v2`

```yaml
vulnerabilities:
  - id: svc-kerberoast
    name: Service account with weak password and SPN
    target: dc01
    mitre_attack: [T1558.003]
    steps:
      - primitive: create_user
        target: dc01
        params:
          username: svc_backup
          password_secret: svc_backup_pass
          ou: "OU=ServiceAccounts,DC=citadel,DC=local"
      - primitive: configure_spn
        target: dc01
        params:
          account: svc_backup
          spn: "MSSQLSvc/dc01.citadel.local:1433"
    mitigate:
      summary: "Use gMSA or 25+ char passwords and enforce AES-only Kerberos encryption."
    validation:
      - id: spn-present
        level: configuration
        driver: ldap_query
        target: dc01
        ldap_filter: "(&(objectClass=user)(sAMAccountName=svc_backup)(servicePrincipalName=*))"
        expect_non_empty: true
```

Consulta los ejemplos completos en [`specs/citadel-hybrid.spec.yml`](specs/citadel-hybrid.spec.yml) y [`specs/linux-webapp.spec.yml`](specs/linux-webapp.spec.yml), y el esquema formal en [`specs/schema/lab-spec-v2.schema.json`](specs/schema/lab-spec-v2.schema.json).

---

## Traductor determinista puro y CLI `forge`

`scripts/forge/translator.py` toma el spec YAML y un `DeploymentProfile` (`profiles/{aws,azure,proxmox}-default.yml`) y genera todo el árbol `generated/<lab>/` **sin realizar validación estática de reglas de negocio**:

- **Terraform** (`generated/<lab>/terraform/<provider>/`): VPC/VNet, NSG/SG deny-by-default, bastión WireGuard, VMs Windows y Linux (`linux.tf`), auto-shutdown (Azure/AWS) y outputs unificados (`hosts`, `windows_hosts`, `linux_hosts`, `lab_endpoints`).
- **Ansible** (`generated/<lab>/ansible/`): `ansible.cfg`, inventario, `secrets.yml` derivados determinísticamente desde `metadata.seed`, y `site.yml` con orden estricto:

```text
00-ad-topology.yml          (promoción de bosques/dominios/trusts vía vendor/GOAD)
  → 01-base-windows/linux   (configuración base de SO)
  → 02-services-apps.yml    (roles de servidor y aplicaciones)
  → 02-artifacts.yml        (artefactos verificados por SHA-256)
  → 03-ad-principals.yml    (población temática determinista: scripts/population.py)
  → 04-defense-hardening.yml (ansible-lockdown CIS/STIG + pf_controls + Defender AV + deception)
  → convergencia de replicación AD
  → 05-vulnerabilities.yml  (compilado desde catalog/primitives/)
  → 06-flags.yml            (colocación de flags CTF)
  → 07-telemetry.yml        (opcional: Elastic Agent, Cloudflare WARP, MDE)
  → 08-bas.yml              (opcional: MITRE Caldera sandcat)
  → snapshot de estado limpio
```

> **Hardening siempre antes que vulnerabilidades.** Así los controles base quedan aplicados y las brechas diseñadas sobreviven de forma controlada y explícita.

### Referencia rápida del CLI `forge`

| Comando | Qué hace |
|---|---|
| `forge check <spec>` | Valida la estructura del `LabSpec v2` contra el schema JSON/Pydantic. |
| `forge generate <spec> [--profile <p>] [--provider aws\|azure\|proxmox] [--plan]` | Traductor determinista puro: genera Terraform, Ansible y scripts en `generated/<lab>/`. |
| `forge guardrail <spec>` | Verifica invariantes de seguridad (aislamiento VPN-only, presupuesto, auto-shutdown, backend remoto). |
| `forge deploy <spec>` | Ejecuta `./generated/<lab>/deploy.sh` detrás del guardrail (infra + túnel + Ansible + snapshot). |
| `forge validate <spec> [--phase post_deploy\|post_change\|ad_hoc\|final]` | Ejecuta las sondas de validación en 3 niveles y escribe el reporte de evidencia. |
| `forge state <spec>` | Descubre el estado real (`actual-state.json`) y muestra el `DriftReport` frente al spec. |
| `forge stop <spec>` / `forge start <spec>` | Apaga/enciende las VMs sin tocar el estado de Terraform (coste mínimo mientras está parado). |
| `forge restart <spec>` | Reinicia todas las VMs del laboratorio. |
| `forge reset <spec> [--snapshot]` | Re-ejecuta Ansible sobre las VMs encendidas o restaura el snapshot limpio (`--snapshot`). |
| `forge teardown <spec>` (`destroy`) | Pide confirmación (o `--force`), destruye toda la infraestructura a coste cero y limpia cachés locales. |

---

## Validación en 3 niveles y reconciliación de estado

El motor de validación ([`scripts/forge/validation/executor.py`](scripts/forge/validation/executor.py)) evalúa cada laboratorio en tres niveles independientes:

1. **`infrastructure`**: conectividad sobre el túnel WireGuard, puertos expuestos y aislamiento (`reachability`, `tcp_probe`, `port_isolation`).
2. **`configuration`**: estado real de servicios, archivos, LDAP, comandos WinRM/SSH (`service_status`, `file_exists`, `ldap_query`, `winrm_ps`, `ssh_cmd`, `http_probe`).
3. **`scenario`**: verificación de cadena de ataque y explotabilidad real declarada en el spec.

Cada sonda y vulnerabilidad devuelve exactamente uno de 4 estados:
- `passed` — confirmado con evidencia real.
- `failed` — la comprobación falló.
- `partially_satisfied` — parte de las sondas pasaron y otras fallaron o no pudieron verificarse.
- `unable_to_verify` — faltan prerrequisitos (p. ej. librería o túnel) y **nunca** se maquilla como éxito.

Además, `scripts/forge/state/` descubre el estado real en `generated/<lab>/actual-state.json` y calcula el drift (`reconcile_states`), permitiendo a `lab_manager` aplicar **hot-changes** incrementales (`scripts/forge/config/hot_change.py`) con playbooks de aplicación y rollback sin reconstruir las máquinas virtuales.

---

## Despliegue en proveedores (AWS, Azure, Proxmox VE) e integraciones

### Prerrequisitos del host de despliegue

- `terraform >= 1.5`, `docker`, `wireguard-tools`, `openssl`, `curl`, `python3.12`.
- Opcionales para sondas live: `nxc`/`netexec` (WinRM) y `ldap3` (incluido en `pyproject.toml`).
- `sudo` sin contraseña solo para levantar/bajar el túnel WireGuard:
  ```bash
  echo "$USER ALL=(root) NOPASSWD: /usr/bin/wg, /usr/bin/wg-quick" \
    | sudo tee /etc/sudoers.d/pf-wireguard && sudo chmod 440 /etc/sudoers.d/pf-wireguard
  ```

### Proveedores soportados y runbooks

| Proveedor | Configuración rápida | Runbook detallado |
|---|---|---|
| **AWS** | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION` (o `AWS_PROFILE`) + `profiles/aws-default.yml` | [`AWS-DEPLOY-RUNBOOK.md`](AWS-DEPLOY-RUNBOOK.md) |
| **Azure** | `az login` o Service Principal (`ARM_TENANT_ID`, `ARM_SUBSCRIPTION_ID`, `ARM_CLIENT_ID`, `ARM_CLIENT_SECRET`) + `profiles/azure-default.yml` | [`AZURE-DEPLOY-RUNBOOK.md`](AZURE-DEPLOY-RUNBOOK.md) |
| **Proxmox VE** | `PROXMOX_VE_ENDPOINT`, `PROXMOX_VE_API_TOKEN` + `host.auto.tfvars.json` + `profiles/proxmox-default.yml` | [`PROXMOX-DEPLOY-RUNBOOK.md`](PROXMOX-DEPLOY-RUNBOOK.md) y [`IMAGES-AND-TEMPLATES.md`](IMAGES-AND-TEMPLATES.md) |

### Telemetría (DETECT) y BAS opcionales

Configurables en `.env` o directamente desde la Web UI en **`/settings/integrations`** (los valores de la UI prevalecen por campo sobre `.env` y se cifran en reposo con `PF_SECRET_KEY`):

- **Elastic Agent / Fleet SIEM**: `PF_FLEET_URL`, `PF_FLEET_ENROLLMENT_TOKEN` → [`TELEMETRY-DEPLOY-RUNBOOK.md`](TELEMETRY-DEPLOY-RUNBOOK.md)
- **Cloudflare WARP (SWG)**: `PF_CLOUDFLARE_TEAM`, `PF_CLOUDFLARE_ENROLL_CLIENT_ID`, `PF_CLOUDFLARE_ENROLL_CLIENT_SECRET`
- **Microsoft Defender for Endpoint**: `MDE_WIN_ONBOARDING_PATH` (o carga del script `.cmd` desde la UI)
- **MITRE Caldera (BAS)**: `PF_CALDERA_SERVER`, `PF_CALDERA_GROUP` → [`BAS-DEPLOY-RUNBOOK.md`](BAS-DEPLOY-RUNBOOK.md)

---

## Modelo de seguridad e invariantes

1. **Aislamiento estricto (`vpn-only`)**: ningún host vulnerable (Windows ni Linux) tiene IP pública ni puertos RDP/WinRM/SSH abiertos a `0.0.0.0/0`. Todo el tráfico entra por el bastión WireGuard con NSG/SG deny-by-default.
2. **Fail-closed `ApprovalGate`**: todo despliegue, cambio de infraestructura, teardown o comando no estrictamente de solo lectura exige aprobación humana firmada. Sin aprobador o al expirar el timeout → **denegado**.
3. **Spec Lock**: las llamadas a `forge` desde cualquier agente quedan fijadas al spec de su laboratorio (se rechazan `--out-dir` y `--skip-guardrail`).
4. **Aislamiento de credenciales**: las claves LLM nunca llegan a subprocesos de herramientas; las credenciales cloud/telemetría solo se inyectan en las rutas de despliegue; `.env`, `*.pem` y `.git/` están bloqueados por `PathGuard`.
5. **Determinismo y coste controlado**: `metadata.seed` deriva contraseñas y flags de forma reproducible; todos los perfiles exigen `auto_shutdown` y `budget_alert_usd`; `forge teardown` deja coste cero.
6. **Seguridad web**: Bearer tokens (≥ 24 caracteres) o cookies `HttpOnly`/`SameSite=Strict` con CSRF double-submit, CSP estricta (`script-src 'self'`), output de agentes siempre escapado y Postgres/Redis aislados en red interna Docker.

---

## API REST y cerebros disponibles

### Cerebros (`PF_AGENT_BRAIN` o selector por ejecución en la UI)

- **`crewai`** *(por defecto)*: ejecuta los 4 crews y flows de CrewAI usando los proveedores LLM del tenant configurados en BD/UI (`anthropic`, `gemini`, `ollama`) con failover, retry-after y cooldown automático, o las variables de `.env`.
- **`claude-subscription`**: CLI headless de Claude Code con suscripción personal (solo entornos de un único usuario).
- **`copilot-subscription`**: CLI headless de GitHub Copilot con asiento personal.

### Endpoints principales

| Grupo | Endpoints |
|---|---|
| **Salud** | `GET /healthz`, `GET /readyz` |
| **Laboratorios** | `GET/POST /api/labs`, `GET/PATCH/DELETE /api/labs/{id}`, `POST /api/labs/{id}/check`, `POST /api/labs/{id}/generate`, `POST /api/labs/{id}/forge/{action}`, `GET /api/labs/{id}/state`, `GET /api/labs/{id}/reports` |
| **Agentes y ejecuciones** | `GET /api/agents`, `GET /api/brains`, `POST/GET /api/runs`, `GET /api/runs/{id}/stream` (SSE), `POST /api/runs/{id}/cancel` |
| **Aprobaciones** | `GET /api/approvals`, `POST /api/approvals/{id}/decision` |
| **Configuración** | `GET/PUT/DELETE /api/providers/{name}`, `POST /api/providers/{name}/test`, `GET/PUT/DELETE /api/integrations/{name}`, `POST /api/integrations/{name}/test`, `GET /api/usage` |

Agentes registrados en [`src/api/registry.py`](src/api/registry.py): `lab-designer`, `deploy-operator`, `deploy-operator-teardown`, `lab-manager`, `purple-validator` y `report-writer`.

---

## Estructura del repositorio

```text
PurpleForge/
├── CLAUDE.md                        # Reglas invariantes y convenciones del repositorio
├── README.md                        # Esta guía
├── pyproject.toml / constraints.txt # Dependencias fijadas y entrypoints (`forge`, `purpleforge-mcp`)
├── Dockerfile / docker-compose.yml  # Despliegue containerizado (app + Postgres + Redis)
├── .env.example                     # Plantilla completa de variables (servicio, LLMs, cloud, telemetría)
├── *-DEPLOY-RUNBOOK.md              # Runbooks de AWS, Azure, Proxmox, Telemetría, BAS e imágenes
│
├── catalog/
│   ├── primitives/                  # 22 primitivas atómicas (software, ad, windows, linux, filesystem, network, system)
│   ├── defense/                     # Perfiles defensivos, hardening (CIS/STIG) y EDR
│   └── themes/                      # Vocabularios temáticos para población AD determinista
│
├── specs/
│   ├── schema/lab-spec-v2.schema.json
│   ├── citadel-hybrid.spec.yml      # Ejemplo híbrido Windows AD + Linux
│   └── linux-webapp.spec.yml        # Ejemplo Linux webapp
│
├── profiles/                        # Overlays DeploymentProfile (aws-default, azure-default, proxmox-default)
│
├── scripts/
│   ├── population.py                # Generador determinista de OUs, usuarios, grupos y ACLs
│   └── forge/                       # Traductor determinista puro y motor CLI v2
│       ├── translator.py            # Traductor sin validación estática (LabSpec v2 -> Terraform + Ansible)
│       ├── primitives/              # Registro y compilador de primitivas a tareas Ansible
│       ├── spec/                    # Modelos LabSpecV2, parser y reconciliación defensa <-> vulns
│       ├── infra/                   # Generador Terraform (AWS, Azure, Proxmox; Windows + Linux) y scripts
│       ├── config/                  # Compilador Ansible, drivers genéricos y hot-changes
│       ├── artifacts/               # Resolución de artefactos de infra/apps con SHA-256
│       ├── state/                   # Descubrimiento de estado real y cálculo de drift
│       ├── validation/              # Ejecutor de sondas en 3 niveles
│       └── lifecycle.py             # Ejecución de deploy/start/stop/restart/reset/teardown
│
├── src/
│   ├── crew/                        # Motor agéntico CrewAI (Python 3.12)
│   │   ├── flows/                   # BuildLabFlow y OperateLabFlow
│   │   ├── crews/                   # design_crew, architect_crew, validation_crew, deploy_crew
│   │   ├── agents/                  # report_writer independiente
│   │   ├── tools/                   # Herramientas tipadas (primitivas, engine, forge, bash read-only, archivos)
│   │   ├── toolsets.py              # Lanes estrictos por rol
│   │   ├── schemas.py               # Contratos Pydantic entre agentes
│   │   ├── llm_bridge.py            # Puente CrewAI <-> ProviderConfig (BD/UI y .env)
│   │   └── adapter.py               # Entrypoints consumidos por la API
│   ├── core/                        # Contratos compartidos (events, approvals, policies, security, outcomes)
│   ├── llm/                         # Pool LLM multi-proveedor con failover/cooldown
│   ├── api/                         # FastAPI, runner, SSE, broker Redis, integraciones, registry
│   ├── ui/                          # Interfaz web Jinja2 + HTMX + Tailwind CSS
│   ├── db/                          # Modelos SQLAlchemy 2.0 async, FSM de labs y migraciones Alembic
│   ├── agents/                      # Soporte para CLI brains (claude-subscription, copilot-subscription)
│   └── mcp_server/                  # Servidor FastMCP sobre stdio
│
├── templates/                       # Plantillas Terraform (aws/azure/proxmox), Ansible y scripts .sh.j2
├── vendor/                          # Submódulos fijados: GOAD, Vulnerable-AD, ansible-lockdown
├── tests/                           # Suite de pruebas (motor v2, arquitectura CrewAI, API/UI/DB/cluster)
└── generated/                       # (gitignored) Artefactos generados por laboratorio
```

---

## Desarrollo y tests

```bash
source .venv/bin/activate

# Suite completa (326 tests: motor v2, primitivas, traductor, 4 crews, flows, API, DB, UI, cluster, MCP)
pytest

# Linter, formato y chequeo de tipos
ruff check . && ruff format --check .
mypy

# Formato de plantillas Terraform
terraform fmt -check -recursive templates/terraform
```

### Estado actual

- **Verificado automáticamente**: traductor determinista puro, catálogo de 22 primitivas y su compilador Ansible, CLI `forge` v2, estado/drift/hot-changes, validación en 3 niveles, API/UI/DB/SSE/Approvals, y cableado completo de las 4 crews + 2 flows (326/326 tests pasando).
- **Pendiente de prueba E2E en vivo**: ejecución completa de las 4 crews contra un LLM en producción y despliegue completo de los playbooks generados desde primitivas sobre infraestructura real en AWS/Azure/Proxmox (las primeras ejecuciones reales deben revisarse con el mismo cuidado que cualquier primer despliegue, apoyándose en los runbooks de cada proveedor).
