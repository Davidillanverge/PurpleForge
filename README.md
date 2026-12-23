<div align="center">

# PurpleForge

**Agentic, Deterministic Purple-Team Cyber Range & CTF Lab Platform**

Design, compile, deploy, validate, hot-modify, and document isolated **Windows Active Directory & Linux** cybersecurity labs across **AWS, GCP, Azure, and Proxmox VE** — combining multi-agent **CrewAI** orchestration with a pure deterministic **Terraform + native Ansible** compiler.

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](#option-2-local-python-312-development)
[![FastAPI + HTMX](https://img.shields.io/badge/UI-FastAPI%20%2B%20HTMX%20%2B%20SSE-009688?logo=fastapi&logoColor=white)](#key-features)
[![CrewAI Flows](https://img.shields.io/badge/Orchestration-CrewAI%20Flows-7C3AED)](#multi-agent-architecture)
[![IaC](https://img.shields.io/badge/IaC-Terraform%20%2B%20Native%20Ansible-5C4EE5?logo=terraform&logoColor=white)](#deterministic-forge-v3-compiler)
[![License](https://img.shields.io/badge/Authorized%20Use-Isolated%20VPN--Only%20Labs-F59E0B)](#security--safety-invariants)

</div>

---

![PurpleForge Labs Dashboard](docs/images/ui-dashboard.png)

> **Authorized Use Only.** PurpleForge exclusively provisions network-isolated laboratories (accessible only over a dedicated WireGuard VPN bastion, with zero public IPs on internal VMs) for security training, Purple Team exercises, and authorized testing on infrastructure you own or are explicitly authorized to test.

---

## Table of Contents

- [Overview](#overview)
- [Quick Start](#quick-start)
  - [Option 1: Docker Compose (Recommended)](#option-1-docker-compose-recommended)
  - [Option 2: Local Python 3.12 (Development)](#option-2-local-python-312-development)
  - [Option 3: Deterministic `forge` CLI (No LLM Required)](#option-3-deterministic-forge-cli-no-llm-required)
  - [Option 4: MCP Server Mode (Claude Code / Cursor)](#option-4-mcp-server-mode-claude-code--cursor)
- [Key Features](#key-features)
  - [1. Five-Phase Guided Lab Creation & Checkpoint Resume](#1-five-phase-guided-lab-creation--checkpoint-resume)
  - [2. Fail-Closed Human Approvals (Deploy, Validation & Hot-Changes)](#2-fail-closed-human-approvals-deploy-validation--hot-changes)
  - [3. Self-Contained Lab Specs & Lifecycle Management](#3-self-contained-lab-specs--lifecycle-management)
  - [4. Structured 9-Section Lab Guide (Deterministic + LLM Exploitation Walkthrough)](#4-structured-9-section-lab-guide-deterministic--llm-exploitation-walkthrough)
  - [5. Per-Agent LLM Routing & Encrypted Multi-Provider Config](#5-per-agent-llm-routing--encrypted-multi-provider-config)
  - [6. Real-Time Streaming Logs & Observability](#6-real-time-streaming-logs--observability)
- [Multi-Agent Architecture](#multi-agent-architecture)
- [Deterministic Forge v3 Compiler](#deterministic-forge-v3-compiler)
- [Security & Safety Invariants](#security--safety-invariants)
- [Repository Structure](#repository-structure)
- [Development & Testing](#development--testing)

---

## Overview

Building realistic Active Directory and hybrid cyber ranges typically means stitching together brittle third-party repositories, hand-editing Terraform/Ansible, and spending hours debugging broken domain joins or mismatched defenses.

**PurpleForge** solves this by separating **creative reasoning & diagnostics** (10 specialized CrewAI agents across 4 crews) from **deterministic infrastructure compilation & execution** (`scripts/forge/`):

- **Natural-language to isolated cyber range**: Describe your target scenario (AD domain, member servers, IIS/Linux web apps, attack chains, Defender/EDR, Elastic SIEM, MITRE Caldera, CTF flags) and PurpleForge designs, validates attack/defense compatibility, compiles IaC, deploys, and documents the entire lab.
- **Zero third-party vendor submodules**: Native Ansible playbooks (`ansible.windows.*`, `pf_controls`) and offline WinRM HTTPS bootstrapping (`gp3` EBS volumes, parallel container builds, `strategy = free`) eliminate fragile external GitHub downloads and heavy vendor frameworks.
- **22 Atomic Vulnerability Primitives**: Vulnerabilities are composed from generic OS, Active Directory, network, and filesystem primitives (`create_file`, `set_ad_permission`, `configure_spn`, `add_group_member`, `exec_script`, etc.) rather than a rigid catalog of hardcoded exploits.
- **Self-Contained Lab Workspaces**: Every generated lab lives under `generated/<lab_id>/` with its own `spec.yml`, `deployment-profile.json`, Terraform/Ansible code, lifecycle scripts (`deploy.sh`, `start.sh`, `stop.sh`, `reset.sh`, `teardown.sh`), and `lab-report.md`.

---

## Quick Start

```bash
git clone https://github.com/Davidillanverge/PurpleForge.git
cd PurpleForge
```

### Option 1: Docker Compose (Recommended)

Starts the full stack (**FastAPI + HTMX Web UI + CrewAI + PostgreSQL 17 + Redis 7**) bound exclusively to `127.0.0.1:8000`:

```bash
# 1. Create environment configuration
cp .env.example .env

# 2. Generate the 3 required secrets and paste them into .env
python3 - <<'EOF'
import json, secrets
print("POSTGRES_PASSWORD=" + secrets.token_urlsafe(24))
print("PF_SECRET_KEY=" + secrets.token_urlsafe(48))
print("PF_API_TOKENS=" + json.dumps({secrets.token_urlsafe(32): "admin"}))
EOF

# 3. Build and start the stack
docker compose up -d --build
```

Open **`http://127.0.0.1:8000`** and sign in with the token printed in `PF_API_TOKENS`. Configure your LLM providers (`/settings/providers`), per-agent models (`/settings/agents`), and cloud/telemetry credentials (`/settings/integrations`) directly in the UI — all secrets are encrypted at rest with `PF_SECRET_KEY`.

> **Linux tip:** Set `PF_UID=$(id -u)` and `PF_GID=$(id -g)` in `.env` so files created in `./generated` match your host user.

### Option 2: Local Python 3.12 (Development)

CrewAI requires **Python 3.12** (`>=3.12,<3.14`):

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,app]" -c constraints.txt
```

Run locally with SQLite (development mode, auth disabled):

```bash
export PF_DATABASE_URL="sqlite+aiosqlite:///./pf.db"
export PF_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export PF_AUTH_DISABLED=true
export PF_AUTO_MIGRATE=true

uvicorn api.app:create_app --factory --app-dir src --reload --host 127.0.0.1 --port 8000
```

> Rebuild Tailwind CSS after editing templates in `src/ui/templates/`: `./src/ui/build_css.sh`.

### Option 3: Deterministic `forge` CLI (No LLM Required)

The Forge v3 compiler works completely standalone without any LLM or web service:

```bash
source .venv/bin/activate

# Compile a self-contained LabSpec v2 into Terraform + native Ansible + lifecycle scripts
forge generate generated/<lab_id>/spec.yml --profile profiles/aws-default.yml   # or profiles/gcp-default.yml

# Verify security, isolation, and budget guardrails before spending
forge guardrail generated/<lab_id>/spec.yml

# Deploy, validate, inspect drift, and manage lifecycle
forge deploy   generated/<lab_id>/spec.yml
forge validate generated/<lab_id>/spec.yml --phase post_deploy
forge state    generated/<lab_id>/spec.yml
forge stop     generated/<lab_id>/spec.yml
forge start    generated/<lab_id>/spec.yml
forge reset    generated/<lab_id>/spec.yml --snapshot
forge teardown generated/<lab_id>/spec.yml   # Destroys everything with zero-cost verification
```

### Option 4: MCP Server Mode (Antigravity CLI / Claude Code / Cursor / Any MCP Client)

Install the MCP extras into your Python 3.12/3.13 virtual environment:

```bash
pip install -e ".[app,mcp]" -c constraints.txt
```

- **Claude Code (project-local)**: [`.mcp.json`](.mcp.json) is preconfigured at the repository root and automatically picks `.venv-crew`, `.venv`, or system Python.
- **Antigravity CLI / Cursor / global MCP clients**: register the installed `purpleforge-mcp` entrypoint (works from any working directory; loads the repo's `.env` and resolves relative SQLite paths against the repo root automatically):

```json
{
  "mcpServers": {
    "purpleforge": {
      "command": "/path/to/PurpleForge/.venv-crew/bin/purpleforge-mcp",
      "env": {
        "PF_MCP_ACTOR": "antigravity-cli"
      }
    }
  }
}
```

The server exposes 18 tools (`lab_list`, `lab_status`, `approvals_pending`, `lab_create`, `lab_check`, `lab_compile`, `lab_generate`, `lab_design_start`, `lab_design_finish`, `lab_deploy`, `lab_stop`, `lab_start`, `lab_reset`, `lab_state`, `lab_teardown`, `lab_validate`, `primitives_list`, `primitive_schema`), resources (`lab://list`, `lab://{name}`), and agent prompts (`lab_designer`, `deploy_operator`, `purple_validator`). `lab_deploy` and `lab_teardown` always enforce the human approval gate in the dashboard (`PF_MCP_DASHBOARD_URL`, default `http://127.0.0.1:8000`).

---

## Key Features

### 1. Five-Phase Guided Lab Creation & Checkpoint Resume

Create a new lab either **from natural language** (AI-designed) or by **uploading an existing `spec.yml` / `spec.json`** (skips Design & Architecture agents and jumps straight to Deployment confirmation) with explicit cloud provider (**AWS, GCP, Azure, Proxmox VE**), region, daily auto-shutdown schedule, monthly budget alert threshold, and Telemetry/BAS toggles (**Elastic SIEM, Wazuh, MITRE Caldera, MDE, Cloudflare WARP**).

![New Lab Wizard](docs/images/ui-lab-create.png)

Every creation run progresses through **5 checkpointed phases** (**Design → Architecture → Deploy → Validation → Reporting**). If you want to iterate on a scenario, re-run reporting, or recover from a cloud error, you can resume directly from any saved checkpoint without re-running earlier phases.

![5-Phase Creation Pipeline & Checkpoints](docs/images/ui-lab-pipeline.png)

### 2. Fail-Closed Human Approvals (Deploy, Validation & Hot-Changes)

- **Deploy Confirmation (`phase_deploy`)**: Before provisioning any cloud resources, PurpleForge pauses and presents the exact topology, provider, region, estimated cost, and vulnerability list for human approval. Denying skips provisioning cleanly and proceeds to reporting.
- **Optional Validation (`phase_validation`)**: After deployment succeeds, PurpleForge asks whether to run the 3-level live validation probes over WireGuard (`✔ Confirm Validation` or `↷ Skip Validation`). Skipping marks validation as skipped, saves a checkpoint, and jumps straight to report generation.
- **Hot-Changes (`change_plan`)**: Live modifications (adding vulnerabilities, accounts, or defensive tweaks to a running lab) are planned by `lab_manager`, checked for conflicts, and require explicit approval before `deploy_operator` applies incremental Ansible plays.

### 3. Self-Contained Lab Specs & Lifecycle Management

Each lab page displays the full `lab-manifest-v2.json` summary (estimated hourly/daily/monthly cost, isolation mode, auto-shutdown, machines, vulnerabilities, defense reconciliation), token usage breakdown, and an auditable state-transition timeline.

![Lab Detail & Manifest](docs/images/ui-lab-detail.png)

From the dashboard or CLI, operators can **Deploy**, **Stop** (pause cloud compute costs), **Start**, **Reset** (re-apply Ansible or restore pre-attack AMI/snapshot), **Hot-Modify** (optionally attaching files the agent can read and copy to the VMs), or **Teardown** (verified zero-cost destruction).

#### Share a lab

**⇩ export** on the lab page (or `GET /api/labs/{id}/export`, or the CLI) downloads `<lab_id>-lab.tar.gz`, a package anyone can deploy in their own account without installing PurpleForge:

```bash
forge export generated/<lab_id>/spec.yml                  # -> ./<lab_id>-lab.tar.gz

# whoever receives it:
tar xzf <lab_id>-lab.tar.gz && cd <lab_id>-lab            # README.md has the steps
./lab.sh configure --provider aws --region eu-west-1      # optional: another cloud, or --no-telemetry
./lab.sh deploy
./lab.sh teardown
```

The package is compiled from `spec.yml` into a clean directory: it carries no Terraform state, keys, account ids or integration credentials. It keeps the lab's seed, so **its passwords and flags are the same as in your own lab**, and it includes `lab-report.md` (with your bastion's public IP removed) and a step-by-step guide to deploy it from a new AWS or GCP account (also the appendix of every lab report). Don't hand it to CTF players. `--new-passwords` exports it with different passwords and no report. Hot modifications that were never written to `spec.yml` are not included.

### 4. Structured 9-Section Lab Guide (Deterministic + LLM Exploitation Walkthrough)

PurpleForge automatically generates a complete operator & student guide (`generated/<lab_id>/lab-report.md`) rendered directly in the UI with a navigable table of contents:

![Generated 9-Section Lab Guide](docs/images/ui-lab-report.png)

The reporting engine uses a **hybrid deterministic + LLM design**:
- **Sections 1–8 & 10 (100% Deterministic)**: Generated directly from `spec.yml`, `derive_secrets()`, `deployment-profile.json`, and `terraform-outputs.json` — guaranteeing zero hallucinated IPs, passwords, OUs, SPNs, or flags:
  1. Lab Summary (metadata, seed, spec hash, cloud/budget, scope)
  2. Step-by-Step Lab Connection (WireGuard VPN, port checks, RDP/WinRM/SSH commands, lifecycle commands)
  3. Network Architecture (segments, CIDRs, inter-segment firewall matrix)
  4. Infrastructure (machines, OS, roles, exposed services, admin & local credentials)
  5. Active Directory Inventory (domain, OUs, groups, domain users with passwords, SPNs, ACLs)
  6. Defenses & Controls (`pf_controls`, Windows account/audit/Defender policies, reconciled exclusions, EDR)
  7. BAS Tools (MITRE Caldera / Sandcat agent configuration)
  8. Blue Team Tools (Elastic SIEM / Wazuh / MDE / Cloudflare WARP telemetry, Windows auditing, MITRE ATT&CK techniques to monitor)
  9. **Exploitation Guide (LLM-Enriched)**: A single-shot, tool-free LLM pass enriches Section 9 with concrete, runnable pentesting commands (`curl`, `evil-winrm`, `netexec`, `bloodyAD`, `impacket-GetUserSPNs`, `hashcat`, `impacket-secretsdump`) tailored to the lab's real hosts, credentials, and attack chains — with automatic fallback to the deterministic baseline if the LLM is unavailable.

### 5. Per-Agent LLM Routing & Encrypted Multi-Provider Config

Assign different LLM providers and models (OpenAI, Anthropic, Google Gemini, OpenRouter, NVIDIA NIM, Ollama, or any OpenAI-compatible endpoint) to each of the 10 CrewAI agents independently — for example, using a reasoning model for `lab_designer` and a fast model for `report_writer`.

![Per-Agent LLM Provider Routing](docs/images/ui-settings-agents.png)

### 6. Real-Time Streaming Logs & Observability

- **Live SSE Console**: Deployment (`deploy.sh`), Terraform, WireGuard, Ansible phases, retries, and errors stream line-by-line into the UI console with timestamps, **per-agent execution badges** (`lab_designer`, `spec_creator`, `lab_monitor`, `lab_validator`, etc.), and color-coded status levels (`OK`, `WARN`, `ERROR`, phase headers).
- **Token & Run Accounting**: Every CrewAI run records input/output token usage per lab and globally in the navbar.

---

## Multi-Agent Architecture

PurpleForge orchestrates **10 specialized agents** across **4 crews + an independent report writer** using two typed CrewAI `Flow` pipelines (`BuildLabFlow` and `OperateLabFlow`):

```mermaid
flowchart TD
    U["Operator / Web UI / API"] --> DC

    subgraph DC["1. design_crew (Conceptual Design)"]
        LD["lab_designer<br/>Network, VMs, AD & Defenses"] --> CD["ctf_designer<br/>Attack Chains, Narrative & Flags"]
    end

    DC --> AC

    subgraph AC["2. architect_crew (Spec & Primitives)"]
        DV["design_validator<br/>Attack vs Defense Compatibility"] --> SC["spec_creator<br/>LabSpec v2 YAML"] --> VC["vuln_creator<br/>Atomic Primitives Composition"]
    end

    DV -. "Critical conflicts<br/>(bounded retry)" .-> DC
    AC --> TR["Deterministic Forge v3 Compiler<br/>scripts/forge/translator.py<br/>LabSpec v2 -> Terraform + Native Ansible"]
    TR --> VCW

    subgraph VCW["3. validation_crew (Deploy & Live Probes)"]
        LM["lab_monitor<br/>ApprovalGate -> Deploy & Diagnostics"] --> LV["lab_validator<br/>Optional ApprovalGate -> 3-Level Probes"]
    end

    LM -. "spec_error / vuln_error<br/>(bounded repair)" .-> AC
    LV --> RW["report_writer<br/>Deterministic Guide + LLM Sec. 9"]
    LV --> LIVE["Running Lab<br/>(actual-state.json)"]

    LIVE <--> DEP

    subgraph DEP["4. deploy_crew (Live Operations & Hot-Changes)"]
        LMAN["lab_manager<br/>Feasibility & ChangePlan"] --> GATE{"ApprovalGate<br/>Fail-Closed"} --> DOP["deploy_operator<br/>Hot-Change / Infra / Teardown"]
    end

    DOP --> LV
```

| Crew | Agent | Responsibility | Tool Lane |
|---|---|---|---|
| `design_crew` | `lab_designer` | Designs network segments, Windows/Linux VMs, AD domains, and defensive posture. | Read-only + primitive catalog |
| `design_crew` | `ctf_designer` | Designs CTF narrative, conceptual vulnerabilities, attack chains, and flags. | Read-only + primitive catalog |
| `architect_crew` | `design_validator` | Validates semantic compatibility between vulnerabilities, services, firewall rules, and controls. | Read-only + primitive schemas |
| `architect_crew` | `spec_creator` | Writes `generated/<lab>/spec.yml` (`LabSpec v2`) and verifies schema parsing. | Scoped write (`generated/<lab>/`) |
| `architect_crew` | `vuln_creator` | Translates conceptual vulnerabilities into atomic primitive steps & validation probes. | Scoped write + primitive schemas |
| `validation_crew` | `lab_monitor` | Runs deployment behind `ApprovalGate` and classifies failures (`spec_error`, `vulnerability_error`, `translator_error`, `cloud_error`). | `forge` deploy/state + read-only |
| `validation_crew` | `lab_validator` | Executes optional 3-level live probes (infrastructure, configuration, scenario exploitability) over WireGuard. | `forge validate` + read-only probes |
| `deploy_crew` | `lab_manager` | Evaluates human hot-change requests against live state and produces a typed `ChangePlan`. | Read-only + drift inspection |
| `deploy_crew` | `deploy_operator` | Applies approved `ChangePlan` (incremental Ansible hot-change, infra update, or teardown). | `forge` + approved execution |
| *Independent* | `report_writer` | Generates the 9-section lab guide from deterministic artifacts and enriches Section 9 via LLM. | Tool-free single-shot enrichment |

---

## Deterministic Forge v3 Compiler

`scripts/forge/` compiles `generated/<lab_id>/spec.yml` + a provider profile (`profiles/aws-default.yml`, `profiles/gcp-default.yml`, `profiles/proxmox-default.yml`, etc.) into ready-to-run IaC with performance and reliability baked in:

- **Offline Windows Bootstrap**: `user_data` (AWS) and `sysprep-specialize-script-ps1` (GCP) enable WinRM HTTPS (self-signed cert + listener `5986` + firewall rule), RDP, and hostname configuration locally without relying on GitHub downloads or NAT race conditions.
- **Fast Storage, Cost-Minimal NAT & Parallel Execution**: `gp3` EBS volumes on AWS / `pd-balanced` disks + native Instance Schedule Policies on GCP, WireGuard NAT bastion (zero paid Cloud NAT / AWS NAT Gateway fees), `strategy = free` in Ansible, consolidated per-host playbooks (`02-artifacts.yml`, `05-vulnerabilities.yml`, `06-flags.yml`), and parallel Docker `pf-ansible` image startup during `terraform apply`.
- **3-Level Live Validation (`pywinrm` HTTPS `5986`)**: Deterministic infrastructure, configuration, and exploitability probes run over WireGuard using `pywinrm` Basic auth over HTTPS `5986` (matching Ansible's transport on both DCs and hardened member servers).
- **Native Hardening (`pf_controls`)**: Fast native Windows baseline hardening (`net accounts`, `auditpol`, UAC, `RestrictAnonymous`, Defender, SMB/LDAP signing) with automatic defense-vs-vulnerability conflict reconciliation (`exclude-control`).
- **Deterministic Secrets**: All passwords (domain admin, Ansible WinRM, SSH, local users, AD accounts) and CTF flags are deterministically derived from the lab `seed`, making environments reproducible and resettable.

---

## Security & Safety Invariants

1. **VPN-Only Network Isolation**: Internal lab VMs never receive public IP addresses; all access is routed through an isolated WireGuard bastion.
2. **Fail-Closed Human Approvals**: Any cloud provisioning, live validation, hot-change, or teardown requires explicit operator approval; missing approvers or timeouts default to **deny**.
3. **Strict Agent Sandboxing**: Planning and design agents have zero shell or cloud execution tools; file writes are path-jailed to the target lab directory.
4. **Encrypted Secrets at Rest**: LLM API keys, cloud credentials, and integration tokens are encrypted with `PF_SECRET_KEY` (Fernet) in the database and never logged.
5. **Cost Guardrails**: Mandatory daily auto-shutdown schedules, monthly budget alerts, and verified zero-cost `teardown.sh`.

---

## Repository Structure

```text
PurpleForge/
├── catalog/
│   └── primitives/            # 22 atomic vulnerability & configuration primitives
├── docs/
│   ├── images/                # UI screenshots used in documentation
│   └── runbooks/              # Operator deploy runbooks (AWS, GCP, Azure, Proxmox, Telemetry/BAS)
├── generated/                 # Self-contained per-lab workspaces (<lab_id>/spec.yml, Terraform, Ansible, lab-report.md)
├── profiles/                  # Cloud/hypervisor overlays (aws-default.yml, gcp-default.yml, proxmox-default.yml, ...)
├── scripts/
│   └── forge/                 # Deterministic Forge v3 compiler & CLI (models, spec, secrets, primitives, infra, ansible/)
├── src/
│   ├── api/                   # FastAPI routes, runner, approval gate, encrypted settings, lab report loader
│   ├── core/                  # Security subprocess streaming, checkpoints, events, state machine
│   ├── crew/                  # CrewAI Flows (build_flow, operate_flow), 4 crews, report_writer, toolsets
│   ├── db/                    # SQLAlchemy async models & Alembic migrations
│   ├── mcp_server/            # Optional MCP stdio server
│   └── ui/                    # HTMX + Tailwind dark terminal Web UI
├── templates/
│   ├── ansible/               # Native Ansible playbooks & pf_controls hardening role
│   ├── terraform/             # AWS, GCP, Azure, and Proxmox Terraform modules + WireGuard bastion cloud-init
│   └── deploy-*.sh.j2         # Lifecycle script templates (deploy, start, stop, reset, teardown)
├── tests/                     # Unit, API, cluster, and CrewAI architecture test suites
├── docker-compose.yml         # Full self-hosted stack (App + Postgres 17 + Redis 7)
└── pyproject.toml
```

---

## Development & Testing

```bash
source .venv/bin/activate

# Run API & cluster tests
pytest tests/app/test_api.py tests/app/test_cluster.py -q

# Compile a lab spec to a temporary output directory for dry-run inspection
forge generate generated/<lab_id>/spec.yml --profile profiles/aws-default.yml --out /tmp/pf-verify
```

---

<div align="center">
<sub>Built for Purple Teams, cyber range engineers, and security educators.</sub>
</div>
