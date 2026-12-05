"""Canonical catalog of CrewAI agents in PurpleForge (engine-agnostic, zero crewai import).

Used by `/settings/agents` (per-agent provider + model assignment) and by
`AgentRunner` / Flows to resolve each CrewAI agent's own LLM independently.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CrewAgentInfo:
    name: str
    crew: str
    phase: str
    description: str


CREW_AGENTS: tuple[CrewAgentInfo, ...] = (
    CrewAgentInfo(
        name="lab_designer",
        crew="design_crew",
        phase="Diseño",
        description="Diseña la topología de red, hosts Windows/Linux, dominios AD y controles defensivos base.",
    ),
    CrewAgentInfo(
        name="ctf_designer",
        crew="design_crew",
        phase="Diseño",
        description="Diseña el escenario CTF, la narrativa, las vulnerabilidades conceptuales y las cadenas de ataque.",
    ),
    CrewAgentInfo(
        name="design_validator",
        crew="architect_crew",
        phase="Arquitectura",
        description="Valida la compatibilidad semántica entre vulnerabilidades diseñadas y controles defensivos.",
    ),
    CrewAgentInfo(
        name="spec_creator",
        crew="architect_crew",
        phase="Arquitectura",
        description="Genera la especificación declarativa LabSpec v2 independiente del proveedor cloud.",
    ),
    CrewAgentInfo(
        name="vuln_creator",
        crew="architect_crew",
        phase="Arquitectura",
        description="Compone cada vulnerabilidad a partir de las primitivas atómicas de catalog/primitives/.",
    ),
    CrewAgentInfo(
        name="lab_monitor",
        crew="validation_crew",
        phase="Despliegue",
        description="Ejecuta y monitoriza el primer despliegue (tras aprobación) y diagnostica causa raíz de fallos.",
    ),
    CrewAgentInfo(
        name="lab_validator",
        crew="validation_crew",
        phase="Validación",
        description="Ejecuta probes en vivo de 3 niveles (infraestructura, configuración y explotabilidad real).",
    ),
    CrewAgentInfo(
        name="lab_manager",
        crew="deploy_crew",
        phase="Modificación en caliente",
        description="Evalúa viabilidad y conflictos de cambios sobre un lab vivo y construye el ChangePlan (nunca ejecuta).",
    ),
    CrewAgentInfo(
        name="deploy_operator",
        crew="deploy_crew",
        phase="Modificación en caliente",
        description="Ejecuta el ChangePlan aprobado con herramientas deterministas tras la puerta de aprobación.",
    ),
    CrewAgentInfo(
        name="report_writer",
        crew="report_writer",
        phase="Reporting",
        description="Genera informes técnicos en Markdown/JSON basados exclusivamente en evidencia real.",
    ),
)

CREW_AGENTS_BY_NAME: dict[str, CrewAgentInfo] = {a.name: a for a in CREW_AGENTS}
