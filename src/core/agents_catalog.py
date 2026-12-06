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
        phase="Design",
        description="Designs network topology, Windows/Linux hosts, AD domains, and baseline defensive controls.",
    ),
    CrewAgentInfo(
        name="ctf_designer",
        crew="design_crew",
        phase="Design",
        description="Designs the CTF scenario, narrative, conceptual vulnerabilities, and attack chains.",
    ),
    CrewAgentInfo(
        name="design_validator",
        crew="architect_crew",
        phase="Architecture",
        description="Validates semantic compatibility between designed vulnerabilities and defensive controls.",
    ),
    CrewAgentInfo(
        name="spec_creator",
        crew="architect_crew",
        phase="Architecture",
        description="Generates the cloud-provider-agnostic declarative LabSpec v2 specification.",
    ),
    CrewAgentInfo(
        name="vuln_creator",
        crew="architect_crew",
        phase="Architecture",
        description="Composes each vulnerability from atomic primitives in catalog/primitives/.",
    ),
    CrewAgentInfo(
        name="lab_monitor",
        crew="validation_crew",
        phase="Deployment",
        description="Executes and monitors the initial deployment (after approval) and diagnoses root causes of failures.",
    ),
    CrewAgentInfo(
        name="lab_validator",
        crew="validation_crew",
        phase="Validation",
        description="Runs live 3-level probes (infrastructure, configuration, and real exploitability).",
    ),
    CrewAgentInfo(
        name="lab_manager",
        crew="deploy_crew",
        phase="Hot modification",
        description="Assesses feasibility and conflicts of changes on a live lab and builds the ChangePlan (never executes).",
    ),
    CrewAgentInfo(
        name="deploy_operator",
        crew="deploy_crew",
        phase="Hot modification",
        description="Executes the approved ChangePlan with deterministic tools after the approval gate.",
    ),
    CrewAgentInfo(
        name="report_writer",
        crew="report_writer",
        phase="Reporting",
        description="Generates technical Markdown/JSON reports grounded exclusively in real evidence.",
    ),
)

CREW_AGENTS_BY_NAME: dict[str, CrewAgentInfo] = {a.name: a for a in CREW_AGENTS}
