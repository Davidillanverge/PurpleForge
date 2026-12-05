"""Structured Pydantic contracts exchanged between CrewAI agents and Flows.

Passing compact, typed Pydantic models (and disk artifact paths) between agents
minimizes token usage and prevents context bloat or hallucinated state.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from forge.spec.models import (
    ActiveDirectorySpec,
    ArtifactSpec,
    AttackChainSpec,
    DefenseSpec,
    ImplementationSpec,
    LabValidationCriteria,
    MachineSpec,
    NetworkSpec,
    VulnerabilitySpec,
)


# --------------------------------------------------------------------------- crew-design outputs


class InfraDesign(BaseModel):
    """Structured output of ``lab-designer`` (infrastructure ONLY — zero vulns/chains)."""

    lab_id: str
    lab_name: str
    summary: str
    network: NetworkSpec
    active_directory: ActiveDirectorySpec | None = None
    machines: list[MachineSpec] = Field(min_length=1)
    base_artifacts: list[ArtifactSpec] = Field(default_factory=list)
    defense: DefenseSpec = Field(default_factory=DefenseSpec)
    deployment_constraints: list[str] = Field(default_factory=list)


class CTFDesign(BaseModel):
    """Structured output of ``ctf-designer`` (open-world vulnerabilities + coherent attack chains)."""

    scenario_name: str
    narrative: str
    difficulty: Literal["easy", "medium", "hard", "insane"] = "medium"
    required_infra_additions: list[str] = Field(
        default_factory=list,
        description="Any extra users, groups, services, packages, or ports spec-creator must add to InfraDesign.",
    )
    additional_artifacts: list[ArtifactSpec] = Field(default_factory=list)
    vulnerabilities: list[VulnerabilitySpec] = Field(default_factory=list)
    attack_chains: list[AttackChainSpec] = Field(default_factory=list)
    validation_criteria: LabValidationCriteria = Field(default_factory=LabValidationCriteria)


class SpecCreationResult(BaseModel):
    """Structured output of ``spec-creator`` after consolidating InfraDesign + CTFDesign."""

    lab_id: str
    spec_path: str
    spec_hash: str = ""
    valid: bool = False
    resolved_inconsistencies: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    summary: str = ""


# --------------------------------------------------------------------------- crew-deploy outputs


class ChangeStep(BaseModel):
    id: str
    scope: Literal["hot_change", "infra_change"]
    target: str
    action: Literal[
        "terraform_apply",
        "terraform_destroy",
        "ansible_site",
        "ansible_hot_change",
        "snapshot_clean",
        "custom_script",
    ]
    description: str
    implementation: ImplementationSpec | None = None
    requires_approval: bool = True
    rollback_hint: str = ""


class ChangePlan(BaseModel):
    """Structured output of ``lab-manager`` (never executes changes directly)."""

    plan_id: str
    lab_id: str
    request_summary: str
    change_kind: Literal["noop", "hot_only", "infra_and_config", "initial_deploy", "teardown"]
    affected_components: list[str] = Field(default_factory=list)
    conflicts_and_risks: list[str] = Field(default_factory=list)
    steps: list[ChangeStep] = Field(default_factory=list)
    expected_post_state: str = ""
    required_post_validations: list[str] = Field(default_factory=list)
    requires_human_approval: bool = True


class ExecutionStepResult(BaseModel):
    step_id: str
    scope: Literal["hot_change", "infra_change"]
    action: str
    status: Literal["succeeded", "failed", "skipped", "denied", "rolled_back"]
    exit_code: int | None = None
    output_excerpt: str = ""
    error: str | None = None


class ExecutionEvidence(BaseModel):
    """Structured output of ``deploy-operator``."""

    plan_id: str
    lab_id: str
    overall_status: Literal["succeeded", "failed", "denied", "rolled_back", "noop"]
    step_results: list[ExecutionStepResult] = Field(default_factory=list)
    rollback_performed: bool = False
    summary: str = ""


# --------------------------------------------------------------------------- report-writer output


ReportType = Literal[
    "lab_design",
    "ctf_design",
    "deployment",
    "validation",
    "configuration_change",
    "deployment_failure",
    "current_state",
    "execution_plan_outcome",
]


class ReportOutput(BaseModel):
    """Structured output of the independent ``report-writer`` agent."""

    report_type: ReportType
    lab_id: str
    title: str
    markdown: str
    evidence_sources: list[str] = Field(default_factory=list)
    unverified_gaps: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
