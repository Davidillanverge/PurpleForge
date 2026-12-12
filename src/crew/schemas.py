"""Structured Pydantic contracts exchanged between CrewAI Crews and Flows.

4-Crew architecture contracts:
- design_crew:     InfraDesign (lab_designer), CTFDesign (ctf_designer)
- architect_crew:  DesignValidationReport (design_validator), SpecCreationResult (spec_creator),
                   VulnCreationResult (vuln_creator)
- validation_crew: MonitorDiagnosis (lab_monitor), ValidationReport (lab_validator)
- deploy_crew:     ChangePlan (lab_manager), ExecutionEvidence (deploy_operator)
- report_writer:   ReportOutput
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from forge.models import (
    ActiveDirectorySpec,
    ADAclSpec,
    ADGroupSpec,
    ADUserSpec,
    ArtifactSpec,
    AttackChainSpec,
    DefenseSpec,
    LabValidationCriteria,
    MachineSpec,
    NetworkSpec,
    PrimitiveStep,
    VulnerabilitySpec,
)


# --------------------------------------------------------------------------- 1. design_crew outputs


class InfraDesign(BaseModel):
    """Structured output of ``lab_designer`` (infrastructure + defense ONLY — zero vulns/chains)."""

    lab_id: str
    lab_name: str
    summary: str
    network: NetworkSpec
    active_directory: ActiveDirectorySpec | None = None
    machines: list[MachineSpec] = Field(min_length=1)
    base_artifacts: list[ArtifactSpec] = Field(default_factory=list)
    defense: DefenseSpec = Field(default_factory=DefenseSpec)
    deployment_constraints: list[str] = Field(default_factory=list)
    needs_offensive: bool = Field(
        default=True,
        description="False when the request asks only for infrastructure with no vulnerabilities, CTF, or attack scenario.",
    )


class ConceptualVulnerability(BaseModel):
    """High-level vulnerability/misconfiguration designed by ``ctf_designer`` before primitive synthesis."""

    id: str
    name: str
    severity: Literal["low", "medium", "high", "critical"] = "high"
    mitre_attack: list[str] = Field(default_factory=list)
    targets: list[str] = Field(min_length=1)
    description: str = ""
    preconditions: list[str] = Field(default_factory=list)
    expected_configuration: str = ""
    expected_validation: str = ""
    neutralized_by: list[str] = Field(default_factory=list)
    mitigation_summary: str = ""


class ThemedDirectoryAdditions(BaseModel):
    """Custom themed OUs, groups, users, and ACLs designed by ``ctf_designer`` when a theme is requested."""

    theme: str = ""
    domain_fqdn: str = ""
    ous: list[str] = Field(
        default_factory=list,
        description="Themed Organizational Units (e.g. 'OU=JediCouncil,DC=empire,DC=local'). Avoid built-in 'OU=Users'.",
    )
    groups: list[ADGroupSpec] = Field(
        default_factory=list,
        description="Themed AD groups (organizational, delegation, and attack-path groups).",
    )
    users: list[ADUserSpec] = Field(
        default_factory=list,
        description="Themed AD users and service accounts (both realistic background personas and attack-chain targets).",
    )
    acls: list[ADAclSpec] = Field(
        default_factory=list,
        description="Optional themed AD ACL entries.",
    )


class CTFDesign(BaseModel):
    """Structured output of ``ctf_designer`` (coherent attack chains, themed directory personas, and conceptual vulnerabilities)."""

    scenario_name: str
    narrative: str
    difficulty: Literal["easy", "medium", "hard", "insane"] = "medium"
    theme: str = Field(
        default="",
        description="Requested theme/setting (e.g. 'Star Wars', 'Hogwarts', 'Banking', 'Cyberpunk'), or empty if unthemed.",
    )
    themed_directory: ThemedDirectoryAdditions | None = Field(
        default=None,
        description="Custom themed OUs, groups, users, and ACLs created when a theme is requested; referenced in attack chains.",
    )
    required_infra_additions: list[str] = Field(
        default_factory=list,
        description="Extra users, groups, services, packages, or ports spec_creator must merge into the lab.",
    )
    additional_artifacts: list[ArtifactSpec] = Field(default_factory=list)
    conceptual_vulnerabilities: list[ConceptualVulnerability] = Field(default_factory=list)
    vulnerabilities: list[VulnerabilitySpec] = Field(default_factory=list)
    attack_chains: list[AttackChainSpec] = Field(default_factory=list)
    validation_criteria: LabValidationCriteria = Field(default_factory=LabValidationCriteria)


# --------------------------------------------------------------------------- 2. architect_crew outputs


class DesignConflict(BaseModel):
    vulnerability_id: str
    control_or_component: str
    severity: Literal["blocking", "warning"] = "blocking"
    detail: str
    recommended_resolution: str = ""


class DesignValidationReport(BaseModel):
    """Structured output of ``design_validator`` checking vulns vs defensive controls & infra compatibility."""

    lab_id: str
    compatible: bool = True
    conflicts: list[DesignConflict] = Field(default_factory=list)
    required_defense_adjustments: list[str] = Field(default_factory=list)
    missing_prerequisites: list[str] = Field(default_factory=list)
    summary: str = ""


class SpecCreationResult(BaseModel):
    """Structured output of ``spec_creator`` after producing the provider-independent LabSpec."""

    lab_id: str
    spec_path: str
    spec_hash: str = ""
    resolved_inconsistencies: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    summary: str = ""


class VulnCreationResult(BaseModel):
    """Structured output of ``vuln_creator`` composing vulnerabilities purely from atomic primitives."""

    lab_id: str
    spec_path: str
    vulnerabilities: list[VulnerabilitySpec] = Field(default_factory=list)
    primitives_used: list[str] = Field(default_factory=list)
    summary: str = ""


# --------------------------------------------------------------------------- 3. validation_crew outputs


FailureCategory = Literal["none", "spec_error", "vulnerability_error", "translator_error", "timeout"]


class MonitorDiagnosis(BaseModel):
    """Structured output of ``lab_monitor`` after executing & observing the initial deployment."""

    lab_id: str
    deployed_ok: bool
    failure_category: FailureCategory = "none"
    failed_phase: str = ""
    root_cause: str = ""
    evidence_excerpt: str = ""
    suggested_fix: str = ""
    target_component: str = Field(
        default="",
        description="Specific component to fix (e.g. spec section, vulnerability id, or scripts/forge file).",
    )


# --------------------------------------------------------------------------- 4. deploy_crew outputs


class ChangeStep(BaseModel):
    id: str
    scope: Literal["hot_change", "infra_change"]
    target: str
    action: Literal[
        "terraform_apply",
        "terraform_destroy",
        "ansible_site",
        "ansible_hot_change",
        "primitive_action",
        "snapshot_clean",
        "custom_script",
    ]
    description: str
    primitive: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)
    primitive_steps: list[PrimitiveStep] = Field(default_factory=list)
    implementation: dict[str, Any] | None = None
    requires_approval: bool = True
    rollback_hint: str = ""


class ChangePlan(BaseModel):
    """Structured output of ``lab_manager`` (evaluates feasibility & conflicts; NEVER executes)."""

    plan_id: str
    lab_id: str
    request_summary: str
    feasible: bool = True
    infeasibility_reason: str = ""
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
    """Structured output of ``deploy_operator``."""

    plan_id: str
    lab_id: str
    overall_status: Literal["succeeded", "failed", "denied", "rolled_back", "noop"]
    step_results: list[ExecutionStepResult] = Field(default_factory=list)
    rollback_performed: bool = False
    summary: str = ""


# --------------------------------------------------------------------------- report_writer output


ReportType = Literal[
    "lab_design",
    "ctf_design",
    "deployment",
    "deployment_diagnosis",
    "validation",
    "configuration_change",
    "deployment_failure",
    "current_state",
    "execution_plan_outcome",
]


class ReportOutput(BaseModel):
    """Structured output of the independent ``report_writer`` agent."""

    report_type: ReportType
    lab_id: str
    title: str
    markdown: str
    evidence_sources: list[str] = Field(default_factory=list)
    unverified_gaps: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
