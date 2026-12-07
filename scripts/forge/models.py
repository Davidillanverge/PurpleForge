"""PurpleForge v3 unified Pydantic models (LabSpec, DeploymentProfile, State, Validation).

Design principles:
- Zero Terraform/Ansible/cloud-provider fields inside ``LabSpecV2`` (those live in ``DeploymentProfile``).
- Vulnerabilities & custom configs are composed strictly from atomic primitives in
  ``catalog/primitives/`` (including ``exec_script`` as escape hatch).
- Each lab is 100% self-contained under ``generated/<lab_id>/`` (including its ``spec.yml``
  and all lab-specific themed users/groups/OUs).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------------- Metadata & Network


class LabMetadata(_Strict):
    id: str = Field(pattern=r"^[a-z][a-z0-9-]{1,30}[a-z0-9]$")
    name: str = Field(min_length=1, max_length=120)
    description: str = ""
    difficulty: Literal["easy", "medium", "hard", "insane"] = "medium"
    seed: int = Field(default=1337, ge=0)
    theme: str | None = None
    tags: list[str] = Field(default_factory=list)


class NetworkSegment(_Strict):
    id: str = Field(pattern=r"^[a-z][a-z0-9-]{0,31}$")
    cidr: str = Field(description="IPv4 CIDR block within network.supernet, e.g. 10.42.10.0/24")
    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    purpose: str = "internal"


class RoutingRule(_Strict):
    from_segment: str
    to_segment: str
    allowed_ports: list[int] = Field(default_factory=list)
    denied_ports: list[int] = Field(default_factory=list)
    protocol: Literal["tcp", "udp", "any"] = "tcp"
    description: str = ""


class NetworkSpec(_Strict):
    isolation: Literal["vpn-only"] = "vpn-only"
    supernet: str = Field(default="10.42.0.0/16")
    management_cidr: str | None = None
    segments: list[NetworkSegment] = Field(min_length=1)
    routing_rules: list[RoutingRule] = Field(default_factory=list)


# --------------------------------------------------------------------------- Active Directory (optional)


class ADTrustSpec(_Strict):
    target: str
    type: Literal["parent-child", "external", "forest", "shortcut"] = "parent-child"
    direction: Literal["bidirectional", "inbound", "outbound"] = "bidirectional"


class ADDomainSpec(_Strict):
    fqdn: str = Field(pattern=r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
    netbios: str = Field(pattern=r"^[A-Z][A-Z0-9]{0,14}$")
    functional_level: Literal["2008_r2", "2012", "2012_r2", "2016"] = "2016"
    ous: list[str] = Field(default_factory=list)
    trust: ADTrustSpec | None = None


class ADGroupSpec(_Strict):
    name: str = Field(min_length=1)
    domain: str
    ou: str | None = None
    description: str = ""
    members: list[str] = Field(default_factory=list)


class ADUserSpec(_Strict):
    username: str = Field(min_length=1, max_length=64)
    domain: str
    ou: str | None = None
    display_name: str | None = None
    description: str = ""
    groups: list[str] = Field(default_factory=list)
    password_policy: Literal["generated_strong", "crackable_wordlist", "explicit"] = "generated_strong"
    explicit_password: str | None = None
    spns: list[str] = Field(default_factory=list)
    dont_require_preauth: bool = False
    trusted_for_delegation: bool = False
    allowed_to_delegate_to: list[str] = Field(default_factory=list)


class ADAclSpec(_Strict):
    principal: str
    target: str
    domain: str | None = None
    rights: list[str] = Field(min_length=1)


class ADPrincipalsSpec(_Strict):
    groups: list[ADGroupSpec] = Field(default_factory=list)
    users: list[ADUserSpec] = Field(default_factory=list)
    acls: list[ADAclSpec] = Field(default_factory=list)


class ActiveDirectorySpec(_Strict):
    domains: list[ADDomainSpec] = Field(min_length=1)
    principals: ADPrincipalsSpec = Field(default_factory=ADPrincipalsSpec)


# --------------------------------------------------------------------------- Primitives & Machines


class PrimitiveStep(_Strict):
    """One atomic action from ``catalog/primitives/`` (including ``exec_script``)."""

    primitive: str = Field(min_length=1)
    target: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)
    rollback_params: dict[str, Any] | None = None
    description: str = ""


class OSSpec(_Strict):
    family: Literal["windows", "linux"]
    distro: str = Field(min_length=1)


class ResourceHint(_Strict):
    min_vcpu: int = Field(default=2, ge=1, le=64)
    min_ram_gb: int = Field(default=4, ge=1, le=256)
    disk_gb: int = Field(default=50, ge=10, le=2000)


class ServiceSpec(_Strict):
    name: str = Field(min_length=1)
    type: Literal["builtin", "package", "custom-service", "web-app", "database"] = "builtin"
    ports: list[int] = Field(default_factory=list)
    artifact_ref: str | None = None
    config: dict[str, Any] = Field(default_factory=dict)


class LocalUserSpec(_Strict):
    username: str = Field(min_length=1, max_length=64)
    groups: list[str] = Field(default_factory=list)
    password_policy: Literal["generated_strong", "crackable_wordlist", "explicit"] = "generated_strong"
    explicit_password: str | None = None
    sudo_rules: list[str] = Field(default_factory=list)


class MachineSpec(_Strict):
    id: str = Field(pattern=r"^[a-z][a-z0-9-]{1,30}[a-z0-9]$")
    os: OSSpec
    role: Literal[
        "domain-controller",
        "member-server",
        "workstation",
        "app-server",
        "database-server",
        "standalone",
        "pivot",
    ]
    domain: str | None = None
    segment: str
    ip: str | None = None
    resources: ResourceHint = Field(default_factory=ResourceHint)
    packages: list[str] = Field(default_factory=list)
    services: list[ServiceSpec] = Field(default_factory=list)
    local_users: list[LocalUserSpec] = Field(default_factory=list)
    custom_configs: list[PrimitiveStep] = Field(default_factory=list)


# --------------------------------------------------------------------------- Artifacts


class InlineFileSpec(_Strict):
    path: str = Field(min_length=1)
    content: str
    mode: str = "0644"


class IntegritySpec(_Strict):
    sha256: str = Field(default="auto")
    source_provenance: str = ""


class ArtifactSpec(_Strict):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    kind: Literal["inline_files", "http_archive", "http_file", "git_ref", "package", "vendor_module"]
    target_machines: list[str] = Field(default_factory=list)
    destination: str = Field(min_length=1)
    source: str | None = None
    version: str | None = None
    files: list[InlineFileSpec] = Field(default_factory=list)
    integrity: IntegritySpec = Field(default_factory=IntegritySpec)


# --------------------------------------------------------------------------- Defense


class HardeningSpec(_Strict):
    baseline: Literal["none", "cis-l1", "cis-l2", "stig", "baseline-controls"] = "none"
    apply_to: Literal["all"] | list[str] = "all"
    controls: dict[str, Any] = Field(default_factory=dict)


class EDRSpec(_Strict):
    product: str = Field(min_length=1)
    mode: Literal["enabled", "detect", "prevent"] = "detect"
    targets: Literal["all"] | list[str] = "all"
    settings: dict[str, Any] = Field(default_factory=dict)


class DefenseSpec(_Strict):
    profile: Literal["none", "realistic", "hardened"] = "none"
    on_conflict: Literal["warn", "exclude-control", "fail"] = "exclude-control"
    hardening: HardeningSpec = Field(default_factory=HardeningSpec)
    edr: list[EDRSpec] = Field(default_factory=list)
    deception: dict[str, Any] | None = None


# --------------------------------------------------------------------------- Validation Probes


class ValidationProbeSpec(_Strict):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-_]*$")
    level: Literal["infrastructure", "configuration", "scenario"] = "configuration"
    target: str | None = None
    driver: Literal[
        "reachability",
        "tcp_probe",
        "port_isolation",
        "ssh_bash",
        "winrm_ps",
        "ldap_query",
        "http_probe",
        "kerberoast_probe",
        "asrep_probe",
        "smb_probe",
        "file_exists",
        "service_status",
    ]
    command: str | None = None
    url: str | None = None
    port: int | None = None
    allowed_ports: list[int] = Field(default_factory=list)
    denied_ports: list[int] = Field(default_factory=list)
    from_target: str | None = None
    ldap_filter: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)
    expect_exit_code: int | None = None
    expect_status: int | None = None
    expect_output_contains: str | None = None
    expect_body_contains: str | None = None
    expect_non_empty: bool | None = None
    description: str = ""


class VulnValidationSpec(_Strict):
    config_checks: list[ValidationProbeSpec] = Field(default_factory=list)
    scenario_checks: list[ValidationProbeSpec] = Field(default_factory=list)


# --------------------------------------------------------------------------- Vulnerabilities & Attack Chains


class MitigationSpec(_Strict):
    summary: str = Field(min_length=1)


class VulnerabilitySpec(_Strict):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    name: str = Field(min_length=1)
    severity: Literal["low", "medium", "high", "critical"] = "high"
    mitre_attack: list[str] = Field(default_factory=list)
    targets: list[str] = Field(min_length=1)
    depends_on: list[str] = Field(default_factory=list)
    change_scope: Literal["hot_change", "infra_change"] = "hot_change"
    neutralized_by: list[str] = Field(default_factory=list)
    mitigate: MitigationSpec
    steps: list[PrimitiveStep] = Field(default_factory=list)
    validation: VulnValidationSpec = Field(default_factory=VulnValidationSpec)


class FlagSpec(_Strict):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    machine: str
    path: str
    stage: str
    content_template: str = "PF{{{flag_id}_{hash}}}"
    permissions: str | None = None


class AttackStageSpec(_Strict):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    order: int = Field(ge=1)
    title: str = Field(min_length=1)
    vulnerability_ref: str
    preconditions: list[str] = Field(default_factory=list)
    grants: list[str] = Field(default_factory=list)
    description: str = ""


class AttackChainSpec(_Strict):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    name: str = Field(min_length=1)
    difficulty: Literal["easy", "medium", "hard", "insane"] = "medium"
    initial_access: str = Field(min_length=1)
    objective: str = Field(min_length=1)
    flags: list[FlagSpec] = Field(default_factory=list)
    stages: list[AttackStageSpec] = Field(min_length=1)


class LabValidationCriteria(_Strict):
    infrastructure: list[ValidationProbeSpec] = Field(default_factory=list)
    configuration: list[ValidationProbeSpec] = Field(default_factory=list)
    scenario: list[ValidationProbeSpec] = Field(default_factory=list)


# --------------------------------------------------------------------------- Root LabSpec & DeploymentProfile


class LabSpecV2(_Strict):
    schema_version: Literal["2.0"] = "2.0"
    metadata: LabMetadata
    network: NetworkSpec
    active_directory: ActiveDirectorySpec | None = None
    machines: list[MachineSpec] = Field(min_length=1)
    artifacts: list[ArtifactSpec] = Field(default_factory=list)
    defense: DefenseSpec = Field(default_factory=DefenseSpec)
    vulnerabilities: list[VulnerabilitySpec] = Field(default_factory=list)
    attack_chains: list[AttackChainSpec] = Field(default_factory=list)
    validation_criteria: LabValidationCriteria = Field(default_factory=LabValidationCriteria)


class DeploymentProfile(_Strict):
    provider: Literal["aws", "azure", "gcp", "proxmox"]
    region: str = Field(min_length=1)
    auto_shutdown: str = Field(
        default="20:00 Europe/Madrid",
        pattern=r"^([01][0-9]|2[0-3]):[0-5][0-9] [A-Za-z_]+/[A-Za-z_]+$",
    )
    budget_alert_usd: float = Field(default=50.0, gt=0)
    bastion_size: str | None = None
    sizing_overrides: dict[str, str] = Field(default_factory=dict)
    image_overrides: dict[str, str] = Field(default_factory=dict)
    telemetry: dict[str, Any] = Field(default_factory=dict)
    bas: dict[str, Any] = Field(default_factory=dict)


# --------------------------------------------------------------------------- Parsed, Validation & State Outputs


class ConflictEntry(BaseModel):
    vulnerability_id: str
    control: str
    action: Literal["warn", "excluded", "fail"]
    detail: str


class ReconciliationReport(BaseModel):
    on_conflict: Literal["warn", "exclude-control", "fail"]
    resolved_controls: dict[str, Any] = Field(default_factory=dict)
    excluded_controls: list[ConflictEntry] = Field(default_factory=list)
    warnings: list[ConflictEntry] = Field(default_factory=list)
    failures: list[ConflictEntry] = Field(default_factory=list)


class ParsedSpec(BaseModel):
    spec: LabSpecV2
    spec_hash: str
    management_cidr: str
    bastion_ip: str
    resolved_ips: dict[str, str]
    dependency_graph: dict[str, list[str]]
    reconciliation: ReconciliationReport
    warnings: list[str] = Field(default_factory=list)


ValidationStatus = Literal["passed", "failed", "partially_satisfied", "unable_to_verify"]


class ProbeEvidence(BaseModel):
    probe_id: str
    level: Literal["infrastructure", "configuration", "scenario"]
    target: str | None = None
    driver: str
    status: ValidationStatus
    summary: str
    raw_output: str = ""
    duration_ms: int = 0
    error: str | None = None


class VulnerabilityValidationResult(BaseModel):
    vulnerability_id: str
    config_status: ValidationStatus
    scenario_status: ValidationStatus
    overall_status: ValidationStatus
    evidence_ids: list[str] = Field(default_factory=list)
    summary: str = ""


class StageValidationResult(BaseModel):
    chain_id: str
    stage_id: str
    order: int
    vulnerability_ref: str
    status: ValidationStatus
    summary: str = ""


class ValidationReport(BaseModel):
    lab_id: str
    spec_hash: str
    phase: Literal["initial", "final", "ad_hoc", "post_deploy", "post_change"] = "ad_hoc"
    overall_status: ValidationStatus
    infrastructure: list[ProbeEvidence] = Field(default_factory=list)
    configuration: list[ProbeEvidence] = Field(default_factory=list)
    scenario: list[ProbeEvidence] = Field(default_factory=list)
    vulnerabilities: list[VulnerabilityValidationResult] = Field(default_factory=list)
    stages: list[StageValidationResult] = Field(default_factory=list)
    summary: str = ""
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def all_evidence(self) -> list[ProbeEvidence]:
        return [*self.infrastructure, *self.configuration, *self.scenario]


class DiscoveredMachine(BaseModel):
    id: str
    ip: str | None = None
    os_family: str | None = None
    deployed: bool = False
    reachable: bool = False
    open_ports: list[int] = Field(default_factory=list)
    failed_ports: list[int] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class ActualStateSnapshot(BaseModel):
    lab_id: str
    captured_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    deployed: bool = False
    provider: str | None = None
    spec_hash_deployed: str | None = None
    bastion_ip: str | None = None
    terraform_outputs: dict[str, Any] = Field(default_factory=dict)
    machines: dict[str, DiscoveredMachine] = Field(default_factory=dict)
    vulnerability_statuses: dict[str, ValidationStatus] = Field(default_factory=dict)
    stage_statuses: dict[str, ValidationStatus] = Field(default_factory=dict)
    config_probe_statuses: dict[str, ValidationStatus] = Field(default_factory=dict)


class DriftItem(BaseModel):
    category: Literal["infrastructure", "configuration", "scenario"]
    resource: str
    expected: str
    actual: str
    severity: Literal["low", "medium", "high", "critical"] = "high"
    suggested_scope: Literal["hot_change", "infra_change"]


class DriftReport(BaseModel):
    lab_id: str
    desired_spec_hash: str
    actual_captured_at: datetime | None = None
    deployed: bool = False
    in_sync: bool = False
    requires_infra_change: bool = False
    requires_hot_change: bool = False
    items: list[DriftItem] = Field(default_factory=list)
    summary: str = ""
