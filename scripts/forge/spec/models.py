"""LabSpec v2 — provider-independent, open-world laboratory specification models.

Design principles:
- Zero Terraform, Ansible, or cloud-provider fields inside ``LabSpecV2``.
  Provider/region/sizing/cost overlays live in ``DeploymentProfile``.
- First-class Windows AND Linux infrastructure.
- Zero mandatory vulnerability catalog: every vulnerability declares its own
  generic implementation driver and validation probes.
"""

from __future__ import annotations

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
    theme: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9-]*$")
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


class PopulationSpec(_Strict):
    users: int = Field(ge=1, le=5000)
    density: Literal["sparse", "realistic", "messy"] = "realistic"
    include_noise_acls: bool = False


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
    population: PopulationSpec | None = None
    principals: ADPrincipalsSpec = Field(default_factory=ADPrincipalsSpec)


# --------------------------------------------------------------------------- Machines & Services


class OSSpec(_Strict):
    family: Literal["windows", "linux"]
    distro: str = Field(
        min_length=1,
        description="e.g. windows-server-2022, windows-10-22h2, ubuntu-24.04, debian-12, rocky-9",
    )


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


class ImplementationSpec(_Strict):
    """Generic configuration/vulnerability execution primitive — no hardcoded vuln IDs."""

    driver: Literal[
        "powershell",
        "bash",
        "ansible_tasks",
        "file_template",
        "registry",
        "ad_declarative",
    ]
    idempotent: bool = True
    script: str | None = None
    rollback_script: str | None = None
    tasks: list[dict[str, Any]] = Field(default_factory=list)
    files: list[dict[str, Any]] = Field(default_factory=list)
    params: dict[str, Any] = Field(default_factory=dict)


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
    custom_configs: list[ImplementationSpec] = Field(default_factory=list)


# --------------------------------------------------------------------------- Artifacts (Infra/Apps only)


class InlineFileSpec(_Strict):
    path: str = Field(min_length=1)
    content: str
    mode: str = "0644"


class IntegritySpec(_Strict):
    sha256: str = Field(default="auto", description="64-char hex sha256 or 'auto' for inline/generated artifacts")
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


# --------------------------------------------------------------------------- Defense & Hardening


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
    target: str | None = Field(default=None, description="Machine ID or segment/domain")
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


class PrimitiveStep(_Strict):
    """One atomic action from ``catalog/primitives/`` composed by ``vuln_creator`` or ``lab_manager``."""

    primitive: str = Field(min_length=1, description="Primitive id from catalog/primitives/ (e.g. create_user, configure_spn, modify_registry)")
    target: str | None = Field(default=None, description="Optional machine id override; defaults to vulnerability targets")
    params: dict[str, Any] = Field(default_factory=dict)
    rollback_params: dict[str, Any] | None = None
    description: str = ""


class VulnerabilitySpec(_Strict):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    name: str = Field(min_length=1)
    severity: Literal["low", "medium", "high", "critical"] = "high"
    mitre_attack: list[str] = Field(default_factory=list)
    targets: list[str] = Field(min_length=1, description="Machine IDs where this vuln/misconfig lands")
    depends_on: list[str] = Field(
        default_factory=list,
        description="Typed refs: machine:<id>, service:<machine>:<name>, ad_user:<name>, ad_group:<name>, artifact:<id>",
    )
    change_scope: Literal["hot_change", "infra_change"] = "hot_change"
    neutralized_by: list[str] = Field(default_factory=list)
    mitigate: MitigationSpec
    steps: list[PrimitiveStep] = Field(
        default_factory=list,
        description="Ordered atomic primitives from catalog/primitives/ that materialize this vulnerability",
    )
    implementation: ImplementationSpec | None = None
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


# --------------------------------------------------------------------------- Root LabSpec v2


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


# --------------------------------------------------------------------------- Provider Overlay (Separate!)


class DeploymentProfile(_Strict):
    """Provider-specific deployment overlay — kept strictly outside LabSpecV2."""

    provider: Literal["aws", "azure", "proxmox"]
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


# --------------------------------------------------------------------------- Parsed & Reconciled Outputs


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
