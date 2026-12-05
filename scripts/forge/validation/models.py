"""Structured 3-level validation models (Infrastructure, Configuration, Scenario)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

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
