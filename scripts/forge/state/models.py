"""Desired State vs Actual State models and DriftReport."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from forge.validation.models import ValidationStatus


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
    """Real observed state of a lab (Terraform outputs + live probes + validation evidence)."""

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
