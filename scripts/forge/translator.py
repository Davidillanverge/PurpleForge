"""Pure Deterministic Translator (LabSpec + Primitives -> Terraform + Ansible)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .ansible import generate_configuration
from .artifacts import ArtifactResolver, ResolvedArtifact
from .core import REPO_ROOT
from .infra import generate_infrastructure
from .models import DeploymentProfile, ParsedSpec
from .secrets import derive_secrets
from .spec import load_spec


@dataclass
class TranslationResult:
    parsed: ParsedSpec
    profile: DeploymentProfile
    out_dir: Path
    terraform_dir: Path
    ansible_dir: Path
    artifacts: list[ResolvedArtifact]


def load_spec_unvalidated(source: Path | str | dict[str, Any]) -> ParsedSpec:
    """Load ``LabSpecV2`` for pure translation without running static semantic gates."""
    return load_spec(source, validate=False)


def translate_lab(
    spec_source: Path | str | dict[str, Any],
    profile: DeploymentProfile,
    out_dir: Path,
    *,
    repo_root: Path | None = None,
    spec_path: Path | None = None,
    allow_network: bool = False,
) -> TranslationResult:
    """Translate a LabSpec + primitive vulnerability recipes into Terraform + Ansible."""
    parsed = load_spec(spec_source, validate=False)
    out_dir.mkdir(parents=True, exist_ok=True)
    secrets = derive_secrets(parsed.spec)
    resolved_artifacts = ArtifactResolver(repo_root or REPO_ROOT).resolve_all(
        parsed.spec, out_dir, allow_network=allow_network
    )
    tf_dir = generate_infrastructure(parsed, profile, out_dir, secrets=secrets, spec_path=spec_path)
    ansible_dir = generate_configuration(parsed, resolved_artifacts, out_dir, secrets=secrets, profile=profile)
    return TranslationResult(
        parsed=parsed,
        profile=profile,
        out_dir=out_dir,
        terraform_dir=tf_dir,
        ansible_dir=ansible_dir,
        artifacts=resolved_artifacts,
    )
