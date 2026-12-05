"""PurpleForge v2 deterministic engine & CLI.

Pure LabSpec v2 pipeline — zero legacy v1 modules or static vulnerability catalogs:
    core         — paths, constants, SpecError, pure helpers
    spec         — LabSpecV2 + DeploymentProfile schema/parser/reconciler
    artifacts    — SHA-256 infrastructure/application artifact resolver
    infra        — ProviderBackend (AWS/Azure/Proxmox) + lifecycle scripts
    config       — generic Ansible compiler + incremental hot-change builder
    state        — actual-state discovery + desired-vs-actual drift engine
    validation   — 3-level (infra / config / scenario) probe executor
    lifecycle    — deterministic deploy / start / stop / restart / reset / teardown / destroy

Usage:
    forge check     specs/<lab>.spec.yml
    forge generate  specs/<lab>.spec.yml [--profile profiles/aws-default.yml] [--plan]
    forge guardrail specs/<lab>.spec.yml
    forge deploy    specs/<lab>.spec.yml
    forge validate  specs/<lab>.spec.yml
    forge state     specs/<lab>.spec.yml
    forge teardown  specs/<lab>.spec.yml
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .artifacts import ArtifactResolver, ResolvedArtifact
from .config import HotChangeStep, generate_configuration, generate_hot_change_playbook
from .core import (
    CONTROL_CIS_RULES_PATH,
    DEFENSE_PROFILES_DIR,
    EDR_DIR,
    ENDPOINT_PROBES,
    GENERATED_DIR,
    HARDENING_DIR,
    IANA_TO_WINDOWS_TIMEZONE,
    PRIMITIVES_DIR,
    PROFILES_DIR,
    REPO_ROOT,
    SCHEMA_V2_PATH,
    SSH_PORT,
    TEMPLATES_DIR,
    THEMES_DIR,
    WINDOWS_ADMIN_USERNAME,
    WINRM_AUTOMATION_USERNAME,
    WINRM_PORT,
    SpecError,
    deep_merge,
    generate_password,
    load_v2_schema,
    load_yaml,
    parse_auto_shutdown,
    parse_auto_shutdown_cron,
    stable_octet,
    yaml_scalar,
)
from .infra import (
    BACKENDS,
    AwsBackend,
    AzureBackend,
    ProviderBackend,
    ProxmoxBackend,
    derive_v2_secrets,
    generate_infrastructure,
)
from .lifecycle import (
    clean_snapshot_name,
    cmd_deploy,
    cmd_destroy,
    cmd_reset,
    cmd_restart,
    cmd_start,
    cmd_stop,
    cmd_teardown,
    run_terraform_plan,
    verify_aws_teardown,
    verify_azure_teardown,
)
from .primitives import (
    PrimitiveDef,
    compile_primitive_rollback,
    compile_primitive_step,
    get_primitive,
    list_primitives,
    load_primitives_catalog,
)
from .spec import (
    DeploymentProfile,
    LabSpecV2,
    ParsedSpec,
    PrimitiveStep,
    SpecValidationError,
    parse_deployment_profile,
    parse_spec,
    reconcile_defense,
)
from .translator import TranslationResult, load_spec_unvalidated, translate_lab
from .state import (
    ActualStateSnapshot,
    DriftReport,
    discover_actual_state,
    load_actual_state,
    reconcile_states,
    save_actual_state,
)
from .validation import ValidationExecutor, ValidationReport


def _resolve_profile(args: argparse.Namespace) -> DeploymentProfile:
    """Resolve DeploymentProfile from --profile file, --provider/--region flags, or default."""
    profile_arg = getattr(args, "profile", None)
    if profile_arg:
        p = Path(profile_arg).resolve()
        if not p.is_file():
            raise SpecError(f"deployment profile not found: {p}")
        data = load_yaml(p)
    else:
        default_prof = PROFILES_DIR / "aws-default.yml"
        if default_prof.is_file() and not getattr(args, "provider", None):
            data = load_yaml(default_prof)
        else:
            provider = getattr(args, "provider", None) or "aws"
            default_region = {"aws": "eu-west-1", "azure": "westeurope", "proxmox": "local"}.get(provider, "eu-west-1")
            data = {"provider": provider, "region": getattr(args, "region", None) or default_region}

    if getattr(args, "provider", None):
        data["provider"] = args.provider
    if getattr(args, "region", None):
        data["region"] = args.region
    return parse_deployment_profile(data)


def cmd_check(args: argparse.Namespace) -> int:
    spec_path = Path(args.spec).resolve()
    if not spec_path.is_file():
        print(f"error: spec file not found: {spec_path}", file=sys.stderr)
        return 2
    try:
        parsed = parse_spec(spec_path)
    except (SpecError, SpecValidationError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    print(
        f"OK: {spec_path.name} is valid LabSpec v2 "
        f"(id={parsed.spec.metadata.id}, machines={len(parsed.spec.machines)}, "
        f"vulns={len(parsed.spec.vulnerabilities)}, chains={len(parsed.spec.attack_chains)}, "
        f"hash={parsed.spec_hash[:12]})."
    )
    for w in parsed.warnings:
        print(f"  warning: {w}")
    for x in parsed.reconciliation.excluded_controls:
        print(f"  excluded control: {x.detail}")
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    """Pure deterministic translator: spec + primitives -> Terraform + Ansible (no static validation)."""
    spec_path = Path(args.spec).resolve()
    if not spec_path.is_file():
        print(f"error: spec file not found: {spec_path}", file=sys.stderr)
        return 2
    try:
        profile = _resolve_profile(args)
        parsed = load_spec_unvalidated(spec_path)
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    out_dir = Path(args.out_dir) if args.out_dir else GENERATED_DIR / parsed.spec.metadata.id
    res = translate_lab(spec_path, profile, out_dir, spec_path=spec_path)

    rel_out = out_dir.relative_to(REPO_ROOT) if out_dir.is_relative_to(REPO_ROOT) else out_dir
    print(f"OK: translated {spec_path.name} -> {rel_out} (provider={profile.provider}, region={profile.region})")
    print(f"  terraform: {res.terraform_dir}")
    print(f"  ansible:   {res.ansible_dir}")
    print(f"  manifest:  {out_dir / 'lab-manifest-v2.json'}")
    print(f"  artifacts: {len(res.artifacts)} resolved")

    if getattr(args, "plan", False):
        return run_terraform_plan(res.terraform_dir)
    return 0


def cmd_guardrail(args: argparse.Namespace) -> int:
    """Deterministic invariant gate before any cloud spend."""
    spec_path = Path(args.spec).resolve()
    if not spec_path.is_file():
        print(f"error: spec file not found: {spec_path}", file=sys.stderr)
        return 2
    try:
        parsed = parse_spec(spec_path)
    except (SpecError, SpecValidationError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    lab_id = parsed.spec.metadata.id
    lab_dir = Path(args.out_dir) if args.out_dir else GENERATED_DIR / lab_id
    manifest_path = lab_dir / "lab-manifest-v2.json"
    if not manifest_path.is_file():
        print(f"error: {manifest_path} not found — run `forge generate {args.spec}` first.", file=sys.stderr)
        return 2
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    failures: list[str] = []

    # #1 Isolation by construction
    if parsed.spec.network.isolation != "vpn-only":
        failures.append(f"#1 isolation: network.isolation is {parsed.spec.network.isolation!r}, must be 'vpn-only'")
    if not parsed.management_cidr or not parsed.bastion_ip:
        failures.append("#1 isolation: missing management_cidr or bastion_ip")

    # #2 Purple coupling: every vulnerability declares mitigate.summary
    for v in parsed.spec.vulnerabilities:
        if not v.mitigate.summary.strip():
            failures.append(f"#2 purple: vulnerability '{v.id}' has empty mitigate.summary")

    # #3 Reconciliation honoured
    recon = parsed.reconciliation
    if recon.on_conflict == "fail" and recon.failures:
        failures.append("#3 reconciliation: on_conflict=fail with unresolved conflicts")

    # #4 Lifecycle & remote state
    provider = manifest.get("provider")
    if not manifest.get("auto_shutdown"):
        failures.append("#4 lifecycle: auto_shutdown is missing from deployment profile")
    if not manifest.get("budget_alert_usd"):
        failures.append("#4 lifecycle: budget_alert_usd is missing from deployment profile")
    if provider and provider != "proxmox":
        for backend in lab_dir.glob("terraform/*/backend.hcl"):
            text = backend.read_text(encoding="utf-8").lower()
            if "storage_account_name" not in text and "dynamodb" not in text and "bucket" not in text:
                failures.append(f"#4 state: {backend} does not look like a remote backend")

    print(f"guardrail — {lab_id}")
    if failures:
        print("FAIL — invariant(s) violated:")
        for f in failures:
            print(f"  ✗ {f}")
    else:
        print("PASS — all machine-checkable invariants hold (#1 isolation, #2 purple coupling, #3 reconciliation, #4 lifecycle/state)")
    if provider == "proxmox":
        print("REVIEW — #4 state: provider 'proxmox' uses a local Terraform backend by design.")
    print("REVIEW — #6 authorized use: confirm this is an isolated lab for authorized testing.")
    return 1 if failures else 0


def cmd_validate(args: argparse.Namespace) -> int:
    spec_path = Path(args.spec).resolve()
    if not spec_path.is_file():
        print(f"error: spec file not found: {spec_path}", file=sys.stderr)
        return 2
    try:
        parsed = parse_spec(spec_path)
    except (SpecError, SpecValidationError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    lab_dir = Path(args.out_dir) if args.out_dir else GENERATED_DIR / parsed.spec.metadata.id
    executor = ValidationExecutor(lab_dir, parsed)
    report = executor.run(phase=args.phase)
    out = executor.save(report)
    print(f"{report.overall_status.upper()}: {report.summary} (saved to {out})")
    return 0 if report.overall_status == "passed" else 1


def cmd_state(args: argparse.Namespace) -> int:
    spec_path = Path(args.spec).resolve()
    if not spec_path.is_file():
        print(f"error: spec file not found: {spec_path}", file=sys.stderr)
        return 2
    try:
        parsed = parse_spec(spec_path)
    except (SpecError, SpecValidationError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    lab_dir = Path(args.out_dir) if args.out_dir else GENERATED_DIR / parsed.spec.metadata.id
    snapshot = discover_actual_state(lab_dir, parsed)
    save_actual_state(lab_dir, snapshot)
    drift = reconcile_states(parsed, snapshot)
    payload: dict[str, Any] = {
        "actual_state": snapshot.model_dump(mode="json"),
        "drift": drift.model_dump(mode="json"),
    }
    print(json.dumps(payload, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="forge", description="PurpleForge v2 deterministic engine CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Validate and reconcile a LabSpec v2 YAML file")
    p_check.add_argument("spec", help="Path to LabSpec v2 YAML file")
    p_check.set_defaults(func=cmd_check)

    p_gen = sub.add_parser("generate", help="Compile LabSpec v2 into Terraform, Ansible, artifacts, and lifecycle scripts")
    p_gen.add_argument("spec", help="Path to LabSpec v2 YAML file")
    p_gen.add_argument("--profile", help="Path to DeploymentProfile YAML (default: profiles/aws-default.yml)")
    p_gen.add_argument("--provider", choices=["aws", "azure", "proxmox"], help="Override provider in profile")
    p_gen.add_argument("--region", help="Override region in profile")
    p_gen.add_argument("--out-dir", help="Override output directory (default: generated/<lab-id>/)")
    p_gen.add_argument("--plan", action="store_true", help="Run terraform init/validate/plan after generation")
    p_gen.set_defaults(func=cmd_generate)

    p_guard = sub.add_parser("guardrail", help="Enforce deterministic security/cost invariants before deploy")
    p_guard.add_argument("spec", help="Path to LabSpec v2 YAML file")
    p_guard.add_argument("--out-dir", help="Override generated lab directory")
    p_guard.set_defaults(func=cmd_guardrail)

    p_val = sub.add_parser("validate", help="Run 3-level live validation (infrastructure, configuration, scenario)")
    p_val.add_argument("spec", help="Path to LabSpec v2 YAML file")
    p_val.add_argument("--phase", default="ad_hoc", choices=["post_deploy", "post_change", "ad_hoc", "final"])
    p_val.add_argument("--out-dir", help="Override generated lab directory")
    p_val.set_defaults(func=cmd_validate)

    p_state = sub.add_parser("state", help="Discover actual lab state and compute desired-vs-actual drift")
    p_state.add_argument("spec", help="Path to LabSpec v2 YAML file")
    p_state.add_argument("--out-dir", help="Override generated lab directory")
    p_state.set_defaults(func=cmd_state)

    p_deploy = sub.add_parser("deploy", help="Deterministic deploy (guardrail + generated deploy.sh)")
    p_deploy.add_argument("spec", help="Path to LabSpec v2 YAML file")
    p_deploy.add_argument("--out-dir", help="Override generated lab directory")
    p_deploy.add_argument("--skip-guardrail", action="store_true")
    p_deploy.add_argument("--sizes-only", action="store_true")
    p_deploy.set_defaults(func=cmd_deploy)

    p_teardown = sub.add_parser("teardown", help="Deterministic teardown to cost-zero")
    p_teardown.add_argument("spec", help="Path to LabSpec v2 YAML file")
    p_teardown.add_argument("--out-dir", help="Override generated lab directory")
    p_teardown.add_argument("--force", action="store_true")
    p_teardown.set_defaults(func=cmd_teardown)

    p_reset = sub.add_parser("reset", help="Re-run Ansible or rollback to clean snapshot")
    p_reset.add_argument("spec", help="Path to LabSpec v2 YAML file")
    p_reset.add_argument("--out-dir", help="Override generated lab directory")
    p_reset.add_argument("--snapshot", action="store_true")
    p_reset.set_defaults(func=cmd_reset)

    for name, fn, help_txt in (
        ("stop", cmd_stop, "Gracefully power off every VM (state untouched)"),
        ("start", cmd_start, "Power on a stopped lab and reconnect WireGuard"),
        ("restart", cmd_restart, "Reboot every VM"),
    ):
        p = sub.add_parser(name, help=help_txt)
        p.add_argument("spec", help="Path to LabSpec v2 YAML file")
        p.add_argument("--out-dir", help="Override generated lab directory")
        p.set_defaults(func=fn)

    p_destroy = sub.add_parser("destroy", help="Low-level terraform destroy + cost-zero verification")
    p_destroy.add_argument("spec", help="Path to LabSpec v2 YAML file")
    p_destroy.add_argument("--out-dir", help="Override generated lab directory")
    p_destroy.add_argument("--yes", action="store_true")
    p_destroy.add_argument("--check-only", action="store_true")
    p_destroy.set_defaults(func=cmd_destroy)

    args = parser.parse_args()
    return args.func(args)


__all__ = [
    # core
    "CONTROL_CIS_RULES_PATH", "DEFENSE_PROFILES_DIR", "EDR_DIR", "ENDPOINT_PROBES",
    "GENERATED_DIR", "HARDENING_DIR", "IANA_TO_WINDOWS_TIMEZONE", "PRIMITIVES_DIR", "PROFILES_DIR",
    "REPO_ROOT", "SCHEMA_V2_PATH", "SSH_PORT", "TEMPLATES_DIR", "THEMES_DIR",
    "WINDOWS_ADMIN_USERNAME", "WINRM_AUTOMATION_USERNAME", "WINRM_PORT",
    "SpecError", "deep_merge", "generate_password", "load_v2_schema", "load_yaml",
    "parse_auto_shutdown", "parse_auto_shutdown_cron", "stable_octet", "yaml_scalar",
    # primitives & pure translator
    "PrimitiveDef", "PrimitiveStep", "TranslationResult",
    "compile_primitive_rollback", "compile_primitive_step",
    "get_primitive", "list_primitives", "load_primitives_catalog",
    "load_spec_unvalidated", "translate_lab",
    # spec
    "DeploymentProfile", "LabSpecV2", "ParsedSpec", "SpecValidationError",
    "parse_deployment_profile", "parse_spec", "reconcile_defense",
    # artifacts
    "ArtifactResolver", "ResolvedArtifact",
    # infra
    "BACKENDS", "AwsBackend", "AzureBackend", "ProviderBackend", "ProxmoxBackend",
    "derive_v2_secrets", "generate_infrastructure",
    # config
    "HotChangeStep", "generate_configuration", "generate_hot_change_playbook",
    # state
    "ActualStateSnapshot", "DriftReport", "reconcile_states",
    "discover_actual_state", "load_actual_state", "save_actual_state",
    # validation
    "ValidationExecutor", "ValidationReport",
    # lifecycle
    "clean_snapshot_name", "cmd_deploy", "cmd_destroy", "cmd_reset",
    "cmd_restart", "cmd_start", "cmd_stop", "cmd_teardown",
    "run_terraform_plan", "verify_aws_teardown", "verify_azure_teardown",
    # cli
    "cmd_check", "cmd_generate", "cmd_guardrail", "cmd_state", "cmd_validate", "main",
]
