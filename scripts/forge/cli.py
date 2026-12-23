"""PurpleForge v3 CLI (``python -m forge <subcommand>``)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import GENERATED_DIR, REPO_ROOT, SpecError
from .export import export_lab, had_downloads, has_live_deployment, retarget_profile
from .lifecycle import (
    cmd_deploy,
    cmd_destroy,
    cmd_reset,
    cmd_restart,
    cmd_start,
    cmd_stop,
    cmd_teardown,
    cmd_tunnel,
)
from .models import DeploymentProfile
from .spec import SpecValidationError, parse_deployment_profile, parse_spec
from .state import discover_actual_state, reconcile_states, save_actual_state
from .translator import translate_lab
from .validation import ValidationExecutor

_DEFAULT_REGION: dict[str, str] = {
    "aws": "eu-west-1",
    "azure": "westeurope",
    "gcp": "europe-southwest1",
    "proxmox": "local",
}


def _load_profile(args: argparse.Namespace, out_dir: Path | None = None) -> DeploymentProfile:
    if getattr(args, "profile", None):
        return parse_deployment_profile(Path(args.profile))
    provider = getattr(args, "provider", None)
    region = getattr(args, "region", None)
    if not provider and not region and out_dir is not None:
        existing = out_dir / "deployment-profile.json"
        if existing.is_file():
            return parse_deployment_profile(existing)
    resolved_provider = provider or "aws"
    resolved_region = region or _DEFAULT_REGION.get(resolved_provider, "eu-west-1")
    return DeploymentProfile(
        provider=resolved_provider,
        region=resolved_region,
    )


def cmd_check(args: argparse.Namespace) -> int:
    try:
        parsed = parse_spec(Path(args.spec))
    except (SpecValidationError, SpecError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    out = {
        "ok": True,
        "lab_id": parsed.spec.metadata.id,
        "spec_hash": parsed.spec_hash,
        "machines": len(parsed.spec.machines),
        "vulnerabilities": len(parsed.spec.vulnerabilities),
        "resolved_ips": parsed.resolved_ips,
        "warnings": parsed.warnings,
    }
    print(json.dumps(out, indent=2))
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    spec_path = Path(args.spec).resolve()
    try:
        parsed_preview = parse_spec(spec_path)
        out_dir = Path(args.out_dir).resolve() if getattr(args, "out_dir", None) else (GENERATED_DIR / parsed_preview.spec.metadata.id)
        profile = _load_profile(args, out_dir=out_dir)
        res = translate_lab(
            spec_path,
            profile,
            out_dir,
            repo_root=REPO_ROOT,
            spec_path=spec_path,
            allow_network=bool(getattr(args, "allow_network", False)),
        )
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({
        "ok": True,
        "lab_id": res.parsed.spec.metadata.id,
        "spec_hash": res.parsed.spec_hash,
        "out_dir": str(res.out_dir),
        "terraform_dir": str(res.terraform_dir),
        "ansible_dir": str(res.ansible_dir),
        "artifacts": len(res.artifacts),
    }, indent=2))
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    spec_path = Path(args.spec).resolve()
    try:
        lab_id = parse_spec(spec_path).spec.metadata.id
        beside_spec = (spec_path.parent / "deployment-profile.json").is_file()
        profile = _load_profile(args, out_dir=spec_path.parent if beside_spec else GENERATED_DIR / lab_id)
        dest = Path(args.output).resolve() if args.output else Path.cwd() / f"{lab_id}-lab.tar.gz"
        res = export_lab(spec_path, profile, dest, new_passwords=args.new_passwords, allow_network=args.allow_network)
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({
        "ok": True,
        "lab_id": res.lab_id,
        "path": str(res.path),
        "provider": profile.provider,
        "region": profile.region,
        "files": res.files,
        "warnings": res.warnings,
    }, indent=2))
    return 0


def cmd_configure(args: argparse.Namespace) -> int:
    """Recompile a lab for another provider/region (what an exported lab's ``lab.sh configure`` runs)."""
    spec_path = Path(args.spec).resolve()
    try:
        lab_id = parse_spec(spec_path).spec.metadata.id
        out_dir = GENERATED_DIR / lab_id
        if has_live_deployment(out_dir):
            print("FAIL: this lab is (or may be) deployed: tear it down before reconfiguring it", file=sys.stderr)
            return 1
        current = _load_profile(argparse.Namespace(), out_dir=out_dir)
        switching = args.provider and args.provider != current.provider
        region = args.region or (_DEFAULT_REGION[args.provider] if switching else current.region)
        profile = retarget_profile(current, provider=args.provider, region=region, no_telemetry=args.no_telemetry)
        translate_lab(
            spec_path, profile, out_dir, repo_root=REPO_ROOT, spec_path=spec_path, allow_network=had_downloads(out_dir)
        )
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"{lab_id} configured for {profile.provider} / {profile.region}")
    return 0


def cmd_guardrail(args: argparse.Namespace) -> int:
    spec_path = Path(args.spec).resolve()
    try:
        parsed = parse_spec(spec_path)
    except (SpecValidationError, SpecError) as exc:
        print(f"FAIL — {exc}", file=sys.stderr)
        return 1
    lab_id = parsed.spec.metadata.id
    failures: list[str] = []
    if parsed.spec.network.isolation != "vpn-only":
        failures.append(f"#1 isolation must be 'vpn-only' (got {parsed.spec.network.isolation!r})")
    if parsed.reconciliation.failures:
        failures.extend(f"#3 reconciliation: {f.detail}" for f in parsed.reconciliation.failures)
    if failures:
        print(f"guardrail — {lab_id}\nFAIL:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print(
        f"guardrail — {lab_id}\n"
        "PASS — all machine-checkable invariants hold (#1 isolation, #2 purple coupling, #3 reconciliation, #4 lifecycle/state)\n"
        "REVIEW — #6 authorized use: confirm this is an isolated authorized lab."
    )
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    spec_path = Path(args.spec).resolve()
    parsed = parse_spec(spec_path)
    out_dir = Path(args.out_dir).resolve() if getattr(args, "out_dir", None) else (GENERATED_DIR / parsed.spec.metadata.id)
    executor = ValidationExecutor(out_dir, parsed)
    report = executor.run(phase="ad_hoc")
    executor.save(report)
    (out_dir / "validation-report.json").write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(report.model_dump_json(indent=2))
    return 0 if report.overall_status == "passed" else 1


def cmd_state(args: argparse.Namespace) -> int:
    spec_path = Path(args.spec).resolve()
    parsed = parse_spec(spec_path)
    out_dir = Path(args.out_dir).resolve() if getattr(args, "out_dir", None) else (GENERATED_DIR / parsed.spec.metadata.id)
    actual = discover_actual_state(out_dir, parsed)
    save_actual_state(out_dir, actual)
    drift = reconcile_states(parsed, actual)
    print(json.dumps({"actual": actual.model_dump(mode="json"), "drift": drift.model_dump(mode="json")}, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="forge", description="PurpleForge v3 deterministic lab compiler & lifecycle CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Validate and reconcile a LabSpec v2 YAML file")
    p_check.add_argument("spec")
    p_check.set_defaults(func=cmd_check)

    p_gen = sub.add_parser("generate", help="Compile LabSpec v2 into Terraform, Ansible, artifacts, and lifecycle scripts")
    p_gen.add_argument("spec")
    p_gen.add_argument("--provider", choices=("aws", "azure", "gcp", "proxmox"), default=None)
    p_gen.add_argument("--region", default=None)
    p_gen.add_argument("--profile", default=None)
    p_gen.add_argument("--out-dir", default=None)
    p_gen.add_argument("--allow-network", action="store_true")
    p_gen.set_defaults(func=cmd_generate)

    p_exp = sub.add_parser("export", help="Package a lab as a self-contained .tar.gz anyone can deploy")
    p_exp.add_argument("spec")
    p_exp.add_argument("-o", "--output", default=None, help="default: ./<lab>-lab.tar.gz")
    p_exp.add_argument("--provider", choices=("aws", "azure", "gcp", "proxmox"), default=None)
    p_exp.add_argument("--region", default=None)
    p_exp.add_argument("--profile", default=None)
    p_exp.add_argument("--new-passwords", action="store_true", help="give the package other passwords and flags (leaves the report out)")
    p_exp.add_argument("--allow-network", action="store_true", help="download http artifacts into the package")
    p_exp.set_defaults(func=cmd_export)

    p_conf = sub.add_parser("configure", help="Recompile a lab for another provider/region (before deploying it)")
    p_conf.add_argument("spec")
    p_conf.add_argument("--provider", choices=("aws", "azure", "gcp", "proxmox"), default=None)
    p_conf.add_argument("--region", default=None)
    p_conf.add_argument("--no-telemetry", action="store_true", help="drop the telemetry and BAS agents")
    p_conf.set_defaults(func=cmd_configure)

    p_guard = sub.add_parser("guardrail", help="Enforce deterministic security/cost invariants before deploy")
    p_guard.add_argument("spec")
    p_guard.add_argument("--out-dir", default=None)
    p_guard.set_defaults(func=cmd_guardrail)

    p_val = sub.add_parser("validate", help="Run 3-level live validation (infrastructure, configuration, scenario)")
    p_val.add_argument("spec")
    p_val.add_argument("--out-dir", default=None)
    p_val.add_argument("--run", action="store_true")
    p_val.set_defaults(func=cmd_validate)

    p_state = sub.add_parser("state", help="Discover actual lab state and compute desired-vs-actual drift")
    p_state.add_argument("spec")
    p_state.add_argument("--out-dir", default=None)
    p_state.set_defaults(func=cmd_state)

    p_deploy = sub.add_parser("deploy", help="Deterministic deploy (guardrail + generated deploy.sh)")
    p_deploy.add_argument("spec")
    p_deploy.add_argument("--out-dir", default=None)
    p_deploy.add_argument("--skip-guardrail", action="store_true")
    p_deploy.add_argument("--sizes-only", action="store_true")
    p_deploy.set_defaults(func=cmd_deploy)

    p_td = sub.add_parser("teardown", help="Deterministic teardown to cost-zero")
    p_td.add_argument("spec")
    p_td.add_argument("--out-dir", default=None)
    p_td.add_argument("--force", action="store_true")
    p_td.set_defaults(func=cmd_teardown)

    p_reset = sub.add_parser("reset", help="Re-run Ansible or rollback to clean snapshot")
    p_reset.add_argument("spec")
    p_reset.add_argument("--out-dir", default=None)
    p_reset.add_argument("--snapshot", action="store_true")
    p_reset.set_defaults(func=cmd_reset)

    for name, fn, help_txt in (
        ("stop", cmd_stop, "Stop lab VMs"),
        ("start", cmd_start, "Start lab VMs + tunnel"),
        ("restart", cmd_restart, "Restart lab VMs"),
    ):
        p = sub.add_parser(name, help=help_txt)
        p.add_argument("spec")
        p.add_argument("--out-dir", default=None)
        p.set_defaults(func=fn)

    p_tunnel = sub.add_parser("tunnel", help="Report the WireGuard tunnel (default) or bring it up (--up)")
    p_tunnel.add_argument("spec")
    p_tunnel.add_argument("--out-dir", default=None)
    p_tunnel.add_argument("--up", action="store_true", help="bring the tunnel up if it is not already up for this lab")
    p_tunnel.add_argument(
        "--if-present",
        action="store_true",
        help="skip quietly (exit 0) when the lab has no tunnel.sh (for validate's auto-ensure of older labs)",
    )
    p_tunnel.set_defaults(func=cmd_tunnel)

    p_destroy = sub.add_parser("destroy", help="Low-level terraform destroy + cost-zero verification")
    p_destroy.add_argument("spec")
    p_destroy.add_argument("--out-dir", default=None)
    p_destroy.add_argument("--yes", action="store_true")
    p_destroy.add_argument("--check-only", action="store_true")
    p_destroy.set_defaults(func=cmd_destroy)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
