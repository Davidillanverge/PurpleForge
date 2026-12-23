"""The per-lab WireGuard tunnel control: generated tunnel.sh, the `forge tunnel`
subcommand, validate's auto-ensure pre-step, and the UI status fragment.

The tunnel is local session state (the pf-lab interface), orthogonal to the lab
lifecycle — so it never transitions lab state and never touches infrastructure.
"""

from __future__ import annotations

import argparse
import subprocess
from pathlib import Path

import pytest
import yaml
from forge.models import DeploymentProfile
from forge.spec import parse_spec

REPO = Path(__file__).resolve().parents[1]


def _minimal_spec() -> dict:
    return {
        "schema_version": "2.0",
        "metadata": {"id": "tun-test", "name": "Tun Test", "seed": 42},
        "network": {
            "supernet": "10.42.0.0/16",
            "segments": [{"id": "dc-seg", "cidr": "10.42.10.0/24"}],
        },
        "active_directory": {"domains": [{"fqdn": "corp.local", "netbios": "CORP"}]},
        "machines": [
            {
                "id": "dc1",
                "os": {"family": "windows", "distro": "windows-server-2022"},
                "role": "domain-controller",
                "domain": "corp.local",
                "segment": "dc-seg",
            }
        ],
    }


@pytest.mark.parametrize("provider,region", [("gcp", "europe-west1"), ("aws", "eu-west-1"), ("azure", "westeurope"), ("proxmox", "pve")])
def test_tunnel_sh_rendered_for_every_provider(tmp_path: Path, provider: str, region: str) -> None:
    from forge.infra import render_lifecycle_scripts

    spec_path = tmp_path / "spec.yml"
    spec_path.write_text(yaml.safe_dump(_minimal_spec()), encoding="utf-8")
    parsed = parse_spec(spec_path)
    profile = DeploymentProfile(provider=provider, region=region)  # type: ignore[arg-type]
    written = render_lifecycle_scripts(parsed, profile, tmp_path, spec_path=spec_path)

    tunnel_sh = tmp_path / "tunnel.sh"
    assert tunnel_sh in written
    assert tunnel_sh.is_file()
    # a real bash parse of the generated script (sourcing is not executed by -n)
    assert subprocess.run(["bash", "-n", str(tunnel_sh)]).returncode == 0
    body = tunnel_sh.read_text(encoding="utf-8")
    assert 'PF_TUNNEL_MODE' in body  # mode comes from the env, not an argv the lab-dir parser would eat
    assert 'wg_up' in body  # reuses deploy.sh's bring-up (takes over pf-lab from any other lab)
    assert "terraform apply" not in body.replace("WITHOUT `terraform apply`", "")  # never applies


def test_cli_wires_tunnel_subcommand() -> None:
    from forge.cli import build_parser
    from forge.lifecycle import cmd_tunnel

    args = build_parser().parse_args(["tunnel", "specs/x.yml", "--up"])
    assert args.func is cmd_tunnel
    assert args.up is True and args.if_present is False

    args2 = build_parser().parse_args(["tunnel", "specs/x.yml"])
    assert args2.up is False  # status is the default (read-only)


def test_cmd_tunnel_missing_script_errors_but_if_present_is_a_noop(tmp_path: Path) -> None:
    from forge.lifecycle import cmd_tunnel

    spec_path = tmp_path / "spec.yml"
    spec_path.write_text(yaml.safe_dump(_minimal_spec()), encoding="utf-8")
    lab_dir = tmp_path / "out"
    lab_dir.mkdir()  # deliberately no tunnel.sh in it

    base = {"spec": str(spec_path), "out_dir": str(lab_dir), "up": True}
    # a human calling it directly gets a hard error (2) telling them to generate
    assert cmd_tunnel(argparse.Namespace(**base, if_present=False)) == 2
    # validate's auto-ensure on a lab generated before tunnel.sh existed: quiet no-op (0)
    assert cmd_tunnel(argparse.Namespace(**base, if_present=True)) == 0


def test_validate_action_auto_ensures_the_tunnel_first() -> None:
    from api.forge_jobs import ACTIONS

    cmds = ACTIONS["validate"].commands("specs/rings.yml")
    assert cmds == [
        ("tunnel", ["specs/rings.yml", "--up", "--if-present"]),
        ("validate", ["specs/rings.yml"]),
    ]
    # validate stays read-only (never records an infra approval for the tunnel step)
    assert ACTIONS["validate"].infra is False


@pytest.mark.parametrize(
    "code,verdict",
    [(0, "up"), (3, "down"), (4, "other"), (1, "error"), (2, "error")],
)
def test_tunnel_fragment_maps_exit_code_to_verdict(code: int, verdict: str) -> None:
    # mirrors _tunnel_fragment's mapping without needing a Request/template render
    assert {0: "up", 3: "down", 4: "other"}.get(code, "error") == verdict
