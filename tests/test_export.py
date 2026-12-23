"""`forge export`: the package leaks nothing from the exporter and works on its own."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tarfile
import tomllib

import pytest
import yaml
from _helpers import REPO_ROOT
from forge import export as export_mod
from forge.core import SpecError
from forge.deploy_guide import REPORT_HEADING, with_deploy_guide
from forge.export import REQUIREMENTS, export_lab, retarget_profile
from forge.models import DeploymentProfile
from forge.secrets import derive_secrets
from forge.spec import parse_spec

SPEC = """\
schema_version: "2.0"
metadata:
  id: share-me
  name: Share Me  # keep this comment
  seed: 4242
network:
  isolation: vpn-only
  supernet: 10.42.0.0/16
  segments:
    - {id: corp, cidr: 10.42.10.0/24}
machines:
  - id: web01
    os: {family: linux, distro: ubuntu-24.04}
    role: app-server
    segment: corp
    local_users:
      - {username: svc_app}
artifacts:
  - id: site
    kind: inline_files
    target_machines: [web01]
    destination: /srv/www
    files:
      - {path: index.html, content: "hello"}
"""

PROFILE = DeploymentProfile(
    provider="aws",
    region="eu-west-1",
    image_overrides={"web01": "ami-0123private"},
    telemetry={"siem": {"provider": "elastic", "enabled": True, "url": "https://fleet.private"}},
)


@pytest.fixture
def spec(tmp_path):
    p = tmp_path / "live" / "share-me" / "spec.yml"
    p.parent.mkdir(parents=True)
    p.write_text(SPEC, encoding="utf-8")
    return p


def unpack(tgz, dest):
    with tarfile.open(tgz) as tar:
        members = tar.getmembers()
        tar.extractall(dest, filter="data")
    return dest / "share-me-lab", members


def run(root, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PF_", "PYTHONPATH"))}
    return subprocess.run([str(root / "lab.sh"), *args], capture_output=True, text=True, env=env, cwd=root.parent)


def test_package_leaks_nothing_from_the_exporter(spec, tmp_path):
    (spec.parent / "terraform.tfstate").write_text("LIVE-STATE")
    live = derive_secrets(parse_spec(spec).spec)
    (spec.parent / "lab-report.md").write_text(
        f"- **WireGuard bastion public IP**: `203.0.113.7:51820`\nssh 203.0.113.7 wg-quick up ./wg-client.conf\n"
        f"pw {live['admin_password']} at {REPO_ROOT}/generated\n"
    )
    res = export_lab(spec, PROFILE, tmp_path / "out.tgz")
    root, members = unpack(res.path, tmp_path / "x")

    assert all(m.uname == "" and m.uid == 0 for m in members)
    forbidden = [
        str(REPO_ROOT), "/pf-export-", str(spec.parent), "LIVE-STATE", "ami-0123private", "fleet.private",
        "203.0.113.7",
    ]
    for p in (p for p in root.rglob("*") if p.is_file()):
        body = p.read_text(encoding="utf-8", errors="replace")
        assert not [f for f in forbidden if f in body], p
    names = {p.name for p in root.rglob("*")}
    assert not names & {"__pycache__", ".terraform", ".env", "ssh_keys", "terraform-outputs.json"}
    assert any("custom VM images" in w for w in res.warnings)
    report = (root / "generated/share-me/lab-report.md").read_text()
    assert "ssh <bastion-public-ip> wg-quick up ./terraform/aws/ssh_keys/pf-lab.conf" in report
    # same lab, same passwords: the report stays valid
    assert not any("older version" in w for w in res.warnings)
    assert (root / "generated/share-me/spec.yml").read_text() == SPEC
    tfsecrets = json.loads((root / "generated/share-me/terraform/aws/secrets.auto.tfvars.json").read_text())
    assert tfsecrets["admin_password"] == live["admin_password"]


def test_new_passwords_rotates_the_seed_and_drops_the_report(spec, tmp_path):
    live = derive_secrets(parse_spec(spec).spec)
    (spec.parent / "lab-report.md").write_text(live["admin_password"])
    root, _ = unpack(export_lab(spec, PROFILE, tmp_path / "out.tgz", new_passwords=True).path, tmp_path / "x")
    for p in (p for p in root.rglob("*") if p.is_file()):
        assert live["admin_password"] not in p.read_text(encoding="utf-8", errors="replace"), p
    assert not (root / "generated/share-me/lab-report.md").exists()
    text = (root / "generated/share-me/spec.yml").read_text()
    assert "# keep this comment" in text
    exported, original = yaml.safe_load(text), yaml.safe_load(SPEC)
    assert exported["metadata"].pop("seed") != original["metadata"].pop("seed")
    assert exported == original


def test_package_runs_standalone(spec, tmp_path):
    root, _ = unpack(export_lab(spec, PROFILE, tmp_path / "out.tgz").path, tmp_path / "x")
    lab = root / "generated" / "share-me"
    for script in [root / "lab.sh", *lab.glob("*.sh")]:
        assert os.access(script, os.X_OK)
        assert subprocess.run(["bash", "-n", str(script)]).returncode == 0
    assert "PF_FLEET_URL=" in (root / ".env.example").read_text()
    assert (root / "templates/ansible/roles").is_dir()  # deploy.sh refuses to run without it
    assert "teardown" in run(root, "help").stdout
    assert run(root, "nope").returncode == 2

    # stand in for the venv lab.sh would pip-install
    (root / ".venv/bin").mkdir(parents=True)
    (root / ".venv/.ready").touch()
    wrapper = root / ".venv/bin/python"
    wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    wrapper.chmod(0o755)

    r = run(root, "configure", "--provider", "gcp", "--no-telemetry")
    assert r.returncode == 0, r.stderr
    profile = json.loads((lab / "deployment-profile.json").read_text())
    assert (profile["provider"], profile["region"], profile["telemetry"]) == ("gcp", "europe-southwest1", {})
    assert (lab / "terraform/gcp/main.tf").is_file() and "PF_FLEET_URL unset" not in (lab / "deploy.sh").read_text()
    assert run(root, "configure", "--region", "europe-west1").returncode == 0
    assert json.loads((lab / "deployment-profile.json").read_text())["provider"] == "gcp"

    (lab / "terraform/gcp/.terraform").mkdir()  # deployed: recompiling would orphan its state
    r = run(root, "configure", "--provider", "aws")
    assert r.returncode == 1 and "tear it down" in r.stderr


def test_hardcoded_derived_password_is_refused(spec, tmp_path):
    pw = derive_secrets(parse_spec(spec).spec)["local_users"]["web01"]["svc_app"]
    spec.write_text(SPEC.replace('content: "hello"', f"content: 'login with {pw}'"))
    with pytest.raises(SpecError, match="svc_app.*--new-passwords"):
        export_lab(spec, PROFILE, tmp_path / "out.tgz", new_passwords=True)
    export_lab(spec, PROFILE, tmp_path / "kept.tgz")
    root, _ = unpack(tmp_path / "kept.tgz", tmp_path / "x")
    assert "seed: 4242" in (root / "generated/share-me/spec.yml").read_text()


def test_referenced_uploads_travel_with_the_lab(spec, tmp_path, monkeypatch):
    rel = "generated/share-me/uploads/abc123/tool.bin"
    spec.write_text(
        SPEC.replace(
            "    local_users:",
            f"    custom_configs:\n      - {{primitive: copy_file, params: {{src: {rel}, path: /opt/tool.bin}}}}\n    local_users:",
        )
    )
    repo = tmp_path / "repo"
    repo.mkdir()
    for d in ("scripts", "catalog", "templates", "profiles"):
        (repo / d).symlink_to(REPO_ROOT / d)
    monkeypatch.setattr(export_mod, "REPO_ROOT", repo.resolve())
    with pytest.raises(SpecError, match="no longer exists"):
        export_lab(spec, PROFILE, tmp_path / "out.tgz")
    (repo / rel).parent.mkdir(parents=True)
    (repo / rel).write_bytes(b"\0payload")
    (repo / rel).with_name("unrelated.bin").write_bytes(b"x")
    root, _ = unpack(export_lab(spec, PROFILE, tmp_path / "out.tgz").path, tmp_path / "x")
    assert (root / rel).read_bytes() == b"\0payload"
    assert not (root / rel).with_name("unrelated.bin").exists()


def test_retarget_drops_provider_specific_sizes():
    cur = PROFILE.model_copy(update={"sizing_overrides": {"web01": "t3.large"}, "bastion_size": "t3.micro"})
    same = retarget_profile(cur, provider=None, region="us-east-1", no_telemetry=False)
    assert same.sizing_overrides and same.region == "us-east-1"
    moved = retarget_profile(cur, provider="azure", region="westeurope", no_telemetry=False)
    assert not moved.sizing_overrides and moved.bastion_size is None and moved.telemetry


def test_requirements_match_pyproject():
    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["project"]
    pinned = {*project["dependencies"], *project["optional-dependencies"]["app"]}
    assert set(REQUIREMENTS) <= pinned


def test_outdated_report_is_flagged(spec, tmp_path):
    (spec.parent / "lab-report.md").write_text("an old guide")
    assert any("older version" in w for w in export_lab(spec, PROFILE, tmp_path / "out.tgz").warnings)


def test_report_ends_with_one_up_to_date_deploy_guide(spec, tmp_path):
    parsed = parse_spec(spec).spec
    once = with_deploy_guide("# Lab\n\n## 9. Exploitation Guide\nx\n", parsed, PROFILE)
    assert with_deploy_guide(once, parsed, PROFILE) == once
    assert once.count(REPORT_HEADING) == 1 and once.startswith("# Lab\n\n## 9. Exploitation Guide\nx\n")
    assert "share-me-lab.tar.gz" in once and "This lab needs 4 vCPUs" in once
    (spec.parent / "lab-report.md").write_text("# Lab\n")
    root, _ = unpack(export_lab(spec, PROFILE, tmp_path / "out.tgz").path, tmp_path / "x")
    assert REPORT_HEADING in (root / "generated/share-me/lab-report.md").read_text()
    assert (root / "CLOUD-ACCOUNTS.md").is_file()
