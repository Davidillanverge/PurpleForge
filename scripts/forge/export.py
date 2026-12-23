"""Portable lab export: one ``.tar.gz`` anyone can deploy in their own account.

The bundle is a mini PurpleForge tree (the generated scripts resolve
``<root>/templates`` and ``<root>/scripts`` relatively) compiled from the spec into a
clean directory. Nothing is ever copied from the live ``generated/<lab>/`` except the spec,
the deployment profile, the uploads the spec references and ``lab-report.md`` (redacted), so
Terraform state, SSH/WireGuard keys and project ids cannot leak into it.
"""

from __future__ import annotations

import gzip
import json
import re
import secrets as pysecrets
import shutil
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jinja2
import yaml

from .core import REPO_ROOT, TEMPLATES_DIR, SpecError, dump_yaml
from .deploy_guide import render_deploy_guide, with_deploy_guide
from .infra import wazuh_enabled
from .models import DeploymentProfile, LabSpecV2, ParsedSpec
from .primitives import UPLOAD_SRC_RE
from .secrets import derive_secrets
from .spec import load_raw_spec, parse_spec
from .translator import translate_lab

#: What `forge configure|validate` import at runtime (versions as in pyproject.toml).
REQUIREMENTS = (
    "PyYAML==6.0.3",
    "Jinja2==3.1.6",
    "ldap3==2.9.1",
    "httpx==0.28.1",
    "pydantic>=2.11.9,<2.13",
    "pywinrm>=0.4.3",
)

_ENGINE_DIRS = ("scripts/forge", "catalog", "templates", "profiles")
_IGNORE = shutil.ignore_patterns("__pycache__", "*.pyc", ".terraform", ".terraform.lock.hcl", "*.tfstate*")

_CLI = {"aws": ", `aws`", "azure": ", `az`", "gcp": ", `gcloud`", "proxmox": ""}
_AUTH = {
    "aws": "```bash\naws configure        # or: export AWS_PROFILE=<profile>\n```",
    "azure": "```bash\naz login\naz account set --subscription <subscription-id>\n```",
    "gcp": "```bash\ngcloud auth login\ngcloud auth application-default login\ngcloud config set project <project-id>\n```",
    "proxmox": (
        "```bash\nexport PROXMOX_VE_ENDPOINT=https://<your-host>:8006/\n"
        "export PROXMOX_VE_API_TOKEN='<user>@pam!<token>=<secret>'\n"
        "export PROXMOX_VE_INSECURE=true   # only with a self-signed certificate\n```\n\n"
        "Then copy `host.auto.tfvars.example.json` to `host.auto.tfvars.json` in\n"
        "`generated/{lab}/terraform/proxmox/` and set your node, bridges, storage and VM template ids."
    ),
}

#: Deploy-time settings a rendered deploy.sh refuses to run without.
_REQUIRED_VAR_RE = re.compile(r'\[ -n "\$\{((?:PF|MDE)_\w+):-\}" \].*\|\| die')


@dataclass
class ExportResult:
    lab_id: str
    path: Path
    files: int
    warnings: list[str] = field(default_factory=list)


def _portable_profile(profile: DeploymentProfile, warnings: list[str]) -> DeploymentProfile:
    """Drop what only exists in the exporter's account; keep on/off choices for telemetry and BAS."""
    if profile.image_overrides:
        warnings.append(
            "The original used custom VM images from its author's account "
            f"({', '.join(sorted(profile.image_overrides))}); this package uses stock images. "
            "Set PF_IMAGE_ID (PF_TEMPLATE_ID on Proxmox) to use your own."
        )

    def switches(section: dict[str, Any]) -> dict[str, Any]:
        return {
            name: {k: v for k, v in cfg.items() if k in ("provider", "enabled")}
            for name, cfg in section.items()
            if isinstance(cfg, dict)
        }

    return profile.model_copy(
        update={"image_overrides": {}, "telemetry": switches(profile.telemetry), "bas": switches(profile.bas)}
    )


def _hardcoded_derived_values(spec: LabSpecV2, text: str) -> list[str]:
    """Names of seed-derived users/flags whose value is also written literally in the spec."""
    # Two seeds: a value that is the same under both (explicit password, fixed flag) is not seed-derived.
    now = derive_secrets(spec)
    other = derive_secrets(spec.model_copy(update={"metadata": spec.metadata.model_copy(update={"seed": spec.metadata.seed + 1})}))
    pairs = [(f"user {k}", v, other["ad_users"][k]) for k, v in now["ad_users"].items()]
    pairs += [(f"flag {k}", v, other["flags"][k]) for k, v in now["flags"].items()]
    pairs += [
        (f"user {m}/{u}", v, other["local_users"][m][u]) for m, users in now["local_users"].items() for u, v in users.items()
    ]
    return sorted({name for name, value, alt in pairs if value != alt and value in text})


def _reseed(text: str, raw: dict[str, Any], seed: int) -> str:
    """Spec text with a new ``metadata.seed``; keeps the author's formatting when it can."""
    want = {**raw, "metadata": {**raw["metadata"], "seed": seed}}
    candidate = re.sub(r"(?m)^(\s+seed:\s*)\d+", rf"\g<1>{seed}", text, count=1)
    try:
        if yaml.safe_load(candidate) == want:
            return candidate
    except yaml.YAMLError:
        pass
    return dump_yaml(want)


def _copy_uploads(text: str, root: Path) -> list[str]:
    copied = sorted({m.group(0) for m in UPLOAD_SRC_RE.finditer(text)})
    for rel in copied:
        src = (REPO_ROOT / rel).resolve()
        if not src.is_relative_to(REPO_ROOT / "generated") or not src.is_file():
            raise SpecError(f"the spec copies {rel} to a VM, but that file no longer exists: restore it or remove the step")
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    return copied


def _render_docs(
    root: Path, parsed: ParsedSpec, profile: DeploymentProfile, *, uploads: bool, report: bool, warnings: list[str]
) -> None:
    lab_id = parsed.spec.metadata.id
    deploy_sh = (root / "generated" / lab_id / "deploy.sh").read_text(encoding="utf-8")
    env_vars = list(dict.fromkeys(_REQUIRED_VAR_RE.findall(deploy_sh)))
    if wazuh_enabled(profile):
        env_vars += ["PF_WAZUH_MANAGER", "PF_WAZUH_AGENT_VERSION"]
    ctx = {
        "lab_name": lab_id,
        "title": parsed.spec.metadata.name,
        "provider": profile.provider,
        "region": profile.region,
        "machines": [
            {"id": m.id, "role": m.role, "os": m.os.distro, "ip": parsed.resolved_ips[m.id]} for m in parsed.spec.machines
        ],
        "cli": _CLI[profile.provider],
        "auth": _AUTH[profile.provider].replace("{lab}", lab_id),
        "env_vars": env_vars,
        "uploads": uploads,
        "report": report,
        "warnings": warnings,
    }
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR / "export")), keep_trailing_newline=True)
    (root / "README.md").write_text(env.get_template("README.md.j2").render(**ctx), encoding="utf-8")
    guide = render_deploy_guide(parsed.spec, profile, report=False)
    (root / "CLOUD-ACCOUNTS.md").write_text(guide, encoding="utf-8")
    script = root / "lab.sh"
    script.write_text(env.get_template("lab.sh.j2").render(**ctx), encoding="utf-8")
    script.chmod(0o755)
    (root / "requirements.txt").write_text("\n".join(REQUIREMENTS) + "\n", encoding="utf-8")
    if env_vars:
        lines = ["# Settings this lab needs to deploy. Copy to .env and fill in (quote values with spaces).", ""]
        (root / ".env.example").write_text("\n".join([*lines, *(f"{v}=" for v in env_vars), ""]), encoding="utf-8")


_REPORT_BASTION_RE = re.compile(r"[Bb]astion public IP\W+(\d{1,3}(?:\.\d{1,3}){3})\b")


def _copy_report(src_dir: Path, lab_dir: Path, parsed: ParsedSpec, profile: DeploymentProfile, warnings: list[str]) -> bool:
    """Ship the lab guide without the exporter's bastion address or local paths."""
    src = src_dir / "lab-report.md"
    if not src.is_file():
        warnings.append("This lab had no report yet, so the package does not include one.")
        return False
    text = src.read_text(encoding="utf-8")
    for ip in set(_REPORT_BASTION_RE.findall(text)):
        text = re.sub(rf"(?<![\d.]){re.escape(ip)}(?![\d.])", "<bastion-public-ip>", text)
    text = text.replace(f"{REPO_ROOT}/", "")
    # reports written before 2026-12-23 name a WireGuard file that never existed
    text = text.replace("./wg-client.conf", f"./terraform/{profile.provider}/ssh_keys/pf-lab.conf")
    sec = derive_secrets(parsed.spec)
    values = [sec["admin_password"], *sec["ad_users"].values(), *sec["flags"].values()]
    if any(v not in text for v in values):
        warnings.append(
            "The report was written for an older version of the lab: some of its passwords or flags no longer match."
        )
    text = with_deploy_guide(text, parsed.spec, profile)
    (lab_dir / "lab-report.md").write_text(text, encoding="utf-8")
    return True


def _strip_local_paths(lab_dir: Path, root: Path) -> None:
    """The compiler records absolute artifact paths; make them relative to the bundle root."""
    prefix = f"{root}/".encode()
    for p in lab_dir.rglob("*.json"):
        data = p.read_bytes()
        if prefix in data:
            p.write_bytes(data.replace(prefix, b""))


def _pack(root: Path, dest: Path) -> int:
    """Write ``root`` as a tar.gz with neutral owner/mtime (no local user name, reproducible)."""

    def neutral(ti: tarfile.TarInfo) -> tarfile.TarInfo:
        ti.uid = ti.gid = ti.mtime = 0
        ti.uname = ti.gname = ""
        ti.mode = 0o755 if ti.isdir() or ti.mode & 0o100 else 0o644
        return ti

    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("wb") as fh, gzip.GzipFile(filename="", fileobj=fh, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tar:
            tar.add(root, arcname=root.name, filter=neutral)
    return sum(1 for p in root.rglob("*") if p.is_file())


def export_lab(
    spec_path: Path,
    profile: DeploymentProfile,
    dest: Path,
    *,
    new_passwords: bool = False,
    allow_network: bool = False,
) -> ExportResult:
    """Compile ``spec_path`` into a sanitized, self-contained bundle at ``dest``.

    The seed is kept, so the package has the same passwords and flags as the exporter's lab and its
    report stays valid. ``new_passwords`` picks another seed and leaves the report out.
    """
    parsed = parse_spec(spec_path)
    text = spec_path.read_text(encoding="utf-8")
    raw = load_raw_spec(spec_path)
    lab_id = parsed.spec.metadata.id
    warnings: list[str] = []
    profile = _portable_profile(profile, warnings)

    if new_passwords:
        hardcoded = _hardcoded_derived_values(parsed.spec, text)
        if hardcoded:
            raise SpecError(
                "the spec hardcodes values derived from its seed, so its passwords can't be changed without "
                f"breaking it ({', '.join(hardcoded)}): export it without --new-passwords"
            )
        text = _reseed(text, raw, pysecrets.randbelow(2**31))
    elif spec_path.suffix.lower() == ".json":
        text = dump_yaml(raw)

    with tempfile.TemporaryDirectory(prefix="pf-export-") as tmp:
        root = Path(tmp).resolve() / f"{lab_id}-lab"
        lab_dir = root / "generated" / lab_id
        lab_dir.mkdir(parents=True)
        for rel in _ENGINE_DIRS:
            shutil.copytree(REPO_ROOT / rel, root / rel, ignore=_IGNORE)
        spec_out = lab_dir / "spec.yml"
        spec_out.write_text(text, encoding="utf-8")
        uploads = _copy_uploads(text, root)
        result = translate_lab(spec_out, profile, lab_dir, repo_root=REPO_ROOT, allow_network=allow_network)
        skipped = [a.id for a in result.artifacts if a.kind in ("http_file", "http_archive") and not a.local_dir]
        if skipped:
            warnings.append(
                f"These downloads are not included in the package: {', '.join(skipped)}. "
                "The author can include them with `forge export --allow-network`."
            )
        for art in result.artifacts:
            if art.kind == "vendor_module":  # `configure` resolves it again from the bundle's own vendor/
                src, dst = REPO_ROOT / art.provenance, root / art.provenance
                dst.parent.mkdir(parents=True, exist_ok=True)
                if src.is_dir():
                    shutil.copytree(src, dst, ignore=shutil.ignore_patterns(".git", ".git*"), dirs_exist_ok=True)
                else:
                    shutil.copy2(src, dst)
        _strip_local_paths(lab_dir, root)
        report = not new_passwords and _copy_report(spec_path.parent, lab_dir, result.parsed, profile, warnings)
        _render_docs(root, result.parsed, profile, uploads=bool(uploads), report=report, warnings=warnings)
        files = _pack(root, dest)
    return ExportResult(lab_id=lab_id, path=dest, files=files, warnings=warnings)


def retarget_profile(
    current: DeploymentProfile, *, provider: str | None, region: str, no_telemetry: bool
) -> DeploymentProfile:
    """``current`` moved to another provider/region, dropping sizes and images that only exist in the old one."""
    update: dict[str, Any] = {"region": region}
    if provider and provider != current.provider:
        update |= {"provider": provider, "bastion_size": None, "sizing_overrides": {}, "image_overrides": {}}
    if no_telemetry:
        update |= {"telemetry": {}, "bas": {}}
    return DeploymentProfile.model_validate({**current.model_dump(), **update})


def has_live_deployment(lab_dir: Path) -> bool:
    """``terraform init`` ran here and no verified teardown (which purges both markers) followed."""
    return (lab_dir / "terraform-outputs.json").is_file() or any(lab_dir.glob("terraform/*/.terraform"))


def had_downloads(lab_dir: Path) -> bool:
    """Whether the last compile resolved http artifacts, so a recompile must download them too."""
    try:
        manifest = json.loads((lab_dir / "artifacts" / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return any(a.get("kind") in ("http_file", "http_archive") and a.get("local_dir") for a in manifest["artifacts"])
