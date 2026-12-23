"""Step-by-step guide to deploy a lab in a new AWS or GCP account (lab report appendix + export package)."""

from __future__ import annotations

import jinja2

from .core import TEMPLATES_DIR
from .models import DeploymentProfile, LabSpecV2

REPORT_HEADING = "## Appendix: Deploy This Lab in Your Own AWS or GCP Account"
_DEFAULT_REGIONS = {"aws": "eu-west-1", "gcp": "europe-west1"}


def render_deploy_guide(spec: LabSpecV2, profile: DeploymentProfile | None, *, report: bool) -> str:
    """The guide with this lab's name, regions and vCPU count; ``report`` nests it as an appendix."""
    regions = dict(_DEFAULT_REGIONS)
    if profile and profile.provider in regions:
        regions[profile.provider] = profile.region
    heading, title = REPORT_HEADING.split(" ", 1) if report else ("#", "Deploy this lab in your own AWS or GCP account")
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR / "export")), keep_trailing_newline=True)
    return env.get_template("cloud-accounts.md.j2").render(
        h=heading,
        title=title,
        lab_name=spec.metadata.id,
        machines=len(spec.machines),
        vcpus=2 * (len(spec.machines) + 1),  # every default size, bastion included, has 2 vCPUs
        aws_region=regions["aws"],
        gcp_region=regions["gcp"],
        report=report,
    )


def with_deploy_guide(markdown: str, spec: LabSpecV2, profile: DeploymentProfile | None) -> str:
    """``markdown`` ending in an up-to-date guide (always the last section, so an old one is replaced)."""
    body = markdown.split(f"\n{REPORT_HEADING}", 1)[0].rstrip()
    return f"{body}\n\n{render_deploy_guide(spec, profile, report=True)}"
