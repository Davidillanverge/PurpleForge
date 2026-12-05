"""Shared security lane policies and operator host prerequisite checks.

Single source of truth consumed by:
- ``src/crew/toolsets.py`` (CrewAI agents)
- ``src/agents/toolsets.py`` (CLI subscription brains)
- ``src/mcp_server/ops.py`` (MCP server)
"""

from __future__ import annotations

import shutil
from collections.abc import Callable
from enum import Enum


class Mode(str, Enum):
    DEPLOY = "deploy"
    TEARDOWN = "teardown"


FORGE_BY_MODE: dict[Mode, frozenset[str]] = {
    Mode.DEPLOY: frozenset({"lab-spec", "generate", "guardrail", "deploy"}),
    Mode.TEARDOWN: frozenset({"teardown"}),
}

VALIDATOR_FORGE_SUBCOMMANDS = frozenset({"validate", "ad-inventory", "guardrail"})

REFERENCE_HOSTS = ("attack.mitre.org", "github.com", "raw.githubusercontent.com", "learn.microsoft.com")
SCRATCH_DIR = "generated/_catalog-scratch"

#: Single simple commands that only read state — the only ones run without human approval on deploy-operator.
READONLY_BASH = (
    r"^(ls|cat|head|tail|wc|stat|du|df|pwd|which|file|jq|grep)(\s|$)",
    r"^terraform(\s+-chdir=\S+)?\s+(show|output|state\s+(list|show)|validate|version|providers)(\s|$)",
    r"^az\s+account\s+show(\s|$)",
    r"^az\s+([a-z-]+\s+){1,3}(show|list)(\s|$)",
    r"^aws\s+[a-z0-9-]+\s+(describe|list|get)-[a-z0-9-]+(\s|$)",
    r"^wg\s+show(\s|$)",
    r"^ping\s+-c\s*\d+\s",
    r"^docker\s+(ps|logs|inspect)(\s|$)",
)

#: Refused outright on deploy-operator: credential exfiltration and gate bypasses.
DEPLOY_BASH_DENY = (
    r"(^|[\s;&|(])(env|printenv|export|set)(\s|$)",
    r"\.env\b",
    r"\.aws/|\.azure/|\.kube/",
    r"credentials",
    r"get-access-token|secretsmanager|get-secret-value|ssm\s+get-parameter|keyvault\s+secret",
    r"--skip-guardrail",
    r"\bgit\s+(push|commit|reset|checkout|clean)\b",
)

#: Refused outright on validator: never mutates live infrastructure.
VALIDATOR_BASH_DENY = (
    r"\bterraform\b",
    r"\bansible-playbook\b",
    r"(^|[\s;&|(])(az|aws|gcloud|pvesh|qm)\s",
    r"\bforge\s+(deploy|teardown|destroy|reset|stop|start|restart)\b",
    r"\b(deploy|teardown|rollback|reset|stop|start)\.sh\b",
    r"\bgit\s+(push|commit|reset|checkout|clean)\b",
)

#: Host toolchain binaries needed for deploy.sh / teardown.sh.
COMMON_PREREQS = ("bash", "terraform", "docker", "python3")
TUNNEL_PREREQS = ("wg-quick", "sudo")
PROVIDER_PREREQS: dict[str, tuple[str, ...]] = {"azure": ("az",), "aws": ("aws",), "proxmox": ()}


def missing_prerequisites(
    provider: str,
    mode: Mode,
    *,
    which: Callable[[str], str | None] | None = None,
) -> list[str]:
    which = which or shutil.which
    needed = [*COMMON_PREREQS, *PROVIDER_PREREQS.get(provider, ())]
    if mode is Mode.DEPLOY:
        needed += TUNNEL_PREREQS
    return [b for b in needed if which(b) is None]
