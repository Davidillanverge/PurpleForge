"""Spec authoring for text-only LLMs (CLI providers such as Claude Code).

CLI LLMs cannot run CrewAI's ReAct tools (``write_file``, ``spec_schema_check``…) and refuse the role-play.
Here the model only returns the full YAML; this module writes it, runs the schema check and feeds
the errors back for a bounded number of repairs.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from crew.tools.engine_tools import PFSpecSchemaCheckTool
from forge.primitives import list_primitives

_TASKS_FILE = Path(__file__).parent / "crews" / "architect_crew" / "config" / "tasks.yaml"
_FENCE = re.compile(r"```(?:ya?ml)?\s*\n(.*?)```", re.DOTALL)

_PREAMBLE = """You are a PurpleForge specialist producing ONE file. You have NO tools and no filesystem:
everything you need is in this message. Ignore any instruction below that mentions calling tools
(`read_file`, `write_file`, `edit_file`, `list_primitives`, `get_primitive_schema`, `spec_schema_check`);
the caller writes and validates the file for you. The primitive catalog is included at the end.

Reply with ONLY the complete `spec.yml` inside a single ```yaml fenced block, with no commentary
before or after. Always return the WHOLE file, never a diff or a fragment.
"""


def is_text_llm(llm: Any) -> bool:
    """True for LLMs that cannot drive CrewAI tools (CLI bridges)."""
    from crew.llm_bridge import CliLLM

    return isinstance(llm, CliLLM)


def _primitive_catalog() -> str:
    return json.dumps(list_primitives(), separators=(",", ":"))


def extract_yaml(text: str) -> str | None:
    blocks = _FENCE.findall(text)
    candidates = blocks or [text]
    for block in sorted(candidates, key=len, reverse=True):
        try:
            data = yaml.safe_load(block)
        except yaml.YAMLError:
            continue
        if isinstance(data, dict) and "schema_version" in data:
            return block.strip() + "\n"
    return None


def author_spec(
    llm: Any,
    repo_root: Path,
    lab_id: str,
    task_key: str,
    inputs: dict[str, str],
    *,
    spec_rel: str,
    max_repairs: int = 3,
) -> dict[str, Any]:
    """Run ``task_key`` (create_lab_specification | create_primitive_vulnerabilities) in text mode."""
    tasks = yaml.safe_load(_TASKS_FILE.read_text(encoding="utf-8"))
    body = tasks[task_key]["description"].replace("{{", "{").replace("}}", "}")
    for key, value in {"lab_id": lab_id, **inputs}.items():  # same tokens CrewAI interpolates; other braces stay
        body = body.replace("{" + key + "}", value)
    spec_file = (repo_root / spec_rel).resolve()
    parts = [_PREAMBLE, body]
    if task_key == "create_primitive_vulnerabilities":
        parts.append("CURRENT `spec.yml` (preserve everything, add/complete the vulnerabilities):\n```yaml\n"
                     + spec_file.read_text(encoding="utf-8") + "```")
    parts.append("PRIMITIVE CATALOG (the only primitive ids you may use):\n" + _primitive_catalog())
    prompt = "\n\n".join(parts)

    checker = PFSpecSchemaCheckTool(repo_root)
    warnings: list[str] = []
    for attempt in range(max_repairs + 1):
        reply = llm.call(prompt)
        spec_yaml = extract_yaml(reply)
        if spec_yaml is None:
            report = "Your reply did not contain a valid YAML document with `schema_version`."
        else:
            spec_file.parent.mkdir(parents=True, exist_ok=True)
            spec_file.write_text(spec_yaml, encoding="utf-8")
            report = checker._run(spec_rel)
            if '"schema_ok": true' in report:
                return {"lab_id": lab_id, "spec_path": spec_rel, "warnings": warnings, "summary": f"text-mode ok after {attempt} repair(s)"}
        warnings.append(report[:300])
        prompt = (
            f"{prompt}\n\nYour previous answer was rejected:\n{report}\n\n"
            "Return the corrected COMPLETE spec.yml in a single ```yaml block, fixing every error in place "
            "without removing machines, vulnerabilities, attack_chains or principals."
        )
    raise RuntimeError(f"{task_key}: spec still invalid after {max_repairs} repairs: {warnings[-1]}")
