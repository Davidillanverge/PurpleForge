"""Independent ``report-writer`` agent.

Produces evidence-grounded reports for:
- lab_design
- ctf_design
- deployment
- validation
- configuration_change
- deployment_failure
- current_state
- execution_plan_outcome

Strict rule: reports MUST be based exclusively on real agent outputs and
execution evidence. ``report-writer`` must NEVER invent missing results; any
missing evidence is explicitly listed under ``unverified_gaps``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from crewai import Agent, Crew, Process, Task

from crew.schemas import ReportOutput, ReportType
from crew.toolsets import report_writer_tools


def build_report_writer_agent(
    repo_root: Path,
    *,
    lab_id: str | None = None,
    llm: Any = None,
    max_iter: int = 8,
) -> Agent:
    return Agent(
        role="PurpleForge Evidence-Based Report Writer",
        goal=(
            "Produce accurate, concise, structured reports strictly grounded in real "
            "PurpleForge agent outputs, specifications, state snapshots, and validation/execution "
            "evidence. Never fabricate or extrapolate missing results."
        ),
        backstory=(
            "You are a technical security documentation specialist for PurpleForge. "
            "Every claim in your reports cites concrete artifacts or probe evidence; "
            "whenever evidence is absent, failed, or unable_to_verify, you report it "
            "explicitly under Unverified Gaps."
        ),
        tools=report_writer_tools(repo_root, lab_id=lab_id),
        llm=llm,
        max_iter=max_iter,
        allow_delegation=False,
        verbose=False,
    )


def render_deterministic_report(
    report_type: ReportType,
    lab_id: str,
    evidence: dict[str, Any],
) -> ReportOutput:
    """Deterministic fallback/baseline report renderer strictly from structured evidence."""
    sources = sorted(k for k, v in evidence.items() if v is not None)
    gaps = sorted(k for k, v in evidence.items() if v is None)
    title = f"PurpleForge Report — {report_type.replace('_', ' ').title()} ({lab_id})"

    lines = [f"# {title}", "", f"- **Lab ID**: `{lab_id}`", f"- **Report Type**: `{report_type}`", ""]
    if sources:
        lines.append("## Evidence Sources")
        for key in sources:
            val = evidence[key]
            summary = val.get("summary") if isinstance(val, dict) else None
            lines.append(f"- **{key}**: {summary or 'structured artifact attached'}")
        lines.append("")
    if gaps:
        lines.append("## Unverified / Missing Evidence")
        for key in gaps:
            lines.append(f"- `{key}`: not available (not invented)")
        lines.append("")

    for key in sources:
        lines.append(f"## {key.replace('_', ' ').title()}")
        lines.append("```json")
        lines.append(json.dumps(evidence[key], indent=2, default=str)[:4000])
        lines.append("```")
        lines.append("")

    return ReportOutput(
        report_type=report_type,
        lab_id=lab_id,
        title=title,
        markdown="\n".join(lines),
        evidence_sources=sources,
        unverified_gaps=gaps,
        metadata={"mode": "deterministic"},
    )


def run_report_writer(
    repo_root: Path,
    *,
    report_type: ReportType,
    lab_id: str,
    evidence: dict[str, Any],
    llm: Any = None,
    use_llm: bool = True,
) -> ReportOutput:
    """Run the independent ``report-writer`` agent (or deterministic fallback when ``use_llm=False``)."""
    if not use_llm:
        return render_deterministic_report(report_type, lab_id, evidence)

    agent = build_report_writer_agent(repo_root, lab_id=lab_id, llm=llm)
    evidence_json = json.dumps(evidence, indent=2, default=str)
    task = Task(
        description=(
            f"Write a `{report_type}` report for laboratory `{lab_id}`.\n\n"
            f"Structured evidence (ONLY source of truth — do NOT invent missing fields):\n"
            f"```json\n{evidence_json[:18_000]}\n```\n\n"
            "List every artifact key used in `evidence_sources` and every missing/null "
            "or unverified item in `unverified_gaps`."
        ),
        expected_output="A structured ReportOutput JSON containing clean Markdown grounded solely in real evidence.",
        agent=agent,
        output_pydantic=ReportOutput,
    )
    crew = Crew(agents=[agent], tasks=[task], process=Process.sequential, verbose=False)
    result = crew.kickoff()
    if result.pydantic is not None and isinstance(result.pydantic, ReportOutput):
        return result.pydantic
    # Fallback wrap if model returned raw markdown
    fallback = render_deterministic_report(report_type, lab_id, evidence)
    if result.raw:
        fallback.markdown = result.raw
        fallback.metadata["mode"] = "llm_raw"
    return fallback


generate_report = run_report_writer
