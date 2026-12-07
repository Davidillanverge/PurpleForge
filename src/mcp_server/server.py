"""PurpleForge MCP server — the second execution mode.

Standalone mode: CrewAI Flows / AgentEngine + LLM pool drive the agents.
MCP mode (this): Antigravity CLI / Claude Code / Cursor / any MCP client IS the LLM.
This server exposes the deterministic lab operations over the SAME database, FSM,
services, ForgeTool policy and outcomes, and the agent instructions as prompts loaded
from ``.claude/agents/*.md``.

What the MCP mode can NOT do: approve. Deploy/teardown create a pending approval
in the shared table; a human decides it in the dashboard/API (actor ``user:…``).

    python -m mcp_server        # stdio (or `purpleforge-mcp`)
"""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from agents.definitions import load_agent_definition
from core.policies import Mode
from db import repository as repo
from mcp_server import ops
from mcp_server.context import get_context

mcp = FastMCP(
    "purpleforge",
    instructions=(
        "PurpleForge builds isolated purple-team Active Directory labs from generated/<lab>/spec.yml. "
        "Use the lab_* tools for every lab operation so the lab state machine, the deterministic "
        "forge gates and the human approval gate apply. NEVER run `forge deploy`, `forge teardown`, "
        "`terraform apply/destroy` or cloud CLIs that change resources through your shell: use "
        "lab_deploy / lab_teardown, which wait for a human approval in the dashboard."
    ),
)


def _err(exc: Exception) -> str:
    return f"ERROR: {exc}"


# --------------------------------------------------------------------------- read


@mcp.tool()
async def lab_list() -> str:
    """List every lab with its state, cloud, spec and tokens consumed by agents."""
    return await _lab_list_text()


async def _lab_list_text() -> str:
    ctx = await get_context()
    async with ctx.sessionmaker() as s:
        labs = await repo.list_labs(s, ctx.tenant)
        usage = await repo.usage_by_lab(s, ctx.tenant)
    if not labs:
        return "No labs yet. Create one with lab_create."
    rows = [
        f"- {lab.name}: {lab.state.value} | cloud={lab.cloud or '-'} | spec={lab.spec_path or '-'}"
        f" | tokens={usage[lab.id].total_tokens if lab.id in usage else 0}"
        for lab in labs
    ]
    return "\n".join(rows)


@mcp.tool()
async def lab_status(lab: str) -> str:
    """State, spec, recent timeline, runs (engine or MCP), pending approvals and the next step for a lab."""
    return await _lab_status_text(lab)


async def _lab_status_text(lab: str) -> str:
    ctx = await get_context()
    try:
        async with ctx.sessionmaker() as s:
            obj = await ops._lab(ctx, lab, session=s)
            transitions = list(await repo.list_transitions(s, ctx.tenant, obj.id))[-6:]
            runs = list(await repo.list_runs(s, ctx.tenant, lab_id=obj.id, limit=5))
            pending = [a for a in await repo.list_pending_approvals(s, ctx.tenant) if a.lab_id == obj.id]
            usage = await repo.usage_total(s, ctx.tenant, lab_id=obj.id)
    except ops.McpError as exc:
        return _err(exc)
    lines = [
        f"Lab {obj.name}: **{obj.state.value}** (cloud={obj.cloud or '-'}, spec={obj.spec_path or '-'})",
        f"Tokens by engine agents: {usage.total_tokens} over {usage.runs} runs",
    ]
    if obj.last_error:
        lines.append(f"Last error: {obj.last_error}")
    lines.append("Timeline (latest last):")
    lines += [
        f"  {t.at:%Y-%m-%d %H:%M:%SZ} {t.from_state.value if t.from_state else '∅'} → {t.to_state.value}"
        f" by {t.actor}: {t.reason}"
        for t in transitions
    ]
    if runs:
        lines.append("Recent runs:")
        lines += [f"  {r.id} {r.agent} [{r.source}] {r.status.value}{' — ' + r.error if r.error else ''}" for r in runs]
    for a in pending:
        lines.append(f"⏸ Pending human approval {a.id}: {a.reason} → {ctx.mcp.dashboard_url}/approvals")
    lines.append(f"Dashboard: {ctx.mcp.dashboard_url}/labs/{obj.id}")
    lines.append("Next: " + _next_step(obj.state.value))
    return "\n".join(lines)


def _next_step(state: str) -> str:
    return {
        "draft": "lab_design_start (then write the spec with your own file tools, then lab_design_finish)",
        "designing": "finish writing the spec, then lab_design_finish",
        "designed": "lab_check, then lab_compile (forge generate + guardrail)",
        "compiled": "lab_compile again (guardrail did not pass) or fix the spec",
        "ready": "a HUMAN reviews cost/isolation and approves the lab in the dashboard",
        "approved": "lab_deploy (asks a human to approve the actual forge deploy)",
        "deploying": "wait — check lab_status / the dashboard",
        "deployed": "lab_validate, lab_stop (pause VMs), lab_reset, or lab_teardown when done",
        "validating": "wait — check lab_status / the dashboard",
        "validated": "lab_stop (pause VMs) or lab_teardown when done (cost!)",
        "stopping": "wait — check lab_status / the dashboard",
        "stopped": "lab_start (resume VMs) or lab_teardown (destroy to cost-zero)",
        "starting": "wait — check lab_status / the dashboard",
        "destroying": "wait — check lab_status / the dashboard",
        "destroyed": "lab_design_start to redesign, or leave it",
        "failed": "lab_teardown (to destroy partial resources) or lab_design_start / resume from a saved checkpoint",
    }.get(state, "see the dashboard")


@mcp.tool()
async def approvals_pending() -> str:
    """Pending human approvals (decided by a human in the dashboard, never by you)."""
    ctx = await get_context()
    async with ctx.sessionmaker() as s:
        pending = await repo.list_pending_approvals(s, ctx.tenant)
    if not pending:
        return "Nothing pending."
    return "\n".join(f"- {a.id}: {a.tool_name} {a.arguments} — {a.reason}" for a in pending) + (
        f"\nA human approves or denies them at {ctx.mcp.dashboard_url}/approvals"
    )


# --------------------------------------------------------------------------- deterministic


@mcp.tool()
async def lab_create(
    name: str,
    description: str = "",
    spec_path: str | None = None,
    provider: str | None = None,
    region: str | None = None,
    auto_shutdown: str | None = None,
    budget_alert_usd: float | None = None,
) -> str:
    """Create a lab. Lowercase name (letters, digits, '-'). If generated/<name>/spec.yml exists it is
    picked up and the lab starts DESIGNED; otherwise it starts as a DRAFT. Optionally pass
    provider (aws|azure|gcp|proxmox), region, auto_shutdown ('HH:MM Area/Location') or budget_alert_usd
    to initialize generated/<name>/deployment-profile.json."""
    ctx = await get_context()
    try:
        lab = await ops.create_lab(
            ctx,
            name,
            description,
            spec_path,
            provider=provider,
            region=region,
            auto_shutdown=auto_shutdown,
            budget_alert_usd=budget_alert_usd,
        )
    except Exception as exc:  # noqa: BLE001 - surfaced to the client
        return _err(exc)
    return f"Lab {lab.name} created in state {lab.state.value}. Dashboard: {ctx.mcp.dashboard_url}/labs/{lab.id}"


@mcp.tool()
async def lab_check(lab: str) -> str:
    """`forge check`: validate a LabSpec v2 spec. Writes nothing, changes no state."""
    ctx = await get_context()
    try:
        out = await ops.check(ctx, lab)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)
    return ("OK" if out.ok else "FAILED") + "\n" + out.steps[0].output


@mcp.tool()
async def lab_compile(
    lab: str,
    provider: str | None = None,
    region: str | None = None,
    auto_shutdown: str | None = None,
    budget_alert_usd: float | None = None,
) -> str:
    """`forge generate` + `forge guardrail` (deterministic). DESIGNED → COMPILED → READY on a PASS.
    Recompiling drops any approval. READY then needs a HUMAN approval in the dashboard.
    Optionally override provider (aws|azure|gcp|proxmox), region, auto_shutdown or budget_alert_usd."""
    ctx = await get_context()
    try:
        obj, out = await ops.compile_(
            ctx,
            lab,
            provider=provider,
            region=region,
            auto_shutdown=auto_shutdown,
            budget_alert_usd=budget_alert_usd,
        )
    except Exception as exc:  # noqa: BLE001
        return _err(exc)
    body = "\n\n".join(f"$ {st.command} → exit {st.exit_code}\n{st.output}" for st in out.steps)
    return f"Lab {obj.name} is now {obj.state.value}.\n\n{body}"


@mcp.tool()
async def lab_generate(
    lab: str,
    provider: str | None = None,
    region: str | None = None,
    auto_shutdown: str | None = None,
    budget_alert_usd: float | None = None,
) -> str:
    """`forge generate`: Terraform + Ansible + lifecycle scripts into generated/<lab>/. Cloud-free,
    deterministic, changes no state. Optionally override provider (aws|azure|gcp|proxmox), region,
    auto_shutdown or budget_alert_usd. generated/ contains lab secrets — don't paste them anywhere."""
    ctx = await get_context()
    try:
        out = await ops.generate(
            ctx,
            lab,
            provider=provider,
            region=region,
            auto_shutdown=auto_shutdown,
            budget_alert_usd=budget_alert_usd,
        )
    except Exception as exc:  # noqa: BLE001
        return _err(exc)
    if not out.ok:
        return "FAILED\n" + out.steps[0].output
    return f"Generated {len(out.files)} files in {out.out_dir}:\n" + "\n".join(out.files[:200])


# --------------------------------------------------------------------------- design


@mcp.tool()
async def lab_design_start(lab: str, request: str = "") -> str:
    """Start designing a lab (DRAFT/DESIGNED/… → DESIGNING). Returns the exact task: which spec
    file to write with your own file tools, the schema to follow and the checks to pass.
    Finish with lab_design_finish."""
    ctx = await get_context()
    try:
        run, task = await ops.design_start(ctx, lab, request)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)
    return f"Design run {run.id} started.\n\n{task}\n\nWhen the spec is written, call lab_design_finish('{lab}')."


@mcp.tool()
async def lab_design_finish(lab: str) -> str:
    """Close the design: forge checks the spec on disk and decides the state (DESIGNED, or back
    to DRAFT if no valid spec exists). Your own judgement of the spec doesn't count."""
    ctx = await get_context()
    try:
        outcome = await ops.design_finish(ctx, lab)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)
    return f"{lab} → {outcome.target.value}: {outcome.reason}"


# --------------------------------------------------------------------------- gated / long-running


@mcp.tool()
async def lab_deploy(lab: str) -> str:
    """Deploy an APPROVED lab. Runs `forge generate`, then requests a HUMAN approval for
    `forge deploy` and returns immediately. After approval the deploy runs in the background
    (guardrail gate, deploy.sh, clean snapshot); follow it with lab_status. You cannot approve it."""
    ctx = await get_context()
    try:
        run, approval_id = await ops.gated(ctx, lab, Mode.DEPLOY)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)
    return (
        f"⏸ Waiting for a human: approval {approval_id} for `forge deploy` of {lab}.\n"
        f"Approve or deny at {ctx.mcp.dashboard_url}/approvals — the deploy then runs in the background.\n"
        f"Live console: {ctx.mcp.dashboard_url}/runs/{run.id} · poll with lab_status('{lab}')."
    )


@mcp.tool()
async def lab_teardown(lab: str) -> str:
    """Tear a lab down to cost-zero (`forge teardown --force` + verification). Requests a HUMAN
    approval and returns immediately; runs in the background after approval."""
    ctx = await get_context()
    try:
        run, approval_id = await ops.gated(ctx, lab, Mode.TEARDOWN)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)
    return (
        f"⏸ Waiting for a human: approval {approval_id} for `forge teardown` of {lab}.\n"
        f"Approve or deny at {ctx.mcp.dashboard_url}/approvals. Live console: {ctx.mcp.dashboard_url}/runs/{run.id}"
    )


@mcp.tool()
async def lab_validate(lab: str) -> str:
    """Validate a DEPLOYED lab: 3-level `forge validate <spec>` over the tunnel, in the background.
    VALIDATED only if forge exits 0. Follow it with lab_status; then write lab-report.md as the
    purple_validator prompt describes."""
    ctx = await get_context()
    try:
        run = await ops.validate(ctx, lab)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)
    return f"Validation of {lab} started (run {run.id}). Live console: {ctx.mcp.dashboard_url}/runs/{run.id}"


@mcp.tool()
async def lab_stop(lab: str) -> str:
    """Stop VMs of a DEPLOYED/VALIDATED lab (`forge stop`) in the background to save cost.
    Follow it with lab_status."""
    ctx = await get_context()
    try:
        run = await ops.stop(ctx, lab)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)
    return f"Stopping {lab} (run {run.id}). Live console: {ctx.mcp.dashboard_url}/runs/{run.id}"


@mcp.tool()
async def lab_start(lab: str) -> str:
    """Start VMs of a STOPPED lab (`forge start`) in the background. Follow it with lab_status."""
    ctx = await get_context()
    try:
        run = await ops.start(ctx, lab)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)
    return f"Starting {lab} (run {run.id}). Live console: {ctx.mcp.dashboard_url}/runs/{run.id}"


@mcp.tool()
async def lab_reset(lab: str, snapshot: bool = False) -> str:
    """Reset a DEPLOYED/VALIDATED lab (`forge reset`, or `--snapshot` to rollback to the clean snapshot)
    in the background. Follow it with lab_status."""
    ctx = await get_context()
    try:
        run = await ops.reset(ctx, lab, snapshot=snapshot)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)
    return f"Resetting {lab} (run {run.id}, snapshot={snapshot}). Live console: {ctx.mcp.dashboard_url}/runs/{run.id}"


@mcp.tool()
async def lab_state(lab: str) -> str:
    """Read-only `forge state`: discover actual lab state and compute desired-vs-actual drift."""
    ctx = await get_context()
    try:
        return await ops.state(ctx, lab)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


# --------------------------------------------------------------------------- primitive catalog (read-only)


@mcp.tool()
async def primitives_list(category: str | None = None) -> str:
    """List atomic v3 configuration primitives from catalog/primitives/ (optionally filtered by category:
    ad, filesystem, linux, network, software, system, windows)."""
    ctx = await get_context()
    try:
        return ops.list_primitives(ctx.app.repo_root, category=category)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


@mcp.tool()
async def primitive_schema(primitive_id: str) -> str:
    """Return the full parameter schema of a single atomic primitive from catalog/primitives/."""
    ctx = await get_context()
    try:
        return ops.get_primitive_schema(ctx.app.repo_root, primitive_id)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


# --------------------------------------------------------------------------- resources


@mcp.resource("lab://list")
async def labs_resource() -> str:
    """All labs and their states."""
    return await _lab_list_text()


@mcp.resource("lab://{name}")
async def lab_resource(name: str) -> str:
    """One lab: state, timeline, runs, approvals, next step."""
    return await _lab_status_text(name)


# --------------------------------------------------------------------------- prompts (.claude/agents/*.md)

_PREAMBLE = """# Runtime: PurpleForge MCP mode

You are running inside an MCP client (e.g. Antigravity CLI, Claude Code, Cursor) with the `purpleforge` MCP server.
The instructions below were written for the PurpleForge agents; apply them like this:

- Lab operations go through the MCP tools: lab_list, lab_status, lab_create, lab_design_start / lab_design_finish,
  lab_check, lab_compile, lab_generate, lab_deploy, lab_stop, lab_start, lab_reset, lab_state, lab_teardown,
  lab_validate, approvals_pending, primitives_list, primitive_schema.
- You may read the repo and write the spec (`generated/<lab>/spec.yml`) / catalog files with your own file tools.
- NEVER run `forge deploy|teardown|destroy|reset`, `terraform apply|destroy` or resource-changing cloud
  CLIs from your shell — use lab_deploy / lab_teardown: they enforce the guardrail, the spec lock and a
  HUMAN approval in the dashboard, and record the lab state. You cannot approve anything yourself.
- The lab state is decided by forge's exit codes, not by your report.

---

"""


def _agent_prompt(agent: str, task: str) -> str:
    from mcp_server.context import _ctx

    root = _ctx.app.repo_root if _ctx is not None else None
    if root is None:
        from api.settings import AppSettings

        root = AppSettings().repo_root
    body = load_agent_definition(root, agent).body
    return f"{_PREAMBLE}{body}\n\n## Your task\n\n{task}\n"


@mcp.prompt()
def lab_designer(lab: str, request: str = "") -> str:
    """Design a lab: natural-language request → generated/<lab>/spec.yml (via lab_design_start / _finish)."""
    return _agent_prompt(
        "lab-designer",
        f"Design the lab `{lab}`{': ' + request if request else ''}. Create it with lab_create if it doesn't "
        f"exist, call lab_design_start('{lab}'), write the spec it tells you to, make "
        f"lab_check('{lab}') pass, then lab_design_finish('{lab}') and lab_compile('{lab}').",
    )


@mcp.prompt()
def deploy_operator(lab: str) -> str:
    """Deploy an approved lab (human approval required for the actual deploy)."""
    return _agent_prompt(
        "deploy-operator",
        f"Deploy `{lab}`: check lab_status('{lab}') is approved, call lab_deploy('{lab}'), tell the user to "
        f"approve it in the dashboard, then follow it with lab_status until it is deployed or failed.",
    )


@mcp.prompt()
def purple_validator(lab: str) -> str:
    """Validate a deployed lab (3-level: infra, config, scenario)."""
    return _agent_prompt(
        "purple-validator",
        f"Validate `{lab}`: lab_validate('{lab}'), follow it with lab_status, complete any interactive checks "
        f"over the tunnel as described above, and verify generated/{lab}/validation-final.json.",
    )
