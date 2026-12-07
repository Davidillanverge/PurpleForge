"""The lab's journey as the UI presents it: a stepper, ONE next step, and the rest.

The FSM (db.states) stays the source of truth — this only translates each state
into what a human should do next, in plain words, so the lab page never shows a
pile of equally-weighted buttons. Pure functions: easy to test, no I/O.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from db.states import INFRA_STATES, LabState

S = LabState

#: plain-language state names (the raw value stays visible as a tooltip)
STATE_LABELS: dict[LabState, str] = {
    S.DRAFT: "draft",
    S.DESIGNING: "designing…",
    S.DESIGNED: "designed",
    S.COMPILED: "guardrail not passed",
    S.READY: "ready to approve",
    S.APPROVED: "approved",
    S.DEPLOYING: "deploying…",
    S.DEPLOYED: "deployed",
    S.VALIDATING: "validating…",
    S.VALIDATED: "validated",
    S.MODIFYING: "modifying…",
    S.STOPPING: "stopping…",
    S.STOPPED: "stopped",
    S.STARTING: "starting…",
    S.DESTROYING: "destroying…",
    S.DESTROYED: "destroyed",
    S.FAILED: "failed",
}

#: an operation (agent or no-AI forge run) owns the lab: no actions, show progress
BUSY_STATES = frozenset({S.DESIGNING, S.DEPLOYING, S.VALIDATING, S.MODIFYING, S.STOPPING, S.STARTING, S.DESTROYING})

STAGES: list[tuple[str, str]] = [
    ("design", "Design"),
    ("compile", "Compiled"),
    ("approve", "Approved"),
    ("deploy", "Deployed"),
    ("validate", "Validated"),
    ("operate", "In use"),
    ("destroy", "Destroyed"),
]
_IDX = {key: i for i, (key, _) in enumerate(STAGES)}

#: state → (stage it is working on / waiting at, that stage's status)
_STAGE_OF: dict[LabState, tuple[str, str]] = {
    S.DRAFT: ("design", "todo"),
    S.DESIGNING: ("design", "running"),
    S.DESIGNED: ("compile", "todo"),
    S.COMPILED: ("compile", "failed"),
    S.READY: ("approve", "todo"),
    S.APPROVED: ("deploy", "todo"),
    S.DEPLOYING: ("deploy", "running"),
    S.DEPLOYED: ("validate", "todo"),
    S.VALIDATING: ("validate", "running"),
    S.VALIDATED: ("operate", "current"),
    S.MODIFYING: ("operate", "running"),
    S.STOPPING: ("operate", "running"),
    S.STOPPED: ("operate", "current"),
    S.STARTING: ("operate", "running"),
    S.DESTROYING: ("destroy", "running"),
    S.DESTROYED: ("destroy", "done"),
}
#: where a FAILED lab failed, from the state it left
_FAILED_FROM = {S.DEPLOYING: "deploy", S.DESTROYING: "destroy", S.VALIDATING: "validate", S.MODIFYING: "operate"}


@dataclass
class Stage:
    key: str
    label: str
    status: str  # done | current | todo | running | failed | pending


@dataclass
class NextStep:
    #: what the template renders as the primary card (see partials/lab_next_step.html)
    key: str
    title: str
    text: str
    #: secondary actions offered next to it (keys the template knows how to render)
    secondary: list[str] = field(default_factory=list)


def _failed_stage(transitions: Sequence[Any]) -> str:
    for t in reversed(list(transitions)):
        if getattr(t, "to_state", None) is S.FAILED:
            return _FAILED_FROM.get(t.from_state, "deploy")
    return "deploy"


def stages(state: LabState, transitions: Sequence[Any] = ()) -> list[Stage]:
    if state is S.FAILED:
        at, status = _failed_stage(transitions), "failed"
    else:
        at, status = _STAGE_OF[state]
    idx = _IDX[at]
    out = []
    for i, (key, label) in enumerate(STAGES):
        if state is S.DESTROYED:
            st = "done"
        elif i < idx:
            # destroying/failed-on-destroy: stages after "validate" were maybe never reached — still "done" path
            st = "done"
        elif i == idx:
            st = status
        else:
            st = "pending"
        out.append(Stage(key, label, st))
    if state in (S.STOPPED, S.STOPPING, S.STARTING, S.MODIFYING):
        out[_IDX["operate"]].label = {
            S.STOPPED: "Stopped",
            S.STOPPING: "Stopping",
            S.STARTING: "Starting",
            S.MODIFYING: "Modifying",
        }[state]
    return out


def next_step(state: LabState, *, has_spec: bool, has_report: bool, validation_ok: bool | None = None) -> NextStep:
    """The ONE thing to do now, plus the few secondary actions that make sense.
    ``validation_ok``: the last validation report's verdict (None: never validated)."""
    rep = ["report"] if has_report else []
    if state is S.DRAFT:
        return NextStep(
            "design",
            "Design the lab",
            "Describe the lab you want and the lab-designer agent will write its spec "
            "(or attach an existing specs/<name>.yml when creating the lab).",
        )
    if state in BUSY_STATES:
        return NextStep(
            "busy",
            {
                S.DESIGNING: "Agent is writing the spec",
                S.DEPLOYING: "Deploying the lab",
                S.VALIDATING: "Validating vulnerabilities",
                S.MODIFYING: "Applying incremental changes to the lab",
                S.STOPPING: "Stopping VMs",
                S.STARTING: "Starting the lab",
                S.DESTROYING: "Destroying the lab",
            }[state],
            "An operation is in progress; other actions will return once it finishes.",
            secondary=rep if state is not S.DESIGNING else [],
        )
    if state is S.DESIGNED:
        return NextStep(
            "compile",
            "Compile and check the lab",
            "forge generate validates LabSpec v2, computes IPs, artifacts, and hardening⟷vulns reconciliation; "
            "the guardrail checks isolation, purple, reconciliation, and lifecycle. Does not touch any cloud.",
            secondary=["check", "redesign_agent"],
        )
    if state is S.COMPILED:
        return NextStep(
            "compile",
            "Guardrail did not pass",
            "The spec compiles but violates an invariant. Fix the spec (manually or with the agent) "
            "and compile again; details appear when compiling.",
            secondary=["check", "redesign_agent"],
        )
    if state is S.READY:
        return NextStep(
            "approve",
            "Review and approve deployment",
            "Guardrail passed. Review cost, isolation, and reconciliation (below) and confirm "
            "this is an isolated lab for authorized use.",
            secondary=["redesign_agent"],
        )
    if state is S.APPROVED:
        return NextStep(
            "deploy",
            "Deploy the lab",
            "forge generate + forge deploy: Terraform, WireGuard tunnel, Ansible (AD → population → hardening → "
            "vulns → EDR), and clean snapshot. Creates billable infrastructure; typically takes 20–90 min.",
            secondary=["deploy_agent"],
        )
    if state is S.DEPLOYED:
        if validation_ok is False:
            return NextStep(
                "validate",
                "Validation did not confirm all vulns",
                "The lab is only marked validated when every vuln is confirmed applied and exploitable. Check the "
                "summary and report: those requiring manual checks include their command in the report; "
                "the AI agent can try them for you. Re-validate after fixing.",
                secondary=[*rep, "validate_agent", "stop"],
            )
        return NextStep(
            "validate",
            "Validate the lab",
            "forge validate --run checks over the tunnel that each vuln is applied and exploitable. "
            "The lab is marked validated only if all are confirmed.",
            secondary=[*rep, "stop", "validate_agent"],
        )
    if state is S.VALIDATED:
        return NextStep(
            "report" if has_report else "operate",
            "Lab is ready to use",
            "Check the report for hosts, access, credentials, users, and defense stack. "
            "Stop it when not in use to save costs.",
            secondary=["validate", "stop", "validate_agent"] if has_report else ["validate", "stop"],
        )
    if state is S.STOPPED:
        return NextStep(
            "start",
            "Start the lab",
            "Boots the VMs, brings up the tunnel, and checks connectivity (without terraform apply). "
            "While stopped it only incurs storage costs.",
            secondary=rep,
        )
    if state is S.FAILED:
        return NextStep(
            "teardown",
            "Operation failed: bring the lab to zero cost",
            "Cloud resources may still be accruing charges. The only way out is to tear it down (forge teardown verifies "
            "zero cost); afterwards you can redeploy from scratch.",
            secondary=rep,
        )
    if state is S.DESTROYED:
        return NextStep(
            "redeploy",
            "Lab destroyed (zero cost)",
            "To deploy it again: prepare redeploy (recompile + guardrail) → approve → deploy. "
            "Same spec and same seed ⇒ the exact same lab, passwords included.",
            secondary=["redesign_agent"] if has_spec else [],
        )
    return NextStep("none", STATE_LABELS.get(state, state.value), "")


def short_next(state: LabState) -> str:
    """One-line "what's next" for the dashboard."""
    return {
        S.DRAFT: "design the spec",
        S.DESIGNING: "wait for agent",
        S.DESIGNED: "compile",
        S.COMPILED: "fix the spec",
        S.READY: "approve deployment",
        S.APPROVED: "deploy",
        S.DEPLOYING: "in progress…",
        S.DEPLOYED: "validate",
        S.VALIDATING: "in progress…",
        S.VALIDATED: "use · stop",
        S.MODIFYING: "in progress…",
        S.STOPPING: "in progress…",
        S.STOPPED: "start",
        S.STARTING: "in progress…",
        S.DESTROYING: "in progress…",
        S.DESTROYED: "redeploy",
        S.FAILED: "teardown (zero cost)",
    }[state]


def can_generate(state: LabState) -> bool:
    """`forge generate` only without live infrastructure: regenerating a deployed lab
    overwrites the deploy-resolved backend.hcl and can orphan its Terraform state."""
    return state not in INFRA_STATES and state not in BUSY_STATES


# --------------------------------------------------------------------------- 5-phase lab creation

CREATION_PHASES: list[tuple[str, str]] = [
    ("design", "Design"),
    ("architecture", "Architecture"),
    ("deploy", "Deployment"),
    ("validation", "Validation"),
    ("reporting", "Reporting"),
]


@dataclass
class CreationPhase:
    key: str
    label: str
    status: str = "pending"  # pending | running | waiting_approval | done | skipped | failed
    detail: str = ""


def creation_phases(events: Sequence[Any], *, run_status: str | None = None) -> list[CreationPhase]:
    """Build the 5-phase creation progress (Design → Architecture → Deployment → Validation → Reporting)
    from a ``lab-creator`` run's persisted events."""
    by_key: dict[str, CreationPhase] = {
        key: CreationPhase(key=key, label=label, status="pending") for key, label in CREATION_PHASES
    }
    any_seen = False
    for ev in events:
        etype = getattr(ev, "type", None)
        d = getattr(ev, "data", None) or {}
        if etype == "assistant_message":
            ph = d.get("phase")
            st = d.get("phase_status")
            if ph in by_key and st:
                any_seen = True
                by_key[ph].status = str(st)
                content = str(d.get("content") or "")
                # Strip leading "[PHASE] " prefix for cleaner UI detail
                prefix = f"[{ph.upper()}] "
                by_key[ph].detail = content.removeprefix(prefix) if content.startswith(prefix) else content
        elif etype == "approval_requested":
            tool = str(d.get("tool_name") or "")
            if tool == "phase_deploy":
                any_seen = True
                by_key["deploy"].status = "waiting_approval"
                by_key["deploy"].detail = str(d.get("reason") or "Waiting for confirmation to deploy")
            elif tool == "phase_validation":
                any_seen = True
                by_key["validation"].status = "waiting_approval"
                by_key["validation"].detail = str(d.get("reason") or "Waiting for confirmation to validate")
    if not any_seen and run_status in ("queued", "running"):
        by_key["design"].status = "running"
        by_key["design"].detail = "Starting creation process…"
    return [by_key[key] for key, _ in CREATION_PHASES]


def row_actions(state: LabState) -> dict[str, bool]:
    """Deterministic & hot-modify button visibility for a lab row in the LABS window."""
    return {
        "deploy": state is S.APPROVED,
        "redeploy": state is S.DESTROYED,
        "start": state is S.STOPPED,
        "stop": state in (S.DEPLOYED, S.VALIDATED),
        "teardown": state in (S.DEPLOYED, S.VALIDATED, S.STOPPED, S.FAILED),
        "modify": state in (S.DEPLOYED, S.VALIDATED),
        "busy": state in BUSY_STATES,
    }
