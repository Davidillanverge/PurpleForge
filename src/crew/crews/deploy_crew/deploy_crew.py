"""deploy_crew — continuous laboratory management and controlled change execution (2 agents).

1. ``lab_manager``     -> evaluates feasibility & conflicts of human change requests against
                          Desired vs Actual state, and builds a structured ``ChangePlan``
                          using atomic primitives (NEVER executes changes).
2. ``deploy_operator`` -> executes ONLY the approved ``ChangePlan`` behind fail-closed
                          ``ApprovalGate`` using deterministic tools.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task

from core.approvals import ApprovalGate
from core.events import EventEmitter
from crew.callbacks import make_step_callback, make_task_callback
from crew.schemas import ChangePlan, ExecutionEvidence
from crew.toolsets import attach_tool_telemetry, deploy_operator_tools, lab_manager_tools


@CrewBase
class DeployCrew:
    """Plans and executes controlled changes over deployed laboratories (2 specialized agents)."""

    agents_config = "config/agents.yaml"
    tasks_config = "config/tasks.yaml"

    def __init__(
        self,
        repo_root: Path,
        spec_rel: str,
        lab_id: str,
        *,
        mode: str = "modify",
        environ: Mapping[str, str] | None = None,
        llm: Any = None,
        agent_llms: Mapping[str, Any] | None = None,
        approval_gate: ApprovalGate | None = None,
        emitter: EventEmitter | None = None,
        event_loop: asyncio.AbstractEventLoop | None = None,
        max_iter: int = 15,
    ) -> None:
        self._repo_root = Path(repo_root).resolve()
        self._spec_rel = spec_rel
        self._lab_id = lab_id
        self._mode = mode
        self._environ = environ
        self._llm = llm
        self._agent_llms = dict(agent_llms or {})
        self._approval_gate = approval_gate
        self._emitter = emitter
        self._event_loop = event_loop
        self._max_iter = max_iter

    def _llm_for(self, agent_name: str) -> Any:
        return self._agent_llms.get(agent_name, self._llm)

    @agent
    def lab_manager(self) -> Agent:
        return Agent(
            config=self.agents_config["lab_manager"],
            tools=attach_tool_telemetry(
                lab_manager_tools(self._repo_root),
                self._emitter,
                self._event_loop,
                agent_name="lab_manager",
            ),
            llm=self._llm_for("lab_manager"),
            max_iter=self._max_iter,
            allow_delegation=False,
            verbose=False,
        )

    @agent
    def deploy_operator(self) -> Agent:
        return Agent(
            config=self.agents_config["deploy_operator"],
            tools=deploy_operator_tools(
                self._repo_root,
                self._spec_rel,
                mode=self._mode,
                environ=self._environ,
                approval_gate=self._approval_gate,
                emitter=self._emitter,
                event_loop=self._event_loop,
            ),
            llm=self._llm_for("deploy_operator"),
            max_iter=self._max_iter,
            allow_delegation=False,
            verbose=False,
        )

    @task
    def plan_laboratory_changes(self) -> Task:
        return Task(
            config=self.tasks_config["plan_laboratory_changes"],
            agent=self.lab_manager(),
            output_pydantic=ChangePlan,
        )

    @task
    def execute_approved_plan(self) -> Task:
        return Task(
            config=self.tasks_config["execute_approved_plan"],
            agent=self.deploy_operator(),
            output_pydantic=ExecutionEvidence,
        )

    def manager_crew(self) -> Crew:
        return Crew(
            agents=[self.lab_manager()],
            tasks=[self.plan_laboratory_changes()],
            process=Process.sequential,
            step_callback=make_step_callback(self._emitter, self._event_loop, phase="modify"),
            task_callback=make_task_callback(self._emitter, self._event_loop, phase="modify"),
            verbose=False,
        )

    def operator_crew(self) -> Crew:
        return Crew(
            agents=[self.deploy_operator()],
            tasks=[self.execute_approved_plan()],
            process=Process.sequential,
            step_callback=make_step_callback(self._emitter, self._event_loop, phase="modify"),
            task_callback=make_task_callback(self._emitter, self._event_loop, phase="modify"),
            verbose=False,
        )

    @crew
    def crew(self) -> Crew:
        """Sequential operational crew: lab_manager (plan) -> deploy_operator (execute)."""
        t_plan = self.plan_laboratory_changes()
        t_exec = Task(
            config=self.tasks_config["execute_approved_plan"],
            agent=self.deploy_operator(),
            context=[t_plan],
            output_pydantic=ExecutionEvidence,
        )
        return Crew(
            agents=[self.lab_manager(), self.deploy_operator()],
            tasks=[t_plan, t_exec],
            process=Process.sequential,
            verbose=False,
        )
