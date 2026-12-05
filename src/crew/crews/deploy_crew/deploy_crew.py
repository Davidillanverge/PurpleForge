"""crew-deploy — operational crew for validation, change planning, and gated execution.

Agents:
1. ``lab-validator``   -> 3-level validation (infra, config, scenario) with evidence
2. ``lab-manager``     -> Desired vs Actual reconciliation -> ChangePlan (NEVER executes)
3. ``deploy-operator`` -> executes ONLY approved ChangePlan steps behind fail-closed ApprovalGate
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
from crew.schemas import ChangePlan, ExecutionEvidence
from crew.toolsets import deploy_operator_tools, lab_manager_tools, lab_validator_tools
from forge.validation import ProbeRunner, ValidationReport


@CrewBase
class DeployCrew:
    """Builds focused single-purpose or paired crews for DeployFlow stages."""

    agents_config = "config/agents.yaml"
    tasks_config = "config/tasks.yaml"

    def __init__(
        self,
        repo_root: Path,
        spec_rel: str,
        lab_id: str,
        *,
        mode: str = "deploy",
        environ: Mapping[str, str] | None = None,
        llm: Any = None,
        approval_gate: ApprovalGate | None = None,
        emitter: EventEmitter | None = None,
        event_loop: asyncio.AbstractEventLoop | None = None,
        probe_runner: ProbeRunner | None = None,
        max_iter: int = 15,
    ) -> None:
        self._repo_root = Path(repo_root).resolve()
        self._spec_rel = spec_rel
        self._lab_id = lab_id
        self._mode = mode
        self._environ = environ
        self._llm = llm
        self._approval_gate = approval_gate
        self._emitter = emitter
        self._event_loop = event_loop
        self._probe_runner = probe_runner
        self._max_iter = max_iter

    @agent
    def lab_validator(self) -> Agent:
        return Agent(
            config=self.agents_config["lab_validator"],
            tools=lab_validator_tools(
                self._repo_root,
                probe_runner=self._probe_runner,
                emitter=self._emitter,
                event_loop=self._event_loop,
            ),
            llm=self._llm,
            max_iter=self._max_iter,
            allow_delegation=False,
            verbose=False,
        )

    @agent
    def lab_manager(self) -> Agent:
        return Agent(
            config=self.agents_config["lab_manager"],
            tools=lab_manager_tools(self._repo_root),
            llm=self._llm,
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
            llm=self._llm,
            max_iter=self._max_iter,
            allow_delegation=False,
            verbose=False,
        )

    @task
    def validate_laboratory(self) -> Task:
        return Task(
            config=self.tasks_config["validate_laboratory"],
            agent=self.lab_validator(),
            output_pydantic=ValidationReport,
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

    def validation_crew(self) -> Crew:
        return Crew(
            agents=[self.lab_validator()],
            tasks=[self.validate_laboratory()],
            process=Process.sequential,
            verbose=False,
        )

    def manager_crew(self) -> Crew:
        return Crew(
            agents=[self.lab_manager()],
            tasks=[self.plan_laboratory_changes()],
            process=Process.sequential,
            verbose=False,
        )

    def operator_crew(self) -> Crew:
        return Crew(
            agents=[self.deploy_operator()],
            tasks=[self.execute_approved_plan()],
            process=Process.sequential,
            verbose=False,
        )

    @crew
    def crew(self) -> Crew:
        """Default full operational crew (validate -> plan -> execute)."""
        return Crew(
            agents=[self.lab_validator(), self.lab_manager(), self.deploy_operator()],
            tasks=[
                self.validate_laboratory(),
                self.plan_laboratory_changes(),
                self.execute_approved_plan(),
            ],
            process=Process.sequential,
            verbose=False,
        )
