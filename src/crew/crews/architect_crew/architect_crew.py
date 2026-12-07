"""architect_crew — semantic compatibility validation, spec creation, and primitive synthesis (3 agents).

1. ``design_validator`` -> checks compatibility between proposed vulnerabilities and defensive controls
2. ``spec_creator``     -> produces the provider-independent LabSpec at ``specs/<lab_id>.spec.yml``
3. ``vuln_creator``     -> builds each vulnerability purely from atomic primitives in ``catalog/primitives/``
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task

from core.events import EventEmitter
from crew.callbacks import make_step_callback, make_task_callback
from crew.schemas import DesignValidationReport, SpecCreationResult, VulnCreationResult
from crew.toolsets import attach_tool_telemetry, design_validator_tools, spec_creator_tools, vuln_creator_tools


@CrewBase
class ArchitectCrew:
    """Validates design compatibility, creates LabSpec, and composes vulnerabilities from primitives."""

    agents_config = "config/agents.yaml"
    tasks_config = "config/tasks.yaml"

    def __init__(
        self,
        repo_root: Path,
        lab_id: str,
        *,
        llm: Any = None,
        agent_llms: Mapping[str, Any] | None = None,
        emitter: EventEmitter | None = None,
        event_loop: asyncio.AbstractEventLoop | None = None,
        max_iter: int = 15,
    ) -> None:
        self._repo_root = Path(repo_root).resolve()
        self._lab_id = lab_id
        self._llm = llm
        self._agent_llms = dict(agent_llms or {})
        self._emitter = emitter
        self._event_loop = event_loop
        self._max_iter = max_iter

    def _llm_for(self, agent_name: str) -> Any:
        return self._agent_llms.get(agent_name, self._llm)

    @agent
    def design_validator(self) -> Agent:
        return Agent(
            config=self.agents_config["design_validator"],
            tools=attach_tool_telemetry(
                design_validator_tools(self._repo_root),
                self._emitter,
                self._event_loop,
                agent_name="design_validator",
            ),
            llm=self._llm_for("design_validator"),
            max_iter=self._max_iter,
            allow_delegation=False,
            verbose=False,
        )

    @agent
    def spec_creator(self) -> Agent:
        return Agent(
            config=self.agents_config["spec_creator"],
            tools=attach_tool_telemetry(
                spec_creator_tools(self._repo_root, self._lab_id),
                self._emitter,
                self._event_loop,
                agent_name="spec_creator",
            ),
            llm=self._llm_for("spec_creator"),
            max_iter=self._max_iter,
            allow_delegation=False,
            verbose=False,
        )

    @agent
    def vuln_creator(self) -> Agent:
        return Agent(
            config=self.agents_config["vuln_creator"],
            tools=attach_tool_telemetry(
                vuln_creator_tools(self._repo_root, self._lab_id),
                self._emitter,
                self._event_loop,
                agent_name="vuln_creator",
            ),
            llm=self._llm_for("vuln_creator"),
            max_iter=self._max_iter,
            allow_delegation=False,
            verbose=False,
        )

    @task
    def validate_design_compatibility(self) -> Task:
        return Task(
            config=self.tasks_config["validate_design_compatibility"],
            agent=self.design_validator(),
            output_pydantic=DesignValidationReport,
        )

    @task
    def create_lab_specification(self) -> Task:
        return Task(
            config=self.tasks_config["create_lab_specification"],
            agent=self.spec_creator(),
            output_pydantic=SpecCreationResult,
        )

    @task
    def create_primitive_vulnerabilities(self) -> Task:
        return Task(
            config=self.tasks_config["create_primitive_vulnerabilities"],
            agent=self.vuln_creator(),
            output_pydantic=VulnCreationResult,
        )

    def _cb_kwargs(self) -> dict[str, Any]:
        return {
            "step_callback": make_step_callback(self._emitter, self._event_loop, phase="architecture"),
            "task_callback": make_task_callback(self._emitter, self._event_loop, phase="architecture"),
        }

    def validator_crew(self) -> Crew:
        return Crew(
            agents=[self.design_validator()],
            tasks=[self.validate_design_compatibility()],
            process=Process.sequential,
            verbose=False,
            **self._cb_kwargs(),
        )

    def spec_crew(self) -> Crew:
        return Crew(
            agents=[self.spec_creator()],
            tasks=[self.create_lab_specification()],
            process=Process.sequential,
            verbose=False,
            **self._cb_kwargs(),
        )

    def vuln_crew(self) -> Crew:
        return Crew(
            agents=[self.vuln_creator()],
            tasks=[self.create_primitive_vulnerabilities()],
            process=Process.sequential,
            verbose=False,
            **self._cb_kwargs(),
        )

    @crew
    def crew(self) -> Crew:
        """Full sequential architect pipeline: design_validator -> spec_creator -> vuln_creator."""
        t_val = self.validate_design_compatibility()
        t_spec = Task(
            config=self.tasks_config["create_lab_specification"],
            agent=self.spec_creator(),
            context=[t_val],
            output_pydantic=SpecCreationResult,
        )
        t_vuln = Task(
            config=self.tasks_config["create_primitive_vulnerabilities"],
            agent=self.vuln_creator(),
            context=[t_val, t_spec],
            output_pydantic=VulnCreationResult,
        )
        return Crew(
            agents=[self.design_validator(), self.spec_creator(), self.vuln_creator()],
            tasks=[t_val, t_spec, t_vuln],
            process=Process.sequential,
            verbose=False,
        )
