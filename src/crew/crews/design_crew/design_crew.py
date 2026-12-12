"""design_crew — conceptual laboratory & CTF design crew (2 agents).

1. ``lab_designer`` -> InfraDesign (infrastructure & defense baseline only)
2. ``ctf_designer`` -> CTFDesign (coherent attack chains & conceptual vulnerabilities)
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
from crew.schemas import CTFDesign, InfraDesign
from crew.toolsets import attach_tool_telemetry, ctf_designer_tools, lab_designer_tools


@CrewBase
class DesignCrew:
    """Designs conceptual infrastructure + coherent CTF scenario (2 specialized agents)."""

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
    def lab_designer(self) -> Agent:
        return Agent(
            config=self.agents_config["lab_designer"],
            tools=attach_tool_telemetry(
                lab_designer_tools(self._repo_root),
                self._emitter,
                self._event_loop,
                agent_name="lab_designer",
            ),
            llm=self._llm_for("lab_designer"),
            max_iter=self._max_iter,
            allow_delegation=False,
            verbose=False,
        )

    @agent
    def ctf_designer(self) -> Agent:
        return Agent(
            config=self.agents_config["ctf_designer"],
            tools=attach_tool_telemetry(
                ctf_designer_tools(self._repo_root),
                self._emitter,
                self._event_loop,
                agent_name="ctf_designer",
            ),
            llm=self._llm_for("ctf_designer"),
            max_iter=self._max_iter,
            allow_delegation=False,
            verbose=False,
        )

    @task
    def design_infrastructure(self) -> Task:
        return Task(
            config=self.tasks_config["design_infrastructure"],
            agent=self.lab_designer(),
            output_pydantic=InfraDesign,
        )

    @task
    def design_ctf_scenario(self) -> Task:
        return Task(
            config=self.tasks_config["design_ctf_scenario"],
            agent=self.ctf_designer(),
            context=[self.design_infrastructure()],
            output_pydantic=CTFDesign,
        )

    def _cb_kwargs(self) -> dict:
        return {
            "step_callback": make_step_callback(self._emitter, self._event_loop, phase="design"),
            "task_callback": make_task_callback(self._emitter, self._event_loop, phase="design"),
        }

    def lab_designer_crew(self) -> Crew:
        return Crew(
            agents=[self.lab_designer()],
            tasks=[self.design_infrastructure()],
            process=Process.sequential,
            verbose=False,
            **self._cb_kwargs(),
        )

    def ctf_designer_crew(self) -> Crew:
        return Crew(
            agents=[self.ctf_designer()],
            tasks=[self.design_ctf_scenario()],
            process=Process.sequential,
            verbose=False,
            **self._cb_kwargs(),
        )

    @crew
    def crew(self) -> Crew:
        return Crew(
            agents=[self.lab_designer(), self.ctf_designer()],
            tasks=[self.design_infrastructure(), self.design_ctf_scenario()],
            process=Process.sequential,
            verbose=False,
            **self._cb_kwargs(),
        )
