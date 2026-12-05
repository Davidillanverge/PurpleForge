"""crew-design — collaborative laboratory & CTF design crew.

Agents (strict separation of concerns):
1. ``lab-designer``  -> InfraDesign (infrastructure only; no vulns/chains)
2. ``ctf-designer``  -> CTFDesign (coherent attack chains + open-world vulns, using InfraDesign as context)
3. ``spec-creator``  -> consolidates & resolves conflicts -> writes & validates LabSpec v2
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task

from crew.schemas import CTFDesign, InfraDesign, SpecCreationResult
from crew.toolsets import ctf_designer_tools, lab_designer_tools, spec_creator_tools


@CrewBase
class DesignCrew:
    """Designs a complete PurpleForge LabSpec v2 through 3 specialized agents."""

    agents_config = "config/agents.yaml"
    tasks_config = "config/tasks.yaml"

    def __init__(
        self,
        repo_root: Path,
        lab_id: str,
        *,
        llm: Any = None,
        max_iter: int = 15,
    ) -> None:
        self._repo_root = Path(repo_root).resolve()
        self._lab_id = lab_id
        self._llm = llm
        self._max_iter = max_iter

    @agent
    def lab_designer(self) -> Agent:
        return Agent(
            config=self.agents_config["lab_designer"],
            tools=lab_designer_tools(self._repo_root),
            llm=self._llm,
            max_iter=self._max_iter,
            allow_delegation=False,
            verbose=False,
        )

    @agent
    def ctf_designer(self) -> Agent:
        return Agent(
            config=self.agents_config["ctf_designer"],
            tools=ctf_designer_tools(self._repo_root),
            llm=self._llm,
            max_iter=self._max_iter,
            allow_delegation=False,
            verbose=False,
        )

    @agent
    def spec_creator(self) -> Agent:
        return Agent(
            config=self.agents_config["spec_creator"],
            tools=spec_creator_tools(self._repo_root, self._lab_id),
            llm=self._llm,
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

    @task
    def consolidate_lab_spec(self) -> Task:
        return Task(
            config=self.tasks_config["consolidate_lab_spec"],
            agent=self.spec_creator(),
            context=[self.design_infrastructure(), self.design_ctf_scenario()],
            output_pydantic=SpecCreationResult,
        )

    @crew
    def crew(self) -> Crew:
        return Crew(
            agents=[self.lab_designer(), self.ctf_designer(), self.spec_creator()],
            tasks=[
                self.design_infrastructure(),
                self.design_ctf_scenario(),
                self.consolidate_lab_spec(),
            ],
            process=Process.sequential,
            verbose=False,
        )
