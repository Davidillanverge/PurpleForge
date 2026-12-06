"""validation_crew — initial deployment monitoring, root-cause diagnosis, and exploitability validation (2 agents).

1. ``lab_monitor``   -> executes initial deploy behind fail-closed ApprovalGate, monitors
                        Terraform/Ansible logs, and classifies any failure into
                        ``spec_error``, ``vulnerability_error``, or ``translator_error``.
2. ``lab_validator`` -> runs live 3-level probes to verify vulnerabilities are configured
                        and genuinely exploitable.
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
from crew.schemas import MonitorDiagnosis
from crew.toolsets import lab_monitor_tools, lab_validator_tools
from forge.validation import ProbeRunner, ValidationReport


@CrewBase
class ValidationCrew:
    """Initial deploy monitor + 3-level exploitability validator (2 specialized agents)."""

    agents_config = "config/agents.yaml"
    tasks_config = "config/tasks.yaml"

    def __init__(
        self,
        repo_root: Path,
        spec_rel: str,
        lab_id: str,
        *,
        environ: Mapping[str, str] | None = None,
        llm: Any = None,
        agent_llms: Mapping[str, Any] | None = None,
        approval_gate: ApprovalGate | None = None,
        deploy_preapproved: bool = False,
        emitter: EventEmitter | None = None,
        event_loop: asyncio.AbstractEventLoop | None = None,
        probe_runner: ProbeRunner | None = None,
        max_iter: int = 15,
    ) -> None:
        self._repo_root = Path(repo_root).resolve()
        self._spec_rel = spec_rel
        self._lab_id = lab_id
        self._environ = environ
        self._llm = llm
        self._agent_llms = dict(agent_llms or {})
        self._approval_gate = approval_gate
        self._deploy_preapproved = deploy_preapproved
        self._emitter = emitter
        self._event_loop = event_loop
        self._probe_runner = probe_runner
        self._max_iter = max_iter

    def _llm_for(self, agent_name: str) -> Any:
        return self._agent_llms.get(agent_name, self._llm)

    @agent
    def lab_monitor(self) -> Agent:
        return Agent(
            config=self.agents_config["lab_monitor"],
            tools=lab_monitor_tools(
                self._repo_root,
                self._spec_rel,
                environ=self._environ,
                approval_gate=self._approval_gate,
                deploy_preapproved=self._deploy_preapproved,
                emitter=self._emitter,
                event_loop=self._event_loop,
            ),
            llm=self._llm_for("lab_monitor"),
            max_iter=self._max_iter,
            allow_delegation=False,
            verbose=False,
        )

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
            llm=self._llm_for("lab_validator"),
            max_iter=self._max_iter,
            allow_delegation=False,
            verbose=False,
        )

    @task
    def monitor_initial_deploy(self) -> Task:
        return Task(
            config=self.tasks_config["monitor_initial_deploy"],
            agent=self.lab_monitor(),
            output_pydantic=MonitorDiagnosis,
        )

    @task
    def validate_laboratory(self) -> Task:
        return Task(
            config=self.tasks_config["validate_laboratory"],
            agent=self.lab_validator(),
            output_pydantic=ValidationReport,
        )

    def monitor_crew(self) -> Crew:
        return Crew(
            agents=[self.lab_monitor()],
            tasks=[self.monitor_initial_deploy()],
            process=Process.sequential,
            step_callback=make_step_callback(self._emitter, self._event_loop, phase="deploy"),
            task_callback=make_task_callback(self._emitter, self._event_loop, phase="deploy"),
            verbose=False,
        )

    def validator_crew(self) -> Crew:
        return Crew(
            agents=[self.lab_validator()],
            tasks=[self.validate_laboratory()],
            process=Process.sequential,
            step_callback=make_step_callback(self._emitter, self._event_loop, phase="validation"),
            task_callback=make_task_callback(self._emitter, self._event_loop, phase="validation"),
            verbose=False,
        )

    @crew
    def crew(self) -> Crew:
        """Full validation pipeline: lab_monitor (deploy + diagnose) -> lab_validator (verify exploitability)."""
        t_mon = self.monitor_initial_deploy()
        t_val = Task(
            config=self.tasks_config["validate_laboratory"],
            agent=self.lab_validator(),
            context=[t_mon],
            output_pydantic=ValidationReport,
        )
        return Crew(
            agents=[self.lab_monitor(), self.lab_validator()],
            tasks=[t_mon, t_val],
            process=Process.sequential,
            verbose=False,
        )
