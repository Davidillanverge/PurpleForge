"""Re-export of the canonical CrewAI agents catalog from ``core.agents_catalog``."""

from core.agents_catalog import CREW_AGENTS, CREW_AGENTS_BY_NAME, CrewAgentInfo

__all__ = ["CREW_AGENTS", "CREW_AGENTS_BY_NAME", "CrewAgentInfo"]
