"""Re-export BuildLabFlow as DesignFlow."""

from .build_flow import BuildFlowState as DesignFlowState
from .build_flow import BuildLabFlow as DesignFlow

__all__ = ["DesignFlow", "DesignFlowState"]
