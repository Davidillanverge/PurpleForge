"""CrewAI Flows orchestrating PurpleForge's 4-Crew lifecycle."""

from .build_flow import BuildFlowState, BuildLabFlow
from .operate_flow import OperateFlowState, OperateLabFlow

# Aliases for clean backwards imports
DesignFlow = BuildLabFlow
DesignFlowState = BuildFlowState
DeployFlow = OperateLabFlow
DeployFlowState = OperateFlowState

__all__ = [
    "BuildFlowState",
    "BuildLabFlow",
    "DeployFlow",
    "DeployFlowState",
    "DesignFlow",
    "DesignFlowState",
    "OperateFlowState",
    "OperateLabFlow",
]
