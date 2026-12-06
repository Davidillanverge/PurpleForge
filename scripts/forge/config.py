"""Compatibility re-export for ``forge.config`` -> ``forge.ansible``."""

from .ansible import HotChangeStep, generate_configuration, generate_hot_change_playbook

__all__ = ["HotChangeStep", "generate_configuration", "generate_hot_change_playbook"]
