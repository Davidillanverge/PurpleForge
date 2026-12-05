"""Configuration Generator package (open-world Ansible/script compiler + incremental hot changes)."""

from .compiler import generate_configuration
from .drivers import ALLOWED_ANSIBLE_PREFIXES, compile_implementation, compile_rollback, wrap_block_rescue
from .hot_change import HotChangeStep, generate_hot_change_playbook

__all__ = [
    "ALLOWED_ANSIBLE_PREFIXES",
    "HotChangeStep",
    "compile_implementation",
    "compile_rollback",
    "generate_configuration",
    "generate_hot_change_playbook",
    "wrap_block_rescue",
]
