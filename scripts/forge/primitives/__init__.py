"""Generic atomic primitives catalog and deterministic Ansible compiler."""

from .compiler import compile_primitive_rollback, compile_primitive_step
from .registry import PrimitiveDef, get_primitive, list_primitives, load_primitives_catalog

__all__ = [
    "PrimitiveDef",
    "compile_primitive_rollback",
    "compile_primitive_step",
    "get_primitive",
    "list_primitives",
    "load_primitives_catalog",
]
