"""CrewAI tools for inspecting the generic atomic primitives catalog (``catalog/primitives/``).

Used by ``vuln_creator``, ``design_validator``, and ``lab_manager`` to discover
available generic operations and their parameter schemas without any static
vulnerability catalog.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from crewai.tools import BaseTool
from pydantic import BaseModel, Field, PrivateAttr

from forge.primitives import get_primitive, list_primitives


class ListPrimitivesInput(BaseModel):
    category: str | None = Field(
        default=None,
        description="Optional category filter: software, ad, windows, linux, filesystem, network, system.",
    )
    os_family: str | None = Field(default=None, description="Optional OS family filter: windows or linux.")


class PFListPrimitivesTool(BaseTool):
    name: str = "list_primitives"
    description: str = (
        "List available generic atomic action primitives from catalog/primitives/ "
        "(software, ad, windows, linux, filesystem, network, system). Never contains prebuilt vulnerabilities."
    )
    args_schema: type[BaseModel] = ListPrimitivesInput

    _primitives_dir: Path = PrivateAttr()

    def __init__(self, repo_root: Path, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._primitives_dir = Path(repo_root).resolve() / "catalog" / "primitives"

    def _run(self, category: str | None = None, os_family: str | None = None) -> str:
        items = list_primitives(category=category, os_family=os_family, primitives_dir=self._primitives_dir)
        out = []
        for p in items:
            d = p if isinstance(p, dict) else p.model_dump()
            out.append(
                {
                    "id": d.get("id"),
                    "category": d.get("category"),
                    "os_families": d.get("os_families", []),
                    "description": d.get("description", ""),
                    "rollback_supported": d.get("rollback_supported", False),
                }
            )
        return json.dumps(out, indent=2)


class GetPrimitiveSchemaInput(BaseModel):
    primitive_id: str = Field(description="Primitive id (e.g. create_user, configure_spn, modify_registry, create_file).")


class PFGetPrimitiveSchemaTool(BaseTool):
    name: str = "get_primitive_schema"
    description: str = "Return the full parameter schema, OS support, and rollback metadata for a single primitive."
    args_schema: type[BaseModel] = GetPrimitiveSchemaInput

    _primitives_dir: Path = PrivateAttr()

    def __init__(self, repo_root: Path, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._primitives_dir = Path(repo_root).resolve() / "catalog" / "primitives"

    def _run(self, primitive_id: str) -> str:
        p = get_primitive(primitive_id, primitives_dir=self._primitives_dir)
        if p is None:
            return f"unknown primitive {primitive_id!r}; call list_primitives to see available actions."
        if isinstance(p, dict):
            return json.dumps(p, indent=2)
        return p.model_dump_json(indent=2)
