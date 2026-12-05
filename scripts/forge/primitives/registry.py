"""Primitives Catalog Registry — loads declarative generic action primitives from ``catalog/primitives/``.

Contains ZERO vulnerabilities — only atomic, reusable infrastructure, OS, AD,
filesystem, software, and network operations that agents compose to materialize
arbitrary scenarios.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from forge.core import PRIMITIVES_DIR, load_yaml


class PrimitiveDef(BaseModel):
    id: str
    category: str
    description: str
    os_families: list[str] = Field(default_factory=lambda: ["windows", "linux"])
    idempotent: bool = True
    rollback_supported: bool = False
    params: dict[str, Any] = Field(default_factory=dict)


def load_primitives_catalog(primitives_dir: Path | None = None) -> dict[str, PrimitiveDef]:
    """Load all primitive definitions from ``catalog/primitives/*.yml`` keyed by primitive id."""
    root = primitives_dir or PRIMITIVES_DIR
    catalog: dict[str, PrimitiveDef] = {}
    if not root.is_dir():
        return catalog
    for path in sorted(root.glob("*.yml")):
        doc = load_yaml(path)
        category = str(doc.get("category") or path.stem)
        for item in doc.get("primitives") or []:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            pdef = PrimitiveDef(
                id=str(item["id"]),
                category=category,
                description=str(item.get("description") or ""),
                os_families=list(item.get("os_families") or ["windows", "linux"]),
                idempotent=bool(item.get("idempotent", True)),
                rollback_supported=bool(item.get("rollback_supported", False)),
                params=dict(item.get("params") or {}),
            )
            catalog[pdef.id] = pdef
    return catalog


def list_primitives(
    *,
    category: str | None = None,
    os_family: str | None = None,
    primitives_dir: Path | None = None,
) -> list[PrimitiveDef]:
    """Return primitives filtered optionally by category and/or OS family."""
    items = list(load_primitives_catalog(primitives_dir).values())
    if category:
        items = [p for p in items if p.category == category]
    if os_family:
        items = [p for p in items if os_family in p.os_families]
    return sorted(items, key=lambda p: (p.category, p.id))


def get_primitive(primitive_id: str, *, primitives_dir: Path | None = None) -> PrimitiveDef | None:
    return load_primitives_catalog(primitives_dir).get(primitive_id)
