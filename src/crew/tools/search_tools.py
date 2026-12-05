"""Grep and Glob tools for CrewAI agents — PathGuard-confined."""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, PrivateAttr

from crewai.tools import BaseTool

from core.security import DEFAULT_READ_ALLOW, DEFAULT_READ_DENY, PathGuard


# ---------------------------------------------------------------------------
# Grep
# ---------------------------------------------------------------------------

class GrepInput(BaseModel):
    pattern: str = Field(description="Regex pattern to search for.")
    path: str = Field(default=".", description="Directory or file to search in.")
    include: str = Field(default="*", description="Glob for file names to include, e.g. '*.py'.")
    max_results: int = Field(default=50, ge=1, le=500)


class PFGrepTool(BaseTool):
    name: str = "grep"
    description: str = (
        "Search files by regex within the allowed project paths. "
        "Returns matching lines with file:line:content."
    )
    args_schema: type[BaseModel] = GrepInput

    _guard: PathGuard = PrivateAttr()

    def __init__(self, base: Path, roots: Iterable[Path], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._guard = PathGuard(base, roots, deny=DEFAULT_READ_DENY, allow=DEFAULT_READ_ALLOW)

    def _run(
        self,
        pattern: str,
        path: str = ".",
        include: str = "*",
        max_results: int = 50,
    ) -> str:
        try:
            resolved = self._guard.resolve(path)
        except PermissionError as exc:
            return str(exc)
        try:
            regex = re.compile(pattern)
        except re.error as exc:
            return f"invalid regex: {exc}"
        results: list[str] = []
        files = sorted(resolved.rglob(include)) if resolved.is_dir() else [resolved]
        for f in files:
            if not f.is_file():
                continue
            try:
                self._guard.resolve(str(f))
                if f.stat().st_size > 2_000_000:
                    continue
                raw = f.read_bytes()
            except (PermissionError, OSError):
                continue
            if b"\0" in raw[:4096]:
                continue
            for i, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), 1):
                if regex.search(line):
                    rel = str(f.relative_to(self._guard.base)) if f.is_relative_to(self._guard.base) else str(f)
                    results.append(f"{rel}:{i}:{line.rstrip()[:300]}")
                    if len(results) >= max_results:
                        break
            if len(results) >= max_results:
                break
        if not results:
            return f"no matches for /{pattern}/ in {path}"
        return "\n".join(results)


# ---------------------------------------------------------------------------
# Glob
# ---------------------------------------------------------------------------

class GlobInput(BaseModel):
    pattern: str = Field(description="Glob pattern, e.g. 'catalog/**/*.yml'.")
    path: str = Field(default=".", description="Base directory for the glob.")
    max_results: int = Field(default=100, ge=1, le=1000)


class PFGlobTool(BaseTool):
    name: str = "glob"
    description: str = "List files matching a glob pattern within the allowed project paths."
    args_schema: type[BaseModel] = GlobInput

    _guard: PathGuard = PrivateAttr()

    def __init__(self, base: Path, roots: Iterable[Path], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._guard = PathGuard(base, roots, deny=DEFAULT_READ_DENY, allow=DEFAULT_READ_ALLOW)

    def _run(self, pattern: str, path: str = ".", max_results: int = 100) -> str:
        try:
            resolved = self._guard.resolve(path)
        except PermissionError as exc:
            return str(exc)
        if not resolved.is_dir():
            return f"{path}: not a directory"
        results: list[str] = []
        for f in sorted(resolved.glob(pattern)):
            try:
                self._guard.resolve(str(f))
            except PermissionError:
                continue
            rel = str(f.relative_to(self._guard.base)) if f.is_relative_to(self._guard.base) else str(f)
            results.append(rel)
            if len(results) >= max_results:
                break
        if not results:
            return f"no files matching {pattern} in {path}"
        return "\n".join(results)
