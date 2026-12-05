"""File read/write/edit tools for CrewAI agents — PathGuard-confined."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, PrivateAttr

from crewai.tools import BaseTool

from core.security import DEFAULT_READ_ALLOW, DEFAULT_READ_DENY, PathGuard


# ---------------------------------------------------------------------------
# FileRead
# ---------------------------------------------------------------------------

class FileReadInput(BaseModel):
    path: str = Field(description="Absolute or repo-relative path to read.")
    offset: int = Field(default=0, ge=0, description="Start line (0-based).")
    limit: int = Field(default=2000, ge=1, le=10_000, description="Max lines to return.")


class PFFileReadTool(BaseTool):
    name: str = "read_file"
    description: str = "Read a file (text) within the allowed project paths."
    args_schema: type[BaseModel] = FileReadInput

    _guard: PathGuard = PrivateAttr()

    def __init__(self, base: Path, roots: Iterable[Path], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._guard = PathGuard(base, roots, deny=DEFAULT_READ_DENY, allow=DEFAULT_READ_ALLOW)

    def _run(self, path: str, offset: int = 0, limit: int = 2000) -> str:
        try:
            resolved = self._guard.resolve(path)
        except PermissionError as exc:
            return str(exc)
        if not resolved.is_file():
            return f"{path}: not a file"
        try:
            lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            return f"error reading {path}: {exc}"
        chunk = lines[offset : offset + limit]
        numbered = [f"{offset + i + 1}\t{line}" for i, line in enumerate(chunk)]
        total = len(lines)
        header = f"{path} ({total} lines)\n"
        return header + "\n".join(numbered)


# ---------------------------------------------------------------------------
# FileWrite
# ---------------------------------------------------------------------------

class FileWriteInput(BaseModel):
    path: str = Field(description="Absolute or repo-relative path to write.")
    content: str = Field(description="Full file content.")
    create_dirs: bool = Field(default=True, description="Create parent directories if needed.")


class PFFileWriteTool(BaseTool):
    name: str = "write_file"
    description: str = "Write a file within the agent's writable paths."
    args_schema: type[BaseModel] = FileWriteInput

    _guard: PathGuard = PrivateAttr()

    def __init__(
        self,
        base: Path,
        writable_roots: Iterable[Path],
        deny: Iterable[str] = DEFAULT_READ_DENY,
        allow: Iterable[str] = DEFAULT_READ_ALLOW,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._guard = PathGuard(base, writable_roots, deny=deny, allow=allow)

    def _run(self, path: str, content: str, create_dirs: bool = True) -> str:
        try:
            resolved = self._guard.resolve(path)
        except PermissionError as exc:
            return str(exc)
        try:
            if create_dirs:
                resolved.parent.mkdir(parents=True, exist_ok=True)
            resolved.write_text(content, encoding="utf-8")
        except OSError as exc:
            return f"error writing {path}: {exc}"
        return f"wrote {len(content)} chars to {path}"


# ---------------------------------------------------------------------------
# FileEdit
# ---------------------------------------------------------------------------

class FileEditInput(BaseModel):
    path: str = Field(description="Absolute or repo-relative path to edit.")
    old_text: str = Field(description="Exact text to replace (must appear exactly once).")
    new_text: str = Field(description="Replacement text.")


class PFFileEditTool(BaseTool):
    name: str = "edit_file"
    description: str = (
        "Replace an exact substring in a file (must occur exactly once). "
        "Confined to the agent's writable paths."
    )
    args_schema: type[BaseModel] = FileEditInput

    _guard: PathGuard = PrivateAttr()

    def __init__(
        self,
        base: Path,
        writable_roots: Iterable[Path],
        deny: Iterable[str] = DEFAULT_READ_DENY,
        allow: Iterable[str] = DEFAULT_READ_ALLOW,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._guard = PathGuard(base, writable_roots, deny=deny, allow=allow)

    def _run(self, path: str, old_text: str, new_text: str) -> str:
        try:
            resolved = self._guard.resolve(path)
        except PermissionError as exc:
            return str(exc)
        if not resolved.is_file():
            return f"{path}: not a file"
        try:
            content = resolved.read_text(encoding="utf-8")
        except OSError as exc:
            return f"error reading {path}: {exc}"
        count = content.count(old_text)
        if count == 0:
            return f"old_text not found in {path}"
        if count > 1:
            return f"old_text appears {count} times in {path} (must be unique)"
        new_content = content.replace(old_text, new_text, 1)
        try:
            resolved.write_text(new_content, encoding="utf-8")
        except OSError as exc:
            return f"error writing {path}: {exc}"
        return f"edited {path}: replaced 1 occurrence"
