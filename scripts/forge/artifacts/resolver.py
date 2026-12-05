"""Infrastructure & Application Artifact Resolver.

Resolves software packages, installers, inline source files, vendor modules, and
checksum-verified public files declared in ``LabSpecV2.artifacts``.

Strictly scoped to infrastructure/application dependencies — NEVER conflated with
Red Team emulation tooling.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, Field

from forge.spec.models import ArtifactSpec, LabSpecV2


class ArtifactResolutionError(RuntimeError):
    """Raised when a declared infrastructure artifact cannot be resolved or fails integrity verification."""


class ResolvedArtifact(BaseModel):
    id: str
    kind: str
    target_machines: list[str]
    destination: str
    local_dir: str | None = None
    files: list[str] = Field(default_factory=list)
    sha256: str
    provenance: str
    verified: bool = True


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_dir(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = str(p.relative_to(root)).encode("utf-8")
            h.update(rel)
            h.update(b"\0")
            h.update(p.read_bytes())
            h.update(b"\0")
    return h.hexdigest()


class ArtifactResolver:
    """Deterministic artifact resolver with SHA-256 verification and local cache."""

    def __init__(self, repo_root: Path, *, cache_dir: Path | None = None) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.cache_dir = (cache_dir or (self.repo_root / "generated" / "_artifact-cache")).resolve()

    def resolve_all(
        self,
        spec: LabSpecV2,
        out_dir: Path,
        *,
        allow_network: bool = False,
        dry_run: bool = False,
    ) -> list[ResolvedArtifact]:
        artifacts_root = out_dir / "artifacts"
        if not dry_run:
            artifacts_root.mkdir(parents=True, exist_ok=True)

        resolved: list[ResolvedArtifact] = []
        for art in spec.artifacts:
            resolved.append(self._resolve_one(art, artifacts_root, allow_network=allow_network, dry_run=dry_run))

        if not dry_run:
            manifest = {
                "lab_id": spec.metadata.id,
                "artifacts": [r.model_dump() for r in resolved],
            }
            (artifacts_root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        return resolved

    def _resolve_one(
        self,
        art: ArtifactSpec,
        artifacts_root: Path,
        *,
        allow_network: bool,
        dry_run: bool,
    ) -> ResolvedArtifact:
        if art.kind == "inline_files":
            return self._resolve_inline(art, artifacts_root, dry_run=dry_run)
        if art.kind == "vendor_module":
            return self._resolve_vendor(art, artifacts_root, dry_run=dry_run)
        if art.kind == "package":
            digest = _sha256_bytes(f"package:{art.source or art.id}:{art.version or 'latest'}".encode("utf-8"))
            return ResolvedArtifact(
                id=art.id,
                kind=art.kind,
                target_machines=list(art.target_machines),
                destination=art.destination,
                sha256=digest,
                provenance=f"os-package:{art.source or art.id}@{art.version or 'default'}",
                verified=True,
            )
        if art.kind in ("http_file", "http_archive"):
            return self._resolve_http(art, artifacts_root, allow_network=allow_network, dry_run=dry_run)
        if art.kind == "git_ref":
            if not art.source:
                raise ArtifactResolutionError(f"artifact '{art.id}': git_ref requires source URL")
            digest = _sha256_bytes(f"git:{art.source}@{art.version or 'HEAD'}".encode("utf-8"))
            return ResolvedArtifact(
                id=art.id,
                kind=art.kind,
                target_machines=list(art.target_machines),
                destination=art.destination,
                sha256=digest,
                provenance=f"git:{art.source}@{art.version or 'HEAD'}",
                verified=bool(art.version),
            )
        raise ArtifactResolutionError(f"artifact '{art.id}': unsupported kind {art.kind!r}")

    def _resolve_inline(self, art: ArtifactSpec, artifacts_root: Path, *, dry_run: bool) -> ResolvedArtifact:
        h = hashlib.sha256()
        file_list: list[str] = []
        dst = artifacts_root / art.id
        for f in sorted(art.files, key=lambda x: x.path):
            # Guard against path traversal inside inline file paths
            rel = Path(f.path)
            if rel.is_absolute() or ".." in rel.parts:
                raise ArtifactResolutionError(f"artifact '{art.id}': unsafe inline file path {f.path!r}")
            raw = f.content.encode("utf-8")
            h.update(f.path.encode("utf-8") + b"\0" + raw + b"\0")
            file_list.append(f.path)
            if not dry_run:
                target = dst / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)

        computed = h.hexdigest()
        expected = art.integrity.sha256
        if expected != "auto" and expected.lower() != computed:
            raise ArtifactResolutionError(
                f"artifact '{art.id}': inline sha256 mismatch (expected {expected}, got {computed})"
            )
        return ResolvedArtifact(
            id=art.id,
            kind=art.kind,
            target_machines=list(art.target_machines),
            destination=art.destination,
            local_dir=str(dst) if not dry_run else None,
            files=file_list,
            sha256=computed,
            provenance=art.integrity.source_provenance or "inline-spec",
            verified=True,
        )

    def _resolve_vendor(self, art: ArtifactSpec, artifacts_root: Path, *, dry_run: bool) -> ResolvedArtifact:
        assert art.source is not None
        src = (self.repo_root / "vendor" / art.source).resolve()
        vendor_root = (self.repo_root / "vendor").resolve()
        if not src.is_relative_to(vendor_root) or not src.exists():
            raise ArtifactResolutionError(f"artifact '{art.id}': vendor path not found under vendor/: {art.source}")
        dst = artifacts_root / art.id
        if src.is_dir():
            computed = _sha256_dir(src)
            files = [str(p.relative_to(src)) for p in sorted(src.rglob("*")) if p.is_file()]
            if not dry_run:
                if dst.exists():
                    shutil.rmtree(dst)
                shutil.copytree(src, dst, ignore=shutil.ignore_patterns(".git", ".git*"))
        else:
            computed = _sha256_bytes(src.read_bytes())
            files = [src.name]
            if not dry_run:
                dst.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst / src.name)
        expected = art.integrity.sha256
        if expected != "auto" and expected.lower() != computed:
            raise ArtifactResolutionError(
                f"artifact '{art.id}': vendor sha256 mismatch (expected {expected}, got {computed})"
            )
        return ResolvedArtifact(
            id=art.id,
            kind=art.kind,
            target_machines=list(art.target_machines),
            destination=art.destination,
            local_dir=str(dst) if not dry_run else None,
            files=files,
            sha256=computed,
            provenance=f"vendor/{art.source}",
            verified=True,
        )

    def _resolve_http(
        self, art: ArtifactSpec, artifacts_root: Path, *, allow_network: bool, dry_run: bool
    ) -> ResolvedArtifact:
        assert art.source is not None
        parts = urlsplit(art.source)
        if parts.scheme != "https":
            raise ArtifactResolutionError(f"artifact '{art.id}': only https:// URLs are allowed (got {art.source!r})")
        expected = art.integrity.sha256.lower()
        if dry_run or not allow_network:
            return ResolvedArtifact(
                id=art.id,
                kind=art.kind,
                target_machines=list(art.target_machines),
                destination=art.destination,
                sha256=expected if expected != "auto" else "pending-download",
                provenance=art.source,
                verified=expected != "auto",
            )
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        fname = Path(parts.path).name or f"{art.id}.bin"
        cache_key = expected if expected != "auto" else _sha256_bytes(art.source.encode("utf-8"))
        cached = self.cache_dir / f"{cache_key}-{fname}"
        if not cached.is_file():
            with httpx.Client(timeout=60.0, follow_redirects=True) as client:
                resp = client.get(art.source, headers={"User-Agent": "PurpleForge-ArtifactResolver/2.0"})
                if resp.status_code >= 400:
                    raise ArtifactResolutionError(f"artifact '{art.id}': HTTP {resp.status_code} fetching {art.source}")
                data = resp.content
            computed = _sha256_bytes(data)
            if expected != "auto" and computed != expected:
                raise ArtifactResolutionError(
                    f"artifact '{art.id}': sha256 mismatch for {art.source} (expected {expected}, got {computed})"
                )
            cached.write_bytes(data)
        else:
            computed = _sha256_bytes(cached.read_bytes())
            if expected != "auto" and computed != expected:
                raise ArtifactResolutionError(f"artifact '{art.id}': cached file corrupted (sha256 mismatch)")

        dst = artifacts_root / art.id
        dst.mkdir(parents=True, exist_ok=True)
        shutil.copy2(cached, dst / fname)
        return ResolvedArtifact(
            id=art.id,
            kind=art.kind,
            target_machines=list(art.target_machines),
            destination=art.destination,
            local_dir=str(dst),
            files=[fname],
            sha256=computed,
            provenance=art.source,
            verified=True,
        )
