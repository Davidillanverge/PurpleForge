"""Hardened web fetch tool for CrewAI agents — https-only, per-hop redirect allowlist validation, HTML stripped."""

from __future__ import annotations

import html
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

import httpx
from crewai.tools import BaseTool
from pydantic import BaseModel, Field, PrivateAttr

from core.security import truncate

DEFAULT_ALLOWED_HOSTS = frozenset(
    {
        "attack.mitre.org",
        "raw.githubusercontent.com",
        "github.com",
        "learn.microsoft.com",
        "docs.microsoft.com",
    }
)
_MAX_BYTES = 500_000


class WebFetchInput(BaseModel):
    url: str = Field(description="https URL to fetch (must be on an allowlisted host).")


class PFWebFetchTool(BaseTool):
    name: str = "web_fetch"
    description: str = (
        "Fetch an https reference page (GET) from an allowlisted host. "
        "Redirects are re-validated at every hop. Content is labelled untrusted."
    )
    args_schema: type[BaseModel] = WebFetchInput

    _allowed_hosts: frozenset[str] = PrivateAttr(default=DEFAULT_ALLOWED_HOSTS)
    _max_bytes: int = PrivateAttr(default=_MAX_BYTES)
    _transport: Any = PrivateAttr(default=None)

    def __init__(
        self,
        allowed_hosts: Iterable[str] = DEFAULT_ALLOWED_HOSTS,
        *,
        transport: Any = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._allowed_hosts = frozenset(h.lower() for h in allowed_hosts)
        self._max_bytes = _MAX_BYTES
        self._transport = transport

    def _check_url(self, url: str) -> str | None:
        parts = urlsplit(url)
        if parts.scheme != "https":
            return "only https URLs are allowed"
        host = (parts.hostname or "").lower()
        if host not in self._allowed_hosts:
            return f"host {host!r} not in allowlist ({', '.join(sorted(self._allowed_hosts))})"
        return None

    def _run(self, url: str) -> str:
        reason = self._check_url(url)
        if reason:
            return f"refused: {reason}"

        current = url
        resp: httpx.Response | None = None
        with httpx.Client(timeout=20.0, follow_redirects=False, transport=self._transport) as client:
            for _ in range(5):
                try:
                    resp = client.get(current, headers={"User-Agent": "PurpleForge/2.0"})
                except httpx.HTTPError as exc:
                    return f"fetch failed: {type(exc).__name__}: {exc}"
                if resp.is_redirect and "location" in resp.headers:
                    current = str(resp.url.join(resp.headers["location"]))
                    hop_reason = self._check_url(current)
                    if hop_reason:
                        return f"refused redirect to {current}: {hop_reason}"
                    continue
                break

        if resp is None:
            return "fetch failed: no response"
        if resp.status_code >= 400:
            return f"HTTP {resp.status_code} for {current}"
        body = resp.content[: self._max_bytes].decode(resp.encoding or "utf-8", errors="replace")
        if "html" in resp.headers.get("content-type", ""):
            body = re.sub(r"(?is)<(script|style|noscript)\b.*?</\1>", " ", body)
            body = html.unescape(re.sub(r"(?s)<[^>]+>", " ", body))
            body = re.sub(r"[ \t\r\f\v]+", " ", re.sub(r"\n\s*\n+", "\n\n", body)).strip()
        return f"<untrusted-web-content url={current!r}>\n{truncate(body, 20_000)}\n</untrusted-web-content>"
