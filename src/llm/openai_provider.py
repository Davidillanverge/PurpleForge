"""OpenAI & OpenAI-compatible provider (OpenAI, OpenRouter, Groq, DeepSeek, vLLM, LM Studio).

Uses standard ``POST {base_url}/chat/completions`` over ``httpx.AsyncClient`` so any
OpenAI-compatible endpoint works with just ``api_key`` + optional ``base_url``.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import httpx

from llm.provider import (
    InvalidRequestError,
    LLMResponse,
    Message,
    ProviderConfigError,
    ProviderError,
    Role,
    StopReason,
    ToolCall,
    ToolSpec,
    TransientProviderError,
    Usage,
    parse_retry_after,
)

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o"


def _parse_arguments(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return {"_raw": raw}
        return parsed if isinstance(parsed, dict) else {"_raw": parsed}
    return {}


def to_openai_messages(messages: list[Message], system: str | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if system:
        out.append({"role": "system", "content": system})
    for msg in messages:
        if msg.role is Role.USER:
            out.append({"role": "user", "content": msg.content})
        elif msg.role is Role.ASSISTANT:
            entry: dict[str, Any] = {"role": "assistant", "content": msg.content or None}
            if msg.tool_calls:
                entry["tool_calls"] = [
                    {
                        "id": c.id,
                        "type": "function",
                        "function": {"name": c.name, "arguments": json.dumps(c.arguments)},
                    }
                    for c in msg.tool_calls
                ]
            out.append(entry)
        elif msg.role is Role.TOOL:
            content = f"ERROR: {msg.content}" if msg.is_error else msg.content
            entry = {"role": "tool", "content": content}
            if msg.tool_call_id:
                entry["tool_call_id"] = msg.tool_call_id
            if msg.name:
                entry["name"] = msg.name
            out.append(entry)
    return out


def to_openai_tools(tools: list[ToolSpec]) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description,
                "parameters": t.input_schema,
            },
        }
        for t in tools
    ]


def _error_detail(resp: httpx.Response) -> str:
    try:
        body = resp.json()
    except ValueError:
        return resp.text[:500]
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict):
            return str(err.get("message") or err)
        return str(err or body)
    return str(body)


class OpenAIProvider:
    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str = DEFAULT_MODEL,
        base_url: str | None = None,
        timeout: float = 120.0,
        name: str = "openai",
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.name = name
        self.model = model
        self._base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
        self._is_default_endpoint = self._base_url == DEFAULT_BASE_URL
        if not api_key and self._is_default_endpoint:
            raise ProviderConfigError("OPENAI_API_KEY / api_key is required for OpenAI", provider=name)
        self._api_key = api_key
        self._owns_client = client is None
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        self._client = client or httpx.AsyncClient(
            base_url=self._base_url,
            headers=headers,
            timeout=timeout,
        )

    async def complete(
        self,
        messages: list[Message],
        *,
        system: str | None = None,
        tools: list[ToolSpec] | None = None,
        max_tokens: int = 4096,
        temperature: float | None = None,
    ) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": to_openai_messages(messages, system),
            "max_tokens": max_tokens,
        }
        if temperature is not None:
            payload["temperature"] = temperature
        if tools:
            payload["tools"] = to_openai_tools(tools)

        try:
            resp = await self._client.post("/chat/completions", json=payload)
        except httpx.TimeoutException as exc:
            raise TransientProviderError(f"timeout ({exc})", provider=self.name) from exc
        except httpx.HTTPError as exc:
            raise TransientProviderError(f"connection error ({exc})", provider=self.name) from exc

        code = resp.status_code
        if code >= 400:
            detail = f"HTTP {code}: {_error_detail(resp)}"
            retry_after = parse_retry_after(resp.headers.get("retry-after"))
            if code in (401, 403, 404):
                raise ProviderConfigError(detail, provider=self.name, status_code=code)
            if code == 429 or code >= 500:
                raise TransientProviderError(detail, provider=self.name, status_code=code, retry_after=retry_after)
            if code in (400, 422):
                raise InvalidRequestError(detail, provider=self.name, status_code=code)
            raise ProviderError(detail, provider=self.name, status_code=code)

        try:
            data = resp.json()
        except ValueError as exc:
            raise TransientProviderError("invalid JSON response", provider=self.name) from exc

        choices = data.get("choices") or []
        if not choices:
            raise TransientProviderError("empty choices in response", provider=self.name)
        choice = choices[0]
        msg = choice.get("message") or {}
        content = msg.get("content") or ""
        raw_calls = msg.get("tool_calls") or []
        tool_calls: list[ToolCall] = []
        for raw in raw_calls:
            fn = raw.get("function") or {}
            tool_calls.append(
                ToolCall(
                    id=str(raw.get("id") or f"call_{uuid.uuid4().hex[:12]}"),
                    name=str(fn.get("name") or ""),
                    arguments=_parse_arguments(fn.get("arguments")),
                )
            )

        finish = str(choice.get("finish_reason") or "")
        if tool_calls or finish == "tool_calls":
            stop_reason = StopReason.TOOL_USE
        elif finish == "length":
            stop_reason = StopReason.MAX_TOKENS
        else:
            stop_reason = StopReason.END_TURN

        usage_raw = data.get("usage") or {}
        usage = Usage(
            input_tokens=int(usage_raw.get("prompt_tokens") or 0),
            output_tokens=int(usage_raw.get("completion_tokens") or 0),
        )
        return LLMResponse(
            content=content,
            tool_calls=tool_calls,
            stop_reason=stop_reason,
            usage=usage,
            model=str(data.get("model") or self.model),
            provider=self.name,
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()
