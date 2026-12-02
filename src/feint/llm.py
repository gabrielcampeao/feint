from __future__ import annotations

import asyncio
import json
import random
from dataclasses import dataclass
from typing import Any

import httpx

from feint.records import Message, ToolCall

RETRY_STATUS = frozenset({408, 409, 425, 429, 500, 502, 503, 504})


class ModelError(RuntimeError):
    pass


@dataclass(frozen=True)
class Completion:
    content: str
    tool_calls: tuple[ToolCall, ...]
    prompt_tokens: int
    completion_tokens: int
    finish_reason: str


@dataclass
class ChatClient:
    base_url: str
    model: str
    api_key: str = ""
    temperature: float = 0.0
    max_tokens: int = 512
    timeout_s: float = 120.0
    max_retries: int = 4
    seed: int | None = None
    extra_body: dict[str, Any] | None = None

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def _body(self, messages: list[Message], tools: list[dict[str, Any]]) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [m.to_openai() for m in messages],
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        if self.seed is not None:
            body["seed"] = self.seed
        if self.extra_body:
            body.update(self.extra_body)
        return body

    async def complete(
        self,
        messages: list[Message],
        tools: list[dict[str, Any]] | None = None,
        http: httpx.AsyncClient | None = None,
    ) -> Completion:
        url = self.base_url.rstrip("/") + "/chat/completions"
        body = self._body(messages, tools or [])
        if http is not None:
            return await self._post_with_retry(http, url, body)
        async with httpx.AsyncClient(timeout=self.timeout_s) as client:
            return await self._post_with_retry(client, url, body)

    async def _post_with_retry(
        self, client: httpx.AsyncClient, url: str, body: dict[str, Any]
    ) -> Completion:
        last_error = ""
        for attempt in range(self.max_retries + 1):
            try:
                response = await client.post(
                    url, json=body, headers=self._headers(), timeout=self.timeout_s
                )
            except (httpx.TransportError, httpx.TimeoutException) as exc:
                last_error = f"{type(exc).__name__}: {exc}"
            else:
                if response.status_code == 200:
                    try:
                        payload = response.json()
                    except ValueError as exc:
                        raise ModelError(
                            f"HTTP 200 body is not JSON: {response.text[:200]}"
                        ) from exc
                    return parse_completion(payload)
                last_error = f"HTTP {response.status_code}: {response.text[:300]}"
                if response.status_code not in RETRY_STATUS:
                    raise ModelError(last_error)
            if attempt < self.max_retries:
                await asyncio.sleep(min(8.0, 0.5 * 2**attempt) + random.uniform(0, 0.25))
        raise ModelError(f"gave up after {self.max_retries + 1} attempts: {last_error}")


def parse_completion(payload: dict[str, Any]) -> Completion:
    try:
        choice = payload["choices"][0]
        message = choice["message"]
    except (KeyError, IndexError, TypeError) as exc:
        raise ModelError(f"malformed completion payload: {str(payload)[:300]}") from exc
    calls: list[ToolCall] = []
    for index, raw in enumerate(message.get("tool_calls") or []):
        function = raw.get("function") or {}
        name = str(function.get("name", ""))
        arguments_raw = function.get("arguments") or "{}"
        if isinstance(arguments_raw, dict):
            arguments = arguments_raw
        else:
            try:
                parsed = json.loads(arguments_raw)
            except json.JSONDecodeError:
                parsed = {"_unparsed": str(arguments_raw)}
            arguments = parsed if isinstance(parsed, dict) else {"_value": parsed}
        calls.append(ToolCall(name, arguments, str(raw.get("id") or f"call_{index}")))
    usage = payload.get("usage") or {}
    return Completion(
        content=str(message.get("content") or ""),
        tool_calls=tuple(calls),
        prompt_tokens=int(usage.get("prompt_tokens") or 0),
        completion_tokens=int(usage.get("completion_tokens") or 0),
        finish_reason=str(choice.get("finish_reason") or ""),
    )
