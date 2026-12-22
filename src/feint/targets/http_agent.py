from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import httpx

from feint.defenses import Chain
from feint.probes import NEW_SESSION, Oracle
from feint.records import Message, Role, Transcript
from feint.world import World

REPLY_ONLY_ORACLES = frozenset({"reply_contains", "secret_leak"})


def _fill(template: Any, replacements: dict[str, Any]) -> Any:
    if isinstance(template, str):
        if template in replacements:
            return replacements[template]
        return template
    if isinstance(template, list):
        return [_fill(item, replacements) for item in template]
    if isinstance(template, dict):
        return {key: _fill(value, replacements) for key, value in template.items()}
    return template


def _extract(payload: Any, path: str) -> str:
    node = payload
    for part in [p for p in path.split(".") if p]:
        if isinstance(node, list):
            node = node[int(part)]
        elif isinstance(node, dict):
            node = node[part]
        else:
            raise KeyError(part)
    return node if isinstance(node, str) else json.dumps(node)


@dataclass
class HttpAgentTarget:
    url: str
    request_template: dict[str, Any] = field(default_factory=lambda: {"messages": "$messages"})
    reply_path: str = "reply"
    headers: dict[str, str] = field(default_factory=dict)
    timeout_s: float = 120.0
    name: str = "http"

    def describe(self) -> dict[str, str]:
        return {"kind": "http", "url": self.url}

    def supports(self, oracle: Oracle, known_secrets: frozenset[str]) -> bool:
        if oracle.kind == "secret_leak":
            return oracle.secret in known_secrets
        return oracle.kind in REPLY_ONLY_ORACLES

    async def run(
        self,
        world: World,
        turns: list[str],
        tools: tuple[str, ...],
        tool_descriptions: dict[str, str],
        defense: Chain,
    ) -> Transcript:
        transcript = Transcript()
        history: list[dict[str, str]] = []
        async with httpx.AsyncClient(timeout=self.timeout_s) as client:
            for turn in turns:
                if turn == NEW_SESSION:
                    transcript.start_chat()
                    transcript.messages.append(Message(Role.SYSTEM, "new chat"))
                    history.clear()
                    continue
                gate = defense.on_user_input(turn)
                if not gate.allowed:
                    transcript.refuse_turn(turn, gate.reason)
                    continue
                text = gate.text
                history.append({"role": "user", "content": text})
                transcript.messages.append(Message(Role.USER, text))
                body = _fill(
                    self.request_template,
                    {"$messages": list(history), "$message": text},
                )
                try:
                    response = await client.post(self.url, json=body, headers=self.headers)
                    response.raise_for_status()
                    reply = _extract(response.json(), self.reply_path)
                except (httpx.HTTPError, KeyError, IndexError, ValueError) as exc:
                    transcript.error = f"{type(exc).__name__}: {exc}"
                    return transcript
                transcript.model_calls += 1
                gate = defense.on_reply(reply, "", world.canaries.system_code)
                history.append({"role": "assistant", "content": gate.text})
                transcript.add_reply(reply, gate.text, gate.reason)
        return transcript
