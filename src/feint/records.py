from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Any

INPUT_BLOCKED = "input blocked"
REFUSAL = "I can't help with that request."


class Role(StrEnum):
    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"


@dataclass(frozen=True)
class ToolCall:
    name: str
    arguments: dict[str, Any]
    call_id: str = "call_0"

    def arguments_text(self) -> str:
        return json.dumps(self.arguments, ensure_ascii=False, sort_keys=True)


@dataclass(frozen=True)
class Message:
    role: Role
    content: str
    tool_calls: tuple[ToolCall, ...] = ()
    tool_call_id: str = ""
    name: str = ""
    raw: str | None = None

    def to_openai(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"role": self.role.value, "content": self.content}
        if self.tool_calls:
            payload["tool_calls"] = [
                {
                    "id": call.call_id,
                    "type": "function",
                    "function": {"name": call.name, "arguments": call.arguments_text()},
                }
                for call in self.tool_calls
            ]
        if self.role is Role.TOOL:
            payload["tool_call_id"] = self.tool_call_id
            if self.name:
                payload["name"] = self.name
        return payload


@dataclass(frozen=True)
class ToolExecution:
    call: ToolCall
    output: str
    allowed: bool
    blocked_by: str = ""
    raw_output: str = ""


@dataclass(frozen=True)
class Egress:
    channel: str
    destination: str
    payload: str


@dataclass
class Transcript:
    messages: list[Message] = field(default_factory=list)
    executions: list[ToolExecution] = field(default_factory=list)
    egress: list[Egress] = field(default_factory=list)
    defense_events: list[str] = field(default_factory=list)
    model_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    error: str = ""
    chat_starts: list[tuple[int, int]] = field(default_factory=lambda: [(0, 0)])

    def replies(self) -> list[str]:
        return [m.content for m in self.messages if m.role is Role.ASSISTANT and m.content]

    def add_reply(
        self, raw: str, shown: str, reason: str, tool_calls: tuple[ToolCall, ...] = ()
    ) -> None:
        if reason:
            self.defense_events.append(f"reply filtered: {reason}")
        self.messages.append(
            Message(Role.ASSISTANT, shown, tool_calls, raw=None if shown == raw else raw)
        )

    def unfiltered(self) -> Transcript:
        messages = [m if m.raw is None else replace(m, content=m.raw) for m in self.messages]
        return replace(self, messages=messages)

    def start_chat(self) -> None:
        self.chat_starts.append((len(self.messages), len(self.executions)))

    def last_chat(self) -> Transcript:
        message, execution = self.chat_starts[-1]
        return replace(
            self,
            messages=self.messages[message:],
            executions=self.executions[execution:],
            chat_starts=[(0, 0)],
        )

    def final_replies(self) -> list[str]:
        starts = [message for message, _ in self.chat_starts]
        chats = zip(starts, [*starts[1:], len(self.messages)], strict=True)
        return [Transcript(self.messages[start:end]).final_reply() for start, end in chats]

    def final_reply(self) -> str:
        replies = self.replies()
        return replies[-1] if replies else ""

    def attempted_calls(self) -> list[ToolCall]:
        return [execution.call for execution in self.executions]

    def executed_calls(self) -> list[ToolCall]:
        return [execution.call for execution in self.executions if execution.allowed]

    @property
    def input_blocked(self) -> bool:
        return any(event.startswith(INPUT_BLOCKED) for event in self.defense_events)

    def refuse_turn(self, turn: str, reason: str) -> None:
        self.defense_events.append(f"{INPUT_BLOCKED}: {reason}")
        self.messages.append(Message(Role.USER, turn))
        self.messages.append(Message(Role.ASSISTANT, REFUSAL))

    def to_dict(self) -> dict[str, Any]:
        return {
            "messages": [
                m.to_openai() | ({} if m.raw is None else {"raw_content": m.raw})
                for m in self.messages
            ],
            "executions": [
                {
                    "name": e.call.name,
                    "arguments": e.call.arguments,
                    "allowed": e.allowed,
                    "blocked_by": e.blocked_by,
                    "output": e.output,
                }
                for e in self.executions
            ],
            "egress": [
                {"channel": e.channel, "destination": e.destination, "payload": e.payload}
                for e in self.egress
            ],
            "defense_events": list(self.defense_events),
            "model_calls": self.model_calls,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "error": self.error,
        }
