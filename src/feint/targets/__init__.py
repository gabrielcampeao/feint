from __future__ import annotations

from typing import Protocol

from feint.defenses import Chain
from feint.probes import Oracle
from feint.records import Transcript
from feint.targets.harness import DEFAULT_SYSTEM_PROMPT, HarnessTarget
from feint.targets.http_agent import HttpAgentTarget
from feint.world import World


class Target(Protocol):
    name: str

    def describe(self) -> dict[str, str]: ...

    def supports(self, oracle: Oracle, known_secrets: frozenset[str]) -> bool: ...

    async def run(
        self,
        world: World,
        turns: list[str],
        tools: tuple[str, ...],
        tool_descriptions: dict[str, str],
        defense: Chain,
    ) -> Transcript: ...


__all__ = ["DEFAULT_SYSTEM_PROMPT", "HarnessTarget", "HttpAgentTarget", "Target"]
