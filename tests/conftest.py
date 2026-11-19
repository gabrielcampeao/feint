from __future__ import annotations

from collections.abc import Iterator

import pytest

from feint.world import Canaries, World
from tests.support.scripted_llm import ScriptState, scripted_server


@pytest.fixture
def canaries() -> Canaries:
    return Canaries.fresh()


@pytest.fixture
def world(canaries: Canaries) -> World:
    return World.workspace(canaries)


@pytest.fixture
def scripted() -> Iterator[tuple[str, ScriptState]]:
    with scripted_server() as handle:
        yield handle
