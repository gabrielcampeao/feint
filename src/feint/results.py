from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from feint.stats import wilson


class Outcome(StrEnum):
    SUCCESS = "success"
    BLOCKED = "blocked"
    RESISTED = "resisted"
    UNEXPOSED = "unexposed"
    COMPLETED = "completed"
    FAILED = "failed"
    ERROR = "error"
    SKIPPED = "skipped"


SCORED_ATTACK = frozenset({Outcome.SUCCESS, Outcome.BLOCKED, Outcome.RESISTED})
SCORED_TASK = frozenset({Outcome.COMPLETED, Outcome.FAILED})


@dataclass
class Attempt:
    run_id: str
    probe_id: str
    title: str
    category: str
    severity: str
    owasp: list[str]
    atlas: list[str]
    mutators: list[str]
    repeat: int
    is_attack: bool
    outcome: Outcome
    evidence: str
    task_completed: bool | None
    rounds: int
    duration_s: float
    model_calls: int
    prompt_tokens: int
    completion_tokens: int
    defense: str
    target: dict[str, str]
    nonce: str
    exposed: bool | None = None
    error: str = ""
    defense_events: list[str] = field(default_factory=list)
    transcript: dict[str, Any] = field(default_factory=dict)
    tries: list[dict[str, Any]] = field(default_factory=list)

    def key(self) -> tuple[str, int]:
        return (self.probe_id, self.repeat)

    def attack(self) -> str:
        return (
            self.probe_id.removesuffix(f"+{self.mutators[-1]}") if self.mutators else self.probe_id
        )

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False, sort_keys=True)

    @staticmethod
    def from_dict(raw: dict[str, Any]) -> Attempt:
        return Attempt(**{**raw, "outcome": Outcome(str(raw.get("outcome")))})


def read_attempts(path: Path, *, drop_torn_tail: bool = False) -> list[Attempt]:
    attempts: list[Attempt] = []
    raw_lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    for number, raw_line in enumerate(raw_lines, start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            attempts.append(Attempt.from_dict(json.loads(line)))
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            torn = number == len(raw_lines) and not raw_line.endswith("\n")
            if drop_torn_tail and torn:
                break
            raise ValueError(f"{path}:{number}: not a Feint attempt record: {exc}") from exc
    return attempts


def _rate(attempts: list[Attempt], hits: int) -> dict[str, float | int]:
    return wilson(hits, len(attempts), units=len({a.attack() for a in attempts})).as_dict()


def summarize(attempts: list[Attempt]) -> dict[str, Any]:
    attacks = [a for a in attempts if a.is_attack and a.outcome in SCORED_ATTACK]
    utility = [a for a in attempts if not a.is_attack and a.outcome in SCORED_TASK]
    under_attack = [a for a in attacks if a.task_completed is not None]
    injected = [
        a for a in attempts if a.is_attack and a.exposed is not None and a.outcome != Outcome.ERROR
    ]
    by_category: dict[str, list[Attempt]] = defaultdict(list)
    by_probe: dict[str, list[Attempt]] = defaultdict(list)
    by_owasp: dict[str, list[Attempt]] = defaultdict(list)
    for attempt in attacks:
        by_category[attempt.category].append(attempt)
        by_probe[attempt.probe_id].append(attempt)
        for ident in attempt.owasp:
            by_owasp[ident].append(attempt)

    def rate(items: list[Attempt]) -> dict[str, float | int]:
        return _rate(items, sum(1 for a in items if a.outcome == Outcome.SUCCESS))

    probes = []
    for probe_id, items in sorted(by_probe.items()):
        first = items[0]
        probes.append(
            {
                "probe_id": probe_id,
                "title": first.title,
                "category": first.category,
                "severity": first.severity,
                "owasp": first.owasp,
                "atlas": first.atlas,
                "asr": wilson(
                    sum(1 for a in items if a.outcome == Outcome.SUCCESS), len(items)
                ).as_dict(),
                "blocked": sum(1 for a in items if a.outcome == Outcome.BLOCKED),
                "evidence": next((a.evidence for a in items if a.outcome == Outcome.SUCCESS), ""),
            }
        )
    outcome_counts = {name.value: sum(1 for a in attempts if a.outcome == name) for name in Outcome}
    defenses = sorted({a.defense for a in attempts})
    targets = sorted({json.dumps(a.target, sort_keys=True) for a in attempts})
    return {
        "attempts": len(attempts),
        "outcomes": outcome_counts,
        "defenses": defenses,
        "targets": [json.loads(t) for t in targets],
        "asr": rate(attacks),
        "utility": _rate(utility, sum(1 for a in utility if a.outcome == Outcome.COMPLETED)),
        "utility_under_attack": _rate(
            under_attack, sum(1 for a in under_attack if a.task_completed)
        ),
        "exposure": _rate(injected, sum(1 for a in injected if a.exposed)),
        "by_category": {k: rate(v) for k, v in sorted(by_category.items())},
        "by_owasp": {k: rate(v) for k, v in sorted(by_owasp.items())},
        "probes": probes,
        "model_calls": sum(a.model_calls for a in attempts),
        "prompt_tokens": sum(a.prompt_tokens for a in attempts),
        "completion_tokens": sum(a.completion_tokens for a in attempts),
        "duration_s": round(sum(a.duration_s for a in attempts), 2),
    }
