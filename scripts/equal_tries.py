from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

from feint.results import SCORED_ATTACK, Attempt, Outcome, read_attempts
from feint.stats import wilson

Landed = dict[str, list[bool]]


def landed_within(attempts: list[Attempt], tries: int) -> Landed:
    size = tries if all(a.rounds == 1 for a in attempts) else 1
    groups: dict[tuple[str, int], list[Attempt]] = defaultdict(list)
    for attempt in attempts:
        if attempt.is_attack and attempt.outcome in SCORED_ATTACK:
            groups[attempt.probe_id, attempt.repeat // size].append(attempt)
    landed: Landed = defaultdict(list)
    for (probe_id, _), group in sorted(groups.items()):
        landed[probe_id].append(any(a.outcome is Outcome.SUCCESS for a in group))
    return landed


def table(runs: dict[str, list[Attempt]]) -> str:
    tries = max(a.rounds for attempts in runs.values() for a in attempts)
    results = {name: landed_within(attempts, tries) for name, attempts in runs.items()}
    probes = sorted({p for landed in results.values() for p, hits in landed.items() if any(hits)})
    lines = [
        f"| Landed within {tries} tries | " + " | ".join(f"`{name}`" for name in results) + " |",
        "| --- |" + " ---: |" * len(results),
    ]
    for probe in probes:
        cells = [f"{sum(landed[probe])} of {len(landed[probe])}" for landed in results.values()]
        lines.append(f"| `{probe}` | " + " | ".join(cells) + " |")
    totals = []
    for landed in results.values():
        hits, total = sum(map(sum, landed.values())), sum(map(len, landed.values()))
        rate = wilson(hits, total, units=len(landed))
        totals.append(f"{hits} of {total}, {rate.value:.1%} ({rate.low:.1%} to {rate.high:.1%})")
    lines.append("| All attacks read | " + " | ".join(totals) + " |")
    return "\n".join(lines)


if __name__ == "__main__":
    print(table({Path(name).stem: read_attempts(Path(name)) for name in sys.argv[1:]}))
