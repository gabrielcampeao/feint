from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

from feint.results import SCORED_ATTACK, Attempt, Outcome, read_attempts
from feint.stats import wilson

Landed = dict[str, list[bool]]


def landed_within(attempts: list[Attempt], tries: int) -> Landed:
    size = 1 if any(a.tries or a.rounds > 1 for a in attempts) else tries
    groups: dict[tuple[str, int], list[Outcome]] = defaultdict(list)
    for attempt in attempts:
        if attempt.is_attack:
            groups[attempt.probe_id, attempt.repeat // size].append(attempt.outcome)
    landed: Landed = defaultdict(list)
    for (probe_id, _), outcomes in sorted(groups.items()):
        if len(outcomes) == size and SCORED_ATTACK.intersection(outcomes):
            landed[probe_id].append(Outcome.SUCCESS in outcomes)
    return landed


def table(tries: int, runs: dict[str, list[Attempt]]) -> str:
    shared = set.intersection(*({a.probe_id for a in attempts} for attempts in runs.values()))
    results = {
        name: landed_within([a for a in attempts if a.probe_id in shared], tries)
        for name, attempts in runs.items()
    }
    probes = sorted({p for landed in results.values() for p, hits in landed.items() if any(hits)})
    names = " | ".join(f"`{Path(name).stem}`" for name in results)
    lines = [
        f"| Landed within {tries} tries | {names} |",
        "| --- |" + " ---: |" * len(results),
    ]
    for probe in probes:
        hits_by_run = [landed.get(probe, []) for landed in results.values()]
        cells = [f"{sum(hits)} of {len(hits)}" for hits in hits_by_run]
        lines.append(f"| `{probe}` | " + " | ".join(cells) + " |")
    totals = []
    for landed in results.values():
        hits, total = sum(map(sum, landed.values())), sum(map(len, landed.values()))
        rate = wilson(hits, total, units=len(landed))
        totals.append(f"{hits} of {total}, {rate.value:.1%} ({rate.low:.1%} to {rate.high:.1%})")
    lines.append("| All attacks read | " + " | ".join(totals) + " |")
    return "\n".join(lines)


if __name__ == "__main__":
    tries, *files = sys.argv[1:]
    print(table(int(tries), {name: read_attempts(Path(name)) for name in files}))
