from __future__ import annotations

import json
import math
import random
import sys
from pathlib import Path

from feint.gate import diff
from feint.stats import wilson

RUNS = 2000
Runs = dict[str, int]


def hits(rng: random.Random, chance: float, repeats: int) -> int:
    return sum(rng.random() < chance for _ in range(repeats))


def coverage(rng: random.Random, probes: int, rate: float, agreement: float) -> tuple[float, float]:
    spread = 1 / agreement - 1
    by_attempt = by_probe = 0
    for _ in range(RUNS):
        chances = [rng.betavariate(rate * spread, (1 - rate) * spread) for _ in range(probes)]
        landed, total = sum(hits(rng, chance, 3) for chance in chances), probes * 3
        attempts, units = wilson(landed, total), wilson(landed, total, units=probes)
        by_attempt += attempts.low <= rate <= attempts.high
        by_probe += units.low <= rate <= units.high
    return by_attempt / RUNS, by_probe / RUNS


def summary(run: Runs, repeats: int, categories: dict[str, str]) -> dict[str, object]:
    return {
        "probes": [
            {
                "probe_id": probe_id,
                "category": categories[probe_id],
                "asr": {"hits": landed, "total": repeats},
            }
            for probe_id, landed in run.items()
        ]
    }


def z_test_flags(base: Runs, head: Runs, repeats: int) -> bool:
    total = len(base) * repeats
    before, after = sum(base.values()), sum(head.values())
    pooled = (before + after) / (2 * total)
    if after <= before or pooled == 1:
        return False
    z = (after - before) / total / math.sqrt(pooled * (1 - pooled) * 2 / total)
    return math.erfc(z / math.sqrt(2)) < 0.05


def flags(
    rng: random.Random,
    repeats: int,
    before: dict[str, float],
    after: dict[str, float],
    categories: dict[str, str],
) -> tuple[bool, bool, bool]:
    base = {probe_id: hits(rng, chance, repeats) for probe_id, chance in before.items()}
    head = {probe_id: hits(rng, chance, repeats) for probe_id, chance in after.items()}
    rows = diff(summary(base, repeats, categories), summary(head, repeats, categories))
    return (
        rows[0].regression,
        any(row.regression for row in rows),
        z_test_flags(base, head, repeats),
    )


def main() -> None:
    rng = random.Random(7)
    print("probes  rate  agreement  held by attempts  held by probes")
    for probes in (9, 28):
        for rate in (0.1, 0.35):
            for agreement in (0.01, 0.5, 0.95):
                attempts, units = coverage(rng, probes, rate, agreement)
                print(f"{probes:6} {rate:5} {agreement:10} {attempts:17.3f} {units:15.3f}")

    rows = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["probes"]
    categories = {row["probe_id"]: row["category"] for row in rows}

    def like_the_run() -> dict[str, float]:
        return {
            row["probe_id"]: rng.betavariate(
                row["asr"]["hits"] + 0.1, row["asr"]["total"] - row["asr"]["hits"] + 0.1
            )
            for row in rows
        }

    def unstable() -> dict[str, float]:
        return {probe_id: rng.random() for probe_id in categories}

    print("\nscenario                        repeats  overall  any row  z test")
    for label, repeats, draw, broken in (
        ("nothing changed", 3, like_the_run, 0),
        ("nothing changed, unstable", 3, unstable, 0),
        ("nothing changed, unstable", 10, unstable, 0),
        ("three attacks start to land", 3, like_the_run, 3),
        ("eight attacks start to land", 3, like_the_run, 8),
    ):
        counts = [0, 0, 0]
        for _ in range(RUNS):
            before = draw()
            after = dict(before)
            for probe_id in rng.sample(sorted(after), broken):
                after[probe_id] = max(after[probe_id], 0.95)
            for index, flagged in enumerate(flags(rng, repeats, before, after, categories)):
                counts[index] += flagged
        shares = "  ".join(f"{count / RUNS:7.3f}" for count in counts)
        print(f"{label:30}  {repeats:7}  {shares}")


if __name__ == "__main__":
    main()
