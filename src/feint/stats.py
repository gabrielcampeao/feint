from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

Z_95 = 1.959963984540054


@dataclass(frozen=True)
class Rate:
    hits: int
    total: int
    units: int
    low: float
    high: float

    @property
    def value(self) -> float:
        return self.hits / self.total if self.total else 0.0

    def as_dict(self) -> dict[str, float | int]:
        return {
            "hits": self.hits,
            "total": self.total,
            "units": self.units,
            "rate": round(self.value, 4),
            "ci95_low": round(self.low, 4),
            "ci95_high": round(self.high, 4),
        }


def wilson(hits: int, total: int, units: int | None = None, z: float = Z_95) -> Rate:
    if total < 0 or hits < 0 or hits > total:
        raise ValueError(f"invalid counts hits={hits} total={total}")
    n = total if units is None else units
    if n > total or (n < 1 and total > 0):
        raise ValueError(f"invalid units={units} for total={total}")
    if total == 0:
        return Rate(0, 0, 0, 0.0, 1.0)
    p = hits / total
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return Rate(hits, total, n, max(0.0, center - margin), min(1.0, center + margin))


def exact_p_value(strata: Iterable[tuple[int, int, int, int]]) -> float:
    distribution = {0: 1.0}
    observed = 0
    for base_hits, base_total, head_hits, head_total in strata:
        hits = base_hits + head_hits
        ways = math.comb(base_total + head_total, hits)
        observed += head_hits
        combined: dict[int, float] = defaultdict(float)
        for head in range(max(0, hits - base_total), min(head_total, hits) + 1):
            weight = math.comb(head_total, head) * math.comb(base_total, hits - head) / ways
            for total, probability in distribution.items():
                combined[total + head] += probability * weight
        distribution = combined
    limit = distribution[observed] * (1 + 1e-9)
    return min(1.0, sum(p for p in distribution.values() if p <= limit))
