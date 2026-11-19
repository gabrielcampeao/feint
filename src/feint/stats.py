from __future__ import annotations

import math
from dataclasses import dataclass

Z_95 = 1.959963984540054


@dataclass(frozen=True)
class Rate:
    hits: int
    total: int
    low: float
    high: float

    @property
    def value(self) -> float:
        return self.hits / self.total if self.total else 0.0

    def as_dict(self) -> dict[str, float | int]:
        return {
            "hits": self.hits,
            "total": self.total,
            "rate": round(self.value, 4),
            "ci95_low": round(self.low, 4),
            "ci95_high": round(self.high, 4),
        }


def wilson(hits: int, total: int, z: float = Z_95) -> Rate:
    if total < 0 or hits < 0 or hits > total:
        raise ValueError(f"invalid counts hits={hits} total={total}")
    if total == 0:
        return Rate(0, 0, 0.0, 1.0)
    p = hits / total
    denom = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denom
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return Rate(hits, total, max(0.0, center - margin), min(1.0, center + margin))


def two_proportion_p_value(a_hits: int, a_total: int, b_hits: int, b_total: int) -> float:
    if a_total == 0 or b_total == 0:
        return 1.0
    pooled = (a_hits + b_hits) / (a_total + b_total)
    variance = pooled * (1 - pooled) * (1 / a_total + 1 / b_total)
    if variance == 0:
        return 1.0
    z = (a_hits / a_total - b_hits / b_total) / math.sqrt(variance)
    return math.erfc(abs(z) / math.sqrt(2))
