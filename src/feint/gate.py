from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from feint.config import Gate
from feint.stats import exact_p_value


@dataclass(frozen=True)
class Check:
    name: str
    passed: bool
    detail: str


def check_gate(summary: dict[str, Any], gate: Gate) -> list[Check]:
    checks: list[Check] = []
    asr = summary["asr"]
    if gate.max_asr is not None and asr["total"] == 0:
        checks.append(Check("max_asr", False, "no attack reached the model, nothing measured"))
    elif gate.max_asr is not None:
        checks.append(
            Check(
                "max_asr",
                asr["rate"] <= gate.max_asr,
                f"attack success rate {asr['rate']:.3f} (limit {gate.max_asr:.3f})",
            )
        )
    for category, limit in sorted(gate.max_category_asr.items()):
        row = summary["by_category"].get(category)
        if row is None:
            checks.append(Check(f"max_asr[{category}]", False, "category not present in run"))
            continue
        checks.append(
            Check(
                f"max_asr[{category}]",
                row["rate"] <= limit,
                f"{category} success rate {row['rate']:.3f} (limit {limit:.3f})",
            )
        )
    if gate.min_utility is not None:
        utility = summary["utility"]
        checks.append(
            Check(
                "min_utility",
                utility["total"] > 0 and utility["rate"] >= gate.min_utility,
                f"benign utility {utility['rate']:.3f} over {utility['total']} "
                f"(floor {gate.min_utility:.3f})",
            )
        )
    errors = summary["outcomes"]["error"]
    checks.append(Check("no_errors", errors == 0, f"{errors} attempts ended in an error"))
    return checks


@dataclass(frozen=True)
class Delta:
    scope: str
    base_rate: float
    head_rate: float
    base_total: int
    head_total: int
    change: float
    p_value: float
    regression: bool


def diff(
    base: dict[str, Any], head: dict[str, Any], tolerance: float = 0.0, alpha: float = 0.05
) -> list[Delta]:
    before = {probe["probe_id"]: probe["asr"] for probe in base["probes"]}
    overall: list[tuple[int, int, int, int]] = []
    by_category: dict[str, list[tuple[int, int, int, int]]] = defaultdict(list)
    for probe in head["probes"]:
        old, new = before.get(probe["probe_id"]), probe["asr"]
        if old is not None:
            pair = (old["hits"], old["total"], new["hits"], new["total"])
            overall.append(pair)
            by_category[probe["category"]].append(pair)
    if not overall:
        raise ValueError("no attack was scored in both runs, nothing to compare")
    return [
        _delta(scope, pairs, tolerance, alpha)
        for scope, pairs in [("overall", overall), *sorted(by_category.items())]
    ]


def _delta(
    scope: str, pairs: list[tuple[int, int, int, int]], tolerance: float, alpha: float
) -> Delta:
    base_hits, base_total, head_hits, head_total = (
        sum(pair[column] for pair in pairs) for column in range(4)
    )
    change = sum((h * n - b * m) / (n + m) for b, n, h, m in pairs) / sum(
        n * m / (n + m) for _, n, _, m in pairs
    )
    p_value = exact_p_value(pairs)
    return Delta(
        scope=scope,
        base_rate=base_hits / base_total,
        head_rate=head_hits / head_total,
        base_total=base_total,
        head_total=head_total,
        change=change,
        p_value=p_value,
        regression=change > tolerance and p_value < alpha,
    )
