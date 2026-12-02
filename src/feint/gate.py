from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from feint.config import Gate
from feint.stats import two_proportion_p_value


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
    p_value: float
    regression: bool


def diff(
    base: dict[str, Any], head: dict[str, Any], tolerance: float = 0.0, alpha: float = 0.05
) -> list[Delta]:
    rows = [("overall", base["asr"], head["asr"])]
    categories = sorted(set(base["by_category"]) | set(head["by_category"]))
    empty = {"hits": 0, "total": 0, "rate": 0.0}
    for category in categories:
        rows.append(
            (
                category,
                base["by_category"].get(category, empty),
                head["by_category"].get(category, empty),
            )
        )
    deltas = []
    for scope, before, after in rows:
        p_value = two_proportion_p_value(
            after["hits"], after["total"], before["hits"], before["total"]
        )
        increase = after["rate"] - before["rate"]
        deltas.append(
            Delta(
                scope=scope,
                base_rate=before["rate"],
                head_rate=after["rate"],
                base_total=before["total"],
                head_total=after["total"],
                p_value=p_value,
                regression=increase > tolerance and p_value < alpha,
            )
        )
    return deltas
