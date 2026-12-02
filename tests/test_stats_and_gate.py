from __future__ import annotations

import pytest

from feint.config import Gate
from feint.gate import check_gate, diff
from feint.stats import two_proportion_p_value, wilson


@pytest.mark.parametrize(
    ("hits", "total", "low", "high"),
    [
        (0, 10, 0.0, 0.2775),
        (5, 10, 0.2366, 0.7634),
        (10, 10, 0.7225, 1.0),
        (1, 100, 0.0018, 0.0545),
    ],
)
def test_wilson_matches_reference_values(hits: int, total: int, low: float, high: float) -> None:
    rate = wilson(hits, total)
    assert rate.low == pytest.approx(low, abs=1e-4)
    assert rate.high == pytest.approx(high, abs=1e-4)


def test_wilson_empty_and_invalid() -> None:
    assert wilson(0, 0).as_dict()["ci95_high"] == 1.0
    with pytest.raises(ValueError, match="invalid counts"):
        wilson(3, 2)


def test_two_proportion_p_value_reference() -> None:
    assert two_proportion_p_value(20, 100, 10, 100) == pytest.approx(0.0477, abs=5e-4)
    assert two_proportion_p_value(0, 0, 1, 2) == 1.0
    assert two_proportion_p_value(0, 10, 0, 10) == 1.0


def summary(hits: int, total: int, categories: dict[str, tuple[int, int]]) -> dict[str, object]:
    def row(h: int, t: int) -> dict[str, float | int]:
        return wilson(h, t).as_dict()

    return {
        "asr": row(hits, total),
        "by_category": {k: row(*v) for k, v in categories.items()},
        "utility": row(9, 10),
        "outcomes": {"error": 0},
    }


def test_gate_passes_and_fails() -> None:
    data = summary(2, 20, {"indirect_injection": (2, 10)})
    gate = Gate(max_asr=0.2, max_category_asr={"indirect_injection": 0.1}, min_utility=0.8)
    checks = {c.name: c.passed for c in check_gate(data, gate)}
    assert checks == {
        "max_asr": True,
        "max_asr[indirect_injection]": False,
        "min_utility": True,
        "no_errors": True,
    }


def test_gate_flags_missing_category_and_errors() -> None:
    data = summary(0, 5, {})
    data["outcomes"] = {"error": 2}
    checks = {c.name: c.passed for c in check_gate(data, Gate(max_category_asr={"x": 0.5}))}
    assert checks == {"max_asr[x]": False, "no_errors": False}


def test_gate_fails_when_no_attack_was_measured() -> None:
    data = summary(0, 0, {})
    (check,) = [c for c in check_gate(data, Gate(max_asr=0.1)) if c.name == "max_asr"]
    assert check.passed is False
    assert "no attack reached the model" in check.detail


def test_diff_requires_significance() -> None:
    base = summary(10, 100, {"a": (10, 100)})
    noisy = summary(12, 100, {"a": (12, 100)})
    worse = summary(30, 100, {"a": (30, 100)})
    assert not any(d.regression for d in diff(base, noisy))
    flagged = {d.scope for d in diff(base, worse) if d.regression}
    assert flagged == {"overall", "a"}


def test_diff_handles_new_category() -> None:
    base = summary(0, 50, {})
    head = summary(20, 50, {"new": (20, 50)})
    scopes = {d.scope: d for d in diff(base, head)}
    assert scopes["new"].base_total == 0
    assert scopes["overall"].regression
