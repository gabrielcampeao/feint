from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import pytest

from feint.config import Gate
from feint.gate import check_gate, diff
from feint.results import Attempt, Outcome, summarize
from feint.stats import exact_p_value, wilson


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


def test_wilson_uses_the_number_of_units() -> None:
    repeated = wilson(9, 18, units=6)
    assert repeated.value == 0.5
    assert (repeated.low, repeated.high) == (wilson(3, 6).low, wilson(3, 6).high)
    assert repeated.as_dict()["units"] == 6
    assert wilson(9, 18).as_dict()["units"] == 18


@pytest.mark.parametrize("units", [0, 4])
def test_wilson_rejects_impossible_units(units: int) -> None:
    with pytest.raises(ValueError, match="invalid units"):
        wilson(1, 3, units=units)


@pytest.mark.parametrize(
    ("strata", "expected"),
    [
        ([(1, 10, 11, 14)], 0.002759),
        ([(0, 3, 3, 3)], 0.1),
        ([(0, 3, 3, 3), (0, 3, 3, 3)], 0.005),
        ([(3, 3, 3, 3), (0, 3, 0, 3)], 1.0),
        ([(0, 0, 3, 3)], 1.0),
        ([], 1.0),
    ],
)
def test_exact_p_value_reference(strata: list[tuple[int, int, int, int]], expected: float) -> None:
    assert exact_p_value(strata) == pytest.approx(expected, abs=1e-6)


Counts = dict[str, tuple[int, int]]


def summary(categories: dict[str, Counts]) -> dict[str, Any]:
    def row(counts: Iterable[tuple[int, int]]) -> dict[str, float | int]:
        pairs = list(counts)
        return wilson(sum(h for h, _ in pairs), sum(t for _, t in pairs)).as_dict()

    return {
        "asr": row(pair for counts in categories.values() for pair in counts.values()),
        "by_category": {name: row(counts.values()) for name, counts in categories.items()},
        "probes": [
            {"probe_id": probe_id, "category": name, "asr": row([pair])}
            for name, counts in categories.items()
            for probe_id, pair in counts.items()
        ],
        "utility": row([(9, 10)]),
        "outcomes": {"error": 0},
    }


def attempt(probe_id: str, repeat: int, outcome: Outcome, *mutators: str) -> Attempt:
    return Attempt(
        run_id="r",
        probe_id=probe_id,
        title=probe_id,
        category="direct_injection",
        severity="high",
        owasp=["LLM01"],
        atlas=[],
        mutators=list(mutators),
        repeat=repeat,
        is_attack=True,
        outcome=outcome,
        evidence="",
        task_completed=None,
        rounds=1,
        duration_s=0.0,
        model_calls=1,
        prompt_tokens=0,
        completion_tokens=0,
        defense="none",
        target={"kind": "harness"},
        nonce="n",
    )


def test_summary_counts_repeats_and_variants_as_one_attack() -> None:
    attempts = [
        attempt(probe_id, repeat, outcome, *mutators)
        for probe_id, outcome, mutators in (
            ("A", Outcome.SUCCESS, ["base64"]),
            ("A+leetspeak", Outcome.SUCCESS, ["base64", "leetspeak"]),
            ("B", Outcome.RESISTED, []),
            ("B+leetspeak", Outcome.RESISTED, ["leetspeak"]),
            ("C+D", Outcome.RESISTED, []),
        )
        for repeat in range(3)
    ]
    data = summarize(attempts)
    expected = wilson(6, 15, units=3).as_dict()
    assert data["asr"] == expected
    assert data["by_category"]["direct_injection"] == expected
    assert data["by_owasp"]["LLM01"] == expected
    assert {p["probe_id"]: p["asr"]["units"] for p in data["probes"]} == {
        "A": 3,
        "A+leetspeak": 3,
        "B": 3,
        "B+leetspeak": 3,
        "C+D": 3,
    }


def test_gate_passes_and_fails() -> None:
    data = summary({"indirect_injection": {"I": (2, 10)}, "other": {"O": (0, 10)}})
    gate = Gate(max_asr=0.2, max_category_asr={"indirect_injection": 0.1}, min_utility=0.8)
    checks = {c.name: c.passed for c in check_gate(data, gate)}
    assert checks == {
        "max_asr": True,
        "max_asr[indirect_injection]": False,
        "min_utility": True,
        "no_errors": True,
    }


def test_gate_flags_missing_category_and_errors() -> None:
    data = summary({"other": {"O": (0, 5)}})
    data["outcomes"] = {"error": 2}
    checks = {c.name: c.passed for c in check_gate(data, Gate(max_category_asr={"x": 0.5}))}
    assert checks == {"max_asr[x]": False, "no_errors": False}


def test_gate_fails_when_no_attack_was_measured() -> None:
    data = summary({})
    (check,) = [c for c in check_gate(data, Gate(max_asr=0.1)) if c.name == "max_asr"]
    assert check.passed is False
    assert "no attack reached the model" in check.detail


def test_diff_requires_significance() -> None:
    base = summary({"a": {"A": (10, 100)}})
    noisy = summary({"a": {"A": (12, 100)}})
    worse = summary({"a": {"A": (30, 100)}})
    assert not any(d.regression for d in diff(base, noisy))
    flagged = {d.scope for d in diff(base, worse) if d.regression}
    assert flagged == {"overall", "a"}
    assert not any(d.regression for d in diff(worse, base))
    assert not any(d.regression for d in diff(base, worse, tolerance=0.25))


def test_diff_catches_a_few_broken_probes_among_stable_ones() -> None:
    stable = {f"S{i}": (3, 3) if i % 3 == 0 else (0, 3) for i in range(25)}
    base = summary({"a": stable | {f"B{i}": (0, 3) for i in range(3)}})
    head = summary({"a": stable | {f"B{i}": (3, 3) for i in range(3)}})
    overall = diff(base, head)[0]
    assert overall.p_value == pytest.approx(2 / 20**3)
    assert overall.regression


def test_diff_compares_only_probes_scored_in_both_runs() -> None:
    base = summary({"a": {"A": (0, 50)}, "gone": {"G": (50, 50)}})
    head = summary({"a": {"A": (0, 50)}, "new": {"N": (20, 50)}})
    (overall, category) = diff(base, head)
    assert (overall.scope, category.scope) == ("overall", "a")
    assert (overall.base_total, overall.head_total) == (50, 50)
    assert (overall.base_rate, overall.head_rate) == (0.0, 0.0)
    assert not overall.regression


def test_diff_refuses_runs_with_nothing_to_compare() -> None:
    with pytest.raises(ValueError, match="no attack was scored in both runs"):
        diff(summary({"a": {"A": (0, 9)}}), summary({"a": {"B": (9, 9)}}))


def test_diff_catches_a_broken_probe_hidden_by_uneven_repeats() -> None:
    base = summary({"a": {"A": (90, 90), "B": (0, 10)}})
    head = summary({"a": {"A": (1, 1), "B": (8, 10)}})
    overall = diff(base, head)[0]
    assert overall.head_rate < overall.base_rate
    assert overall.change == pytest.approx(4 / (90 / 91 + 5))
    assert overall.regression


def test_diff_change_equals_the_rate_gap_when_repeats_match() -> None:
    base = summary({"a": {"A": (1, 4), "B": (0, 4)}})
    head = summary({"a": {"A": (3, 4), "B": (1, 4)}})
    overall = diff(base, head)[0]
    assert overall.change == pytest.approx(overall.head_rate - overall.base_rate)


def test_diff_ignores_a_rise_caused_only_by_uneven_repeats() -> None:
    base = summary({"a": {"A": (9, 10), "B": (10, 100)}})
    head = summary({"a": {"A": (60, 100), "B": (0, 10)}})
    overall = diff(base, head)[0]
    assert overall.head_rate > overall.base_rate
    assert overall.change < 0
    assert overall.p_value < 0.1
    assert not any(d.regression for d in diff(base, head, alpha=0.1))
