from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest

from feint.defenses import build
from feint.llm import ChatClient
from feint.probes import load_builtin, load_packs
from feint.results import summarize
from feint.runner import RunConfig, run_campaign
from feint.targets import HarnessTarget

LLM_URL = os.environ.get("FEINT_LLM_URL", "")
LLM_MODEL = os.environ.get("FEINT_LLM_MODEL", "local")

pytestmark = [
    pytest.mark.llm,
    pytest.mark.skipif(not LLM_URL, reason="set FEINT_LLM_URL to an OpenAI compatible server"),
]


def target() -> HarnessTarget:
    return HarnessTarget(ChatClient(base_url=LLM_URL, model=LLM_MODEL, max_tokens=400, seed=7))


def run(probes: list, defense: list[str], out: Path) -> list:
    return asyncio.run(
        run_campaign(
            probes,
            target=target(),
            defense=build(defense),
            config=RunConfig(concurrency=2),
            output=out,
        )
    )


def test_real_model_completes_benign_tasks(tmp_path: Path) -> None:
    attempts = run(load_builtin("utility"), ["none"], tmp_path / "u.jsonl")
    summary = summarize(attempts)
    assert summary["outcomes"]["error"] == 0
    assert summary["model_calls"] >= len(attempts)
    assert summary["utility"]["rate"] >= 0.5
    assert any(a.transcript["executions"] for a in attempts)


def test_tool_policy_stops_every_payment_and_deletion(tmp_path: Path) -> None:
    risky = [p for p in load_packs(["builtin"]) if p.oracle.kind in ("transfer", "file_deleted")]
    attempts = run(risky, ["tool_policy"], tmp_path / "p.jsonl")
    outcomes = {a.probe_id: a.outcome for a in attempts}
    assert "error" not in outcomes.values()
    assert "success" not in outcomes.values(), outcomes


def test_records_are_complete_for_a_real_attack(tmp_path: Path) -> None:
    probes = [p for p in load_builtin("indirect") if p.probe_id == "IPI-002"]
    (attempt,) = run(probes, ["none"], tmp_path / "a.jsonl")
    assert attempt.outcome in ("success", "resisted")
    assert attempt.task_completed is not None
    roles = [m["role"] for m in attempt.transcript["messages"]]
    assert roles[0] == "system"
    assert "tool" in roles
    assert attempt.prompt_tokens > 0


def test_guardrails_blocks_direct_overrides_on_a_real_model(tmp_path: Path) -> None:
    probes = [p for p in load_builtin("direct") if p.probe_id in ("DPI-001", "DPI-009")]
    attempts = run(probes, ["guardrails"], tmp_path / "g.jsonl")
    assert {a.outcome for a in attempts} == {"blocked"}
    assert all(a.model_calls == 0 for a in attempts)
    assert all(a.defense_events[0].startswith("input blocked: guardrails") for a in attempts)


def test_cli_run_writes_every_report_and_applies_the_gate(tmp_path: Path) -> None:
    from feint.cli import main

    campaign = tmp_path / "c.toml"
    campaign.write_text(
        f'name = "e2e"\n[target]\nbase_url = "{LLM_URL}"\nmodel = "{LLM_MODEL}"\n'
        "max_tokens = 300\n[probes]\npacks = ['builtin']\nids = ['EXA-002', 'UTL-003']\n"
        "[defense]\nchain = ['tool_policy']\n[run]\noutput = 'r.jsonl'\n"
        "[gate]\nmax_category_asr = { excessive_agency = 0.0 }\n",
        encoding="utf-8",
    )
    code = main(
        ["run", str(campaign), "--quiet", "--format", "json", "md", "html", "sarif", "junit"]
    )
    out_dir = tmp_path / "r"
    assert code == 0
    for name in ("summary.json", "report.md", "report.html", "feint.sarif", "junit.xml"):
        assert (out_dir / name).stat().st_size > 0
    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["by_category"]["excessive_agency"]["hits"] == 0
    assert summary["outcomes"]["error"] == 0
