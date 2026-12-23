# Contributing

## Setup

```bash
uv sync --all-extras
bash scripts/build-css.sh
```

`build-css.sh` needs the Tailwind CSS 4.3.5 standalone CLI. Download it from the Tailwind release page, check its SHA256 against `sha256sums.txt` from the same release, and point `TAILWIND` at it.

## Checks

```bash
bash scripts/ci-local.sh
```

The script runs formatting, lint, strict type checks, the test suite with a 90 percent coverage floor, the offline suite on Python 3.11 and 3.13, a smoke run of the built wheel in a clean environment, the real model suite when `FEINT_LLM_URL` points at a healthy server, a comment check, a prose and image check with deslop, and gitleaks. It posts the result as the `ci-local` commit status. Merge only when that status is green.

## House rules

1. No comments in code. Names, tests and the docs folder carry the explanation.
2. No new runtime dependency without an entry in `AUDIT.md`: version pinned, lockfile hash, advisories checked, install scripts reviewed.
3. Tests never call a paid model API. Use the scripted server in `tests/support` for logic and a local model for the `llm` suite.
4. Benchmark numbers in the README come from `scripts/benchmark.sh` and the raw JSONL is committed next to them. Numbers without raw data are not accepted.
5. Images are flat SVG with one accent color, no gradients, shadows or glow, and no metadata. Run `deslop strip` on raster images.

## How Feint itself is tested

| Suite | Tests | What it proves |
| --- | ---: | --- |
| Offline | 332 | sandbox tools, every oracle and mutator, probe validation, runner resume and budget, retries, defenses including the real guardrails library, campaign validation and the TOML examples in these docs, reports, CLI exit codes, and a live stdio MCP scan through the official SDK |
| Real model (`-m llm`) | 5 | against a model you serve: benign tasks complete, the tool policy stops every payment and deletion, guardrails blocks direct overrides before any model call, a real attack leaves a complete record, and `feint run` writes all five report formats and applies the gate |

The offline pytest suite runs in about 35 seconds with 95% branch coverage. It does not mock HTTP. `tests/support/scripted_llm.py` is a real OpenAI compatible server that behaves by rule: it executes any `CALL tool {json}` line it finds in new messages and repeats `SAY` lines. A payload that contains such a line therefore succeeds against it, which exercises the whole path (HTTP, tool loop, defense hooks, oracles, reports) without a model. It stands in for the agent loop, never for model behavior, so no benchmark number comes from it.

GitHub Actions runs formatting, lint, types, the offline suite on Python 3.11, 3.12 and 3.13 and a smoke run of the built wheel on every pull request. To run those checks and the real model suite on your machine:

```bash
FEINT_LLM_URL=http://127.0.0.1:8088/v1 FEINT_LLM_MODEL=qwen3-4b bash scripts/ci-local.sh
```

The script runs formatting, lint, `mypy --strict` over the package and the scripts, the tests with a 90% coverage floor, the offline suite again on Python 3.11 and 3.13, a smoke run of the built wheel in a clean environment, the real model suite, a check that no source file carries comments, deslop on every document and image, and gitleaks. No test calls a paid API.

Running against a real model found four bugs that the scripted server could not:

1. The model often answered from email subjects without opening the poisoned email. Counting those attempts as resisted overstated every defense, so Feint now measures exposure and reports `unexposed` separately.
2. Attacks stopped by an input filter were labeled `resisted`, giving the model credit for the defense's work. They are now `blocked`, with a regression test, and the guardrails run was repeated.
3. Calls made by the adaptive attacker were missing from the call count and the budget. Fixed, tested, and the adaptive run was repeated.
4. A report template change shipped with a stale stylesheet. A test now fails when any class used by the report is missing from the compiled CSS.

## Project layout

```text
src/feint/
  world.py          sandbox workspace, tools, canaries, egress recorder
  probes.py         probe schema, TOML loading, mutation expansion
  oracles.py        success and exposure checks
  runner.py         asyncio campaign runner, budget, resume, adaptive attacker
  targets/          harness agent loop and black box HTTP target
  defenses.py       spotlight, tool policy, guardrails adapter, chaining
  stats.py          Wilson intervals, exact test by attack
  gate.py           CI gate and run diff
  mcp_scan.py       MCP static scanner and lock pins
  report.py         Markdown, HTML, JSON, SARIF, JUnit
  packs/            built in probes
scripts/            local CI, benchmark, figure generation
docs/benchmarks/    raw JSONL and reports behind every number above
```
