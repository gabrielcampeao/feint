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
