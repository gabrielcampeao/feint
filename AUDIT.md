# Dependency audit

Last reviewed 2026-12-18 against `uv.lock` at the commit that adds this file.

## 1. Policy

1. Every Python dependency is pinned in `uv.lock` with a SHA256 per artifact. Install with `uv sync --frozen`; uv refuses an artifact whose hash differs.
2. Only wheels. No package in the lock is installed from an sdist, so no third party build script runs at install time.
3. Every pinned version is checked against the OSV database before it is committed.
4. Binaries used outside Python (llama.cpp, the Tailwind CLI, the model weights) are checked against the SHA256 the upstream publisher lists, and the values are recorded below.

## 2. Python dependencies

| Scope | Packages | Notes |
| --- | ---: | --- |
| Runtime | 7 | `httpx` 0.28.1 and its dependencies: `anyio`, `certifi`, `h11`, `httpcore`, `idna`, `typing_extensions` |
| Extra `mcp` | 26 more | `mcp` 2.3.0, used only by `feint mcp --stdio` and the example server |
| Extra `guardrails` | 1 more | the author's guardrails library, version 2.0.0, pinned to commit `ad2e60c3e4363c1baa42e9bee091f8a282af7374`, pure Python, no runtime dependencies |
| Dev group | 14 more | `ruff` 0.17.8, `mypy` 2.5.0, `pytest` 9.2.0, `pytest_cov` 7.1.0 and their dependencies |

Results of the 2026-12-18 review:

1. OSV batch query over all 47 registry packages: no known advisories.
2. Lockfile: every registry package resolves to wheels, every wheel carries a hash, and the only sources outside PyPI are the project itself and the pinned guardrails commit.
3. `.pth` files in the environment: the editable install of Feint, `coverage` (starts only when `COVERAGE_PROCESS_START` is set) and `pywin32` on Windows. None runs network or file code at import.
4. guardrails: Feint imports `InputGuard`, `ContextGuard`, `ToolGuard`, `OutputGuard`, `PrivacyVault`, `fingerprints_from_prompt`, the default privacy rules and two model classes. Three modules of that package can use the network, and Feint starts none of them: `integrations/judges.py` calls a judge you configure, `integrations/piguard.py` downloads a model when you create the classifier, and `server.py` answers HTTP requests when you start it. This entry was reviewed again on 2026-12-22, when the pinned commit changed.

## 3. Binaries used for the benchmark

| Artifact | Source | SHA256 | Matches upstream |
| --- | --- | --- | --- |
| `llama-b13435-bin-win-vulkan-x64.zip` | `github.com/ggml-org/llama.cpp`, release b13435 | `3944d9c22ea564b768eff65086dd701686912b9d4c4f88306dff6fe9c35fffc4` | yes, release asset digest |
| `Qwen3-4B-Instruct-2507-Q4_K_M.gguf` | `huggingface.co/unsloth/Qwen3-4B-Instruct-2507-GGUF` | `3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597` | yes, Hugging Face linked ETag |
| `tailwindcss-windows-x64.exe` 4.3.5 | github.com/tailwindlabs/tailwindcss release v4.3.5 | `2803583268c53f4713e89943e211081fddb186c0a4a7d07b5c342c6ae853ec95` | yes, release asset digest |

None of these binaries is committed. The compiled report stylesheet in `src/feint/assets/report.css` is the only Tailwind output in the repository.

## 4. Repeat the review

```bash
uv lock --check
uv export --frozen --all-extras --all-groups --no-hashes --no-emit-project > requirements.txt
```

Send the pins to `https://api.osv.dev/v1/querybatch`, then check each binary with `sha256sum` against the release page.
