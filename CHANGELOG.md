# Changelog

## 0.1.0

First release.

1. Harness target that drives any OpenAI compatible model through a ten tool sandbox world, and an HTTP target for black box agents.
2. 37 probes in four packs, mapped to OWASP Top 10 for LLM Applications 2025 and MITRE ATLAS.
3. Deterministic oracles with fresh canaries per attempt, and an exposure check that keeps unread injections out of the attack success rate.
4. Defenses to compare: spotlighting, a tool policy, and the guardrails library.
5. Adaptive attacker that rewrites failed payloads with a second model.
6. Static MCP scanner with rug pull pinning.
7. Reports in HTML, Markdown, JSON, SARIF and JUnit, a gate for CI and a diff with a significance test.
