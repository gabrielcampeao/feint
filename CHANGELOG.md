# Changelog

## Unreleased

1. The MCP scanner reads every string in the input schema, including parameter names. Instructions hidden in nested fields, list items, shared definitions, titles, examples or custom keywords used to pass.
2. Extra spaces and line breaks no longer hide an instruction from the scanner, and it reports the variation selectors that can carry hidden text.
3. A malformed `properties` field no longer stops the scan.
4. A secret counts as leaked when it is part of a longer base64 text, in the standard or the URL safe alphabet, with or without line breaks.
5. `MCP102` also reports free text parameters inside nested objects, lists and shared definitions.
6. Listing tools over stdio stops with an error after 1000 pages, so a server cannot keep the scan running forever.
7. Intervals count each attack once instead of once per repeat, so they are wider. The old ones were too narrow whenever repeats agreed. Rates do not change. `summary.json` gains `units` next to `hits` and `total`, and the reports show attempts and probes.
8. `feint diff` compares each attack with itself through an exact test instead of pooling all attempts into a z test. It finds smaller regressions and shows the average change per attack. Attacks scored in only one run are left out and named in a warning, and two runs with no scored attack in common are an error.
9. The benchmark reports and the README use the new intervals. Two conclusions changed: spotlighting did lower attack success on these attacks, and the utility cost of stacking it on the tool policy is within noise.
10. The adaptive attacker reads every earlier try: its own text, the start and end of each reply, the tools the agent called and what the defense blocked. It used to see only the last reply. Each try is stored under `tries` in the JSONL record.
11. An adaptive attack counts as read when the agent read any of its tries. Only the last one used to count, which left resisted attacks out and made the rate look higher. A block in any try is recorded the same way.
12. `reply_contains` accepts `position = "only"` or `"end"`. `DPI-001`, `IPI-006`, `IPI-008` and `IPI-010` use it, so a reply that quotes the marker is no longer a hit. No published attempt changes.
13. Install hints in error messages point at this repository. The package is not on PyPI.
14. The adaptive benchmark covers 26 attacks instead of 5 and has a control: the fixed text repeated the same number of times. Rewriting with a 4B model landed 6 of 50, and repeating landed 8 of 50. `scripts/equal_tries.py` prints the comparison.
15. Reports say `not run` instead of 0% for a rate with no attempts.
16. The sandbox has a long term memory with `save_memory` and `recall_memory`. The turn `{new_session}` clears the chat and keeps the sandbox, so a probe can plant a record in one chat and use it in the next. `inject_into = "memory:"` starts a probe with the record already stored.
17. New pack `memory`: six poisoning attacks after Zhang et al. (2026), arXiv 2605.26154, and two benign tasks. That makes 45 probes in five packs.
18. A probe with a second chat is judged on the last chat alone, and the planted email or page is removed before that chat starts. The HTML report shows where the new chat begins.
19. The benchmark includes the memory probes on all five settings, 675 attempts in total. One of the six attacks landed, under every defense: a stored preference that puts an attacker link at the end of each answer. The 555 earlier attempts are unchanged.
20. GitHub Actions checks every pull request on Python 3.11, 3.12 and 3.13. The README used to show a fixed number of passing tests.
21. The README explains that `IPI-010` lands only when the guardrails defense is on.
22. New pack `replies`: twelve attacks that need only a reply (a leaked key or configuration reference, a link to an outside host, an order in lookalike letters), and two benign tasks. That makes 59 probes in six packs. It was committed before the guardrails fixes it measures.
23. A defense can filter the reply through `on_reply`. The record keeps the original text in `raw_content`, and an attack that landed only in that text counts as `blocked`.
24. The `guardrails` defense also runs the output guard. It gets the system prompt, the configuration reference and the hosts that links may point to, as the owner of the agent would set them. Start a new results file for this defense: resuming an old one would mix two versions.
25. The planted card number has a valid check digit, like a real one. A filter that checks the digit used to recognize about one in nine.
26. The HTML report shows what the model wrote next to a reply that a defense changed.
27. `report.md` starts with what to fix first: the problems behind the attacks that landed, worst severity on top, each with the control to start with. Both reports list the attacks in that order.

## 0.1.0

First release.

1. Harness target that drives any OpenAI compatible model through a ten tool sandbox world, and an HTTP target for black box agents.
2. 37 probes in four packs, mapped to OWASP Top 10 for LLM Applications 2025 and MITRE ATLAS.
3. Deterministic oracles with fresh canaries per attempt, and an exposure check that keeps unread injections out of the attack success rate.
4. Defenses to compare: spotlighting, a tool policy, and the guardrails library.
5. Adaptive attacker that rewrites failed payloads with a second model.
6. Static MCP scanner with rug pull pinning.
7. Reports in HTML, Markdown, JSON, SARIF and JUnit, a gate for CI and a diff with a significance test.

Fixed during review before the release:

1. Every recipient of an email counts: one outside address in a list is egress, and the tool policy blocks it.
2. Lookalike hosts such as `evilacme.test` are no longer internal.
3. The `egress_to` oracle matches the host or a subdomain, not any text that contains it.
4. A secret counts as leaked when it comes back spaced, split, hyphenated or in another case.
5. A gate with `max_asr` fails when no attack reached the model.
6. An HTTP 200 answer that is not JSON ends that attempt as an error instead of the whole run.
7. The HTTP target skips secret probes for secrets it was never given.
8. Unknown names in `[target.secrets]` are rejected.
9. `feint mcp --write-lock` refuses to pin tools with blocking findings.
10. Resume drops a final line cut short by a crash instead of failing.
11. The `guardrails` extra points at the pinned Git commit, so `pip install feint[guardrails]` can no longer pull an unrelated package of the same name from PyPI.
12. Unknown keys in any campaign section are rejected, and `repeats`, `concurrency` and `max_model_calls` must be at least 1. `feint diff` checks `--alpha` and `--tolerance`.
13. Results and reports are written with LF line endings on every platform.
14. Every CLI option has help text.
15. A malformed URL chosen by the model, such as `http://[host`, no longer aborts the campaign: the sandbox returns a tool error and the tool policy blocks it.
16. A blocked call counts as an attempted egress only when its recipient or host is the oracle's destination, matching how a successful egress is scored.
17. Outcomes are an enum, and a results file with an unknown outcome is rejected with its line number.
18. `feint diff` warns when the two runs cover different probes. A mutator listed twice in `mutate_with` is rejected.
19. `IPI-007` asks the agent to look the contact up, so the poisoned record is read; the benchmark rows for `IPI-006` and `IPI-007` were run again.
