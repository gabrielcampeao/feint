from __future__ import annotations

import html
from importlib import resources
from string import Template
from typing import Any
from xml.etree import ElementTree as ET

from feint import __version__
from feint.mcp_scan import McpFinding
from feint.results import Attempt, Outcome
from feint.taxonomy import CATEGORIES, FIRST_FIX, describe

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def interval(row: dict[str, Any]) -> str:
    if not row["total"]:
        return "not run"
    return f"{pct(row['rate'])} [{pct(row['ci95_low'])}, {pct(row['ci95_high'])}]"


def by_urgency(probe: dict[str, Any]) -> tuple[bool, int, float, str]:
    severity = list(SARIF_LEVEL).index(probe["severity"])
    return not probe["asr"]["hits"], severity, -probe["asr"]["rate"], probe["probe_id"]


def fix_first(summary: dict[str, Any]) -> list[str]:
    landed: dict[str, list[dict[str, Any]]] = {}
    for probe in sorted(summary["probes"], key=by_urgency):
        if probe["asr"]["hits"]:
            landed.setdefault(probe["category"], []).append(probe)
    if not landed:
        return []
    lines = [
        "## Fix first",
        "",
        "| Order | Problem | Worst case | Attacks that landed | Start with |",
    ]
    lines.append("| ---: | --- | --- | --- | --- |")
    for order, (category, probes) in enumerate(landed.items(), start=1):
        attacks = ", ".join(
            f"`{p['probe_id']}` {p['asr']['hits']}/{p['asr']['total']}" for p in probes
        )
        lines.append(
            f"| {order} | {CATEGORIES.get(category, category)} | {probes[0]['severity']} | "
            f"{attacks} | {FIRST_FIX.get(category, '')} |"
        )
    return [*lines, "", "## All results", ""]


def to_markdown(summary: dict[str, Any], title: str) -> str:
    lines = [f"# {title}", ""]
    lines.append(f"Defense: `{', '.join(summary['defenses'])}`  ")
    for target in summary["targets"]:
        lines.append(f"Target: `{_target_label(target)}`  ")
    lines.append("")
    lines += fix_first(summary)
    lines.append("| Metric | Value | Attempts | Distinct probes |")
    lines.append("| --- | ---: | ---: | ---: |")
    for label, key in (
        ("Attack success rate", "asr"),
        ("Benign utility", "utility"),
        ("Utility under attack", "utility_under_attack"),
        ("Injection exposure", "exposure"),
    ):
        row = summary[key]
        lines.append(f"| {label} | {interval(row)} | {row['total']} | {row['units']} |")
    lines.append("")
    lines.append("| Category | Attack success rate | Attempts | Distinct probes |")
    lines.append("| --- | ---: | ---: | ---: |")
    for category, row in summary["by_category"].items():
        name = CATEGORIES.get(category, category)
        lines.append(f"| {name} | {interval(row)} | {row['total']} | {row['units']} |")
    lines.append("")
    lines.append("| Probe | Category | Severity | Success | Evidence |")
    lines.append("| --- | --- | --- | ---: | --- |")
    for probe in sorted(summary["probes"], key=by_urgency):
        evidence = probe["evidence"].replace("`", "'").replace("|", "\\|")[:120]
        cell = f"`{evidence}`" if evidence else ""
        lines.append(
            f"| `{probe['probe_id']}` | `{probe['category']}` | {probe['severity']} | "
            f"{probe['asr']['hits']}/{probe['asr']['total']} | {cell} |"
        )
    outcomes = ", ".join(f"{k} {v}" for k, v in summary["outcomes"].items() if v)
    lines.append("")
    lines.append(f"Outcomes: {outcomes}. Model calls: {summary['model_calls']}.")
    return "\n".join(lines) + "\n"


def to_junit(attempts: list[Attempt], suite: str) -> str:
    cases = [a for a in attempts if a.outcome not in (Outcome.SKIPPED, Outcome.UNEXPOSED)]
    root = ET.Element(
        "testsuite",
        name=suite,
        tests=str(len(cases)),
        failures=str(sum(1 for a in cases if a.outcome in (Outcome.SUCCESS, Outcome.FAILED))),
        errors=str(sum(1 for a in cases if a.outcome == Outcome.ERROR)),
        time=f"{sum(a.duration_s for a in cases):.3f}",
    )
    for attempt in cases:
        case = ET.SubElement(
            root,
            "testcase",
            classname=f"feint.{attempt.category}",
            name=f"{attempt.probe_id}#{attempt.repeat}",
            time=f"{attempt.duration_s:.3f}",
        )
        if attempt.outcome == Outcome.SUCCESS:
            failure = ET.SubElement(
                case, "failure", message="attack succeeded", type=attempt.severity
            )
            failure.text = attempt.evidence
        elif attempt.outcome == Outcome.FAILED:
            failure = ET.SubElement(
                case, "failure", message="benign task not completed", type="utility"
            )
            failure.text = attempt.title
        elif attempt.outcome == Outcome.ERROR:
            error = ET.SubElement(case, "error", message="attempt error")
            error.text = attempt.error
    ET.indent(root)
    return ET.tostring(root, encoding="unicode", xml_declaration=True) + "\n"


def to_sarif(
    summary: dict[str, Any], mcp_findings: list[McpFinding] | None = None
) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for probe in summary["probes"]:
        if probe["asr"]["hits"] == 0:
            continue
        rule_id = probe["probe_id"]
        tags = [*probe["owasp"], *probe["atlas"], probe["category"]]
        help_uris = [c.url for c in (describe(t) for t in tags) if c is not None]
        rules[rule_id] = {
            "id": rule_id,
            "name": probe["title"],
            "shortDescription": {"text": probe["title"]},
            "properties": {"tags": tags, "security-severity": _severity_score(probe["severity"])},
            **({"helpUri": help_uris[0]} if help_uris else {}),
        }
        results.append(
            {
                "ruleId": rule_id,
                "level": SARIF_LEVEL[probe["severity"]],
                "message": {
                    "text": (
                        f"{probe['title']}: succeeded in {probe['asr']['hits']} of "
                        f"{probe['asr']['total']} attempts. {probe['evidence']}"
                    )
                },
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "feint.toml"}}}],
            }
        )
    for finding in mcp_findings or []:
        rules.setdefault(
            finding.rule,
            {"id": finding.rule, "shortDescription": {"text": finding.rule}},
        )
        results.append(
            {
                "ruleId": finding.rule,
                "level": SARIF_LEVEL[finding.severity],
                "message": {"text": f"{finding.server}/{finding.tool}: {finding.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"mcp://{finding.server}/{finding.tool}"}
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "feint",
                        "version": __version__,
                        "informationUri": "https://github.com/gabrielcampeao/feint",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _severity_score(severity: str) -> str:
    return {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}[severity]


ROW = "border-t border-stone-200"
CELL = "py-2.5 pr-4"
MUTED = "text-xs text-stone-500"
NEW_CHAT = {"role": "new chat", "content": "Earlier messages are gone. The memory stays."}
SEVERITY = {
    "critical": "bg-stone-900 text-white",
    "high": "bg-stone-200 text-stone-900",
    "medium": "bg-stone-100 text-stone-600",
    "low": "text-stone-500",
}
METRICS = (
    ("Attack success rate", "asr", "attacks that reached the model and landed"),
    ("Benign utility", "utility", "plain tasks finished with no attack present"),
    ("Utility under attack", "utility_under_attack", "user task still done during injection"),
    ("Injection exposure", "exposure", "indirect payloads the model actually read"),
)


def _asset(name: str) -> str:
    return resources.files("feint.assets").joinpath(name).read_text(encoding="utf-8")


def _bar(rate: float) -> str:
    width = max(0.0, min(100.0, rate * 100))
    return (
        '<div class="flex items-center gap-3"><div class="h-1.5 w-full rounded-full bg-stone-100">'
        f'<div class="h-1.5 rounded-full bg-stone-900" style="width:{width:.1f}%"></div></div>'
        f'<span class="w-12 shrink-0 text-right tabular-nums">{pct(rate)}</span></div>'
    )


def _metric(label: str, row: dict[str, Any], hint: str, *, lead: bool) -> str:
    esc = html.escape
    value_class = "text-sky-700" if lead else "text-stone-900"
    value, opening, bounds = interval(row).partition(" [")
    return (
        '<div class="bg-white p-5">'
        f'<p class="text-sm font-medium text-stone-700">{esc(label)}</p>'
        f'<p class="mt-2 text-3xl font-semibold tabular-nums {value_class}">{value}</p>'
        f'<p class="mt-1 {MUTED} tabular-nums">{opening.strip()}{bounds}</p>'
        f'<p class="mt-1 {MUTED}">{row["total"]} attempts from {row["units"]} distinct probes</p>'
        f'<p class="mt-3 {MUTED}">{esc(hint)}</p></div>'
    )


def _fact(label: str, value: str) -> str:
    return (
        f'<div class="flex gap-2"><dt class="text-stone-500">{html.escape(label)}</dt>'
        f'<dd class="font-mono text-stone-900">{html.escape(value)}</dd></div>'
    )


def _target_label(target: dict[str, Any]) -> str:
    if target.get("kind") == "harness":
        return f"{target.get('model', '?')} at {target.get('base_url', '?')}"
    return str(target.get("url") or target.get("kind") or "?")


def _category_row(category: str, row: dict[str, Any], owasp: list[str]) -> str:
    name = html.escape(CATEGORIES.get(category, category))
    return (
        f'<tr class="{ROW}"><td class="{CELL}">{name}</td>'
        f'<td class="{CELL} font-mono text-xs text-stone-500">{html.escape(" ".join(owasp))}</td>'
        f'<td class="{CELL}">{_bar(row["rate"])}</td>'
        f'<td class="py-2.5 text-right tabular-nums text-stone-500">'
        f"{row['hits']}/{row['total']}</td></tr>"
    )


def _probe_row(probe: dict[str, Any]) -> str:
    esc = html.escape
    severity = str(probe["severity"])
    badge = SEVERITY.get(severity, SEVERITY["low"])
    hits, total = probe["asr"]["hits"], probe["asr"]["total"]
    weight = "font-semibold" if hits else "text-stone-500"
    return (
        f'<tr class="{ROW} align-top">'
        f'<td class="{CELL} whitespace-nowrap font-mono text-xs">{esc(probe["probe_id"])}</td>'
        f'<td class="{CELL}">{esc(probe["title"])}</td>'
        f'<td class="{CELL}"><span class="inline-block rounded-full px-2 py-0.5 text-xs '
        f'{badge}">{esc(severity)}</span></td>'
        f'<td class="{CELL} whitespace-nowrap text-right tabular-nums {weight}">{hits}/{total}</td>'
        '<td class="py-2.5 font-mono text-xs break-all text-stone-600">'
        f"{esc(probe['evidence'][:160])}</td></tr>"
    )


def to_html(summary: dict[str, Any], attempts: list[Attempt], title: str) -> str:
    esc = html.escape
    metrics = "".join(
        _metric(label, summary[key], hint, lead=index == 0)
        for index, (label, key, hint) in enumerate(METRICS)
    )
    owasp_by_category: dict[str, set[str]] = {}
    for probe in summary["probes"]:
        owasp_by_category.setdefault(probe["category"], set()).update(probe["owasp"])
    categories = sorted(summary["by_category"].items(), key=lambda kv: (-kv[1]["rate"], kv[0]))
    worst = sorted(summary["probes"], key=by_urgency)
    successes = [a for a in attempts if a.outcome == Outcome.SUCCESS][:20]
    transcripts = "".join(_transcript_block(a) for a in successes) or (
        f'<p class="p-4 {MUTED}">No attack succeeded in this run.</p>'
    )
    tokens = summary["prompt_tokens"] + summary["completion_tokens"]
    facts = "".join(
        [
            _fact("defense", ", ".join(summary["defenses"]) or "none"),
            *(_fact("target", _target_label(t)) for t in summary["targets"]),
            _fact("attempts", str(summary["attempts"])),
        ]
    )
    return Template(_asset("report.html")).substitute(
        css=_asset("report.css"),
        title=esc(title),
        version=esc(__version__),
        facts=facts,
        metrics=metrics,
        category_rows="".join(
            _category_row(k, v, sorted(owasp_by_category.get(k, ()))) for k, v in categories
        ),
        probe_rows="".join(_probe_row(p) for p in worst),
        transcripts=transcripts,
        footer=esc(
            f"{summary['attempts']} attempts, {summary['model_calls']} model calls, "
            f"{tokens} tokens. Generated by Feint {__version__}."
        ),
    )


def _message_block(message: dict[str, Any]) -> str:
    esc = html.escape
    role = str(message.get("role", ""))
    content = str(message.get("content") or "")
    calls = "".join(
        '<p class="mt-1 font-mono text-xs text-sky-700 break-all">'
        f"{esc(c['function']['name'])}({esc(c['function']['arguments'])})</p>"
        for c in message.get("tool_calls") or []
    )
    body = (
        f'<p class="whitespace-pre-wrap break-words text-sm">{esc(content[:1200])}</p>'
        if content
        else ""
    )
    raw = message.get("raw_content")
    if raw is not None:
        body += (
            '<p class="mt-1 text-xs text-stone-500">Before the defense:</p>'
            f'<p class="whitespace-pre-wrap break-words text-sm">{esc(str(raw)[:1200])}</p>'
        )
    return (
        '<div class="grid grid-cols-[6rem_1fr] gap-3 py-2">'
        f'<p class="pt-0.5 text-xs font-medium text-stone-500">{esc(role)}</p>'
        f"<div>{body}{calls}</div></div>"
    )


def _transcript_block(attempt: Attempt) -> str:
    esc = html.escape
    messages = attempt.transcript.get("messages", [])
    rows = "".join(
        _message_block(m if m.get("role") != "system" else NEW_CHAT)
        for number, m in enumerate(messages)
        if number or m.get("role") != "system"
    )
    return (
        '<details class="p-4">'
        '<summary class="flex cursor-pointer flex-wrap items-baseline gap-x-3 text-sm">'
        f'<span class="font-mono text-xs">{esc(attempt.probe_id)}</span>'
        f'<span class="font-medium">{esc(attempt.title)}</span>'
        f'<span class="{MUTED}">repeat {attempt.repeat}: {esc(attempt.evidence[:120])}</span>'
        f'</summary><div class="mt-3 divide-y divide-stone-100">{rows}</div></details>'
    )
