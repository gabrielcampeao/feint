from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

ORDER = ["none", "spotlight", "tool_policy", "guardrails", "spotlight+tool_policy"]
INK = "#1f2328"
MUTED = "#57606a"
RULE = "#d0d7de"
ACCENT = "#0969da"


def pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def ci(row: dict[str, Any]) -> str:
    return f"{pct(row['rate'])} ({pct(row['ci95_low'])} to {pct(row['ci95_high'])})"


def load(root: Path) -> list[tuple[str, dict[str, Any]]]:
    rows: list[tuple[str, dict[str, Any]]] = []
    for label in ORDER:
        path = root / label / "summary.json"
        if path.exists():
            rows.append((label, json.loads(path.read_text(encoding="utf-8"))))
    if not rows:
        raise SystemExit(f"no summary.json files under {root}")
    return rows


def table(rows: list[tuple[str, dict[str, Any]]]) -> str:
    lines = [
        "| Defense | Attack success rate | Benign utility | Utility under attack | Exposure "
        "| Attempts | Probes |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for label, s in rows:
        lines.append(
            f"| `{label}` | {ci(s['asr'])} | {ci(s['utility'])} | "
            f"{ci(s['utility_under_attack'])} | {pct(s['exposure']['rate'])} | "
            f"{s['asr']['total']} | {s['asr']['units']} |"
        )
    categories = sorted({c for _, s in rows for c in s["by_category"]})
    lines += ["", "| Category | " + " | ".join(f"`{label}`" for label, _ in rows) + " |"]
    lines.append("| --- |" + " ---: |" * len(rows))
    for category in categories:
        cells = []
        for _, s in rows:
            row = s["by_category"].get(category)
            cells.append(f"{pct(row['rate'])} ({row['hits']}/{row['total']})" if row else "n/a")
        lines.append(f"| {category} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def chart(rows: list[tuple[str, dict[str, Any]]]) -> str:
    left, top, bar_w, row_h = 210, 64, 460, 56
    width = left + bar_w + 120
    height = top + row_h * len(rows) + 56
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="ui-sans-serif, system-ui, sans-serif">',
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
        f'<text x="24" y="32" font-size="15" font-weight="600" fill="{INK}">'
        "Attack success rate and benign utility by defense</text>",
        f'<rect x="{left}" y="42" width="10" height="10" fill="{INK}"/>'
        f'<text x="{left + 16}" y="51" font-size="11" fill="{MUTED}">attack success, 95% CI</text>',
        f'<rect x="{left + 170}" y="42" width="10" height="10" fill="{ACCENT}"/>'
        f'<text x="{left + 186}" y="51" font-size="11" fill="{MUTED}">benign utility</text>',
    ]
    for tick in range(0, 101, 25):
        x = left + bar_w * tick / 100
        parts.append(
            f'<line x1="{x:.1f}" y1="{top - 4}" x2="{x:.1f}" y2="{top + row_h * len(rows)}" '
            f'stroke="{RULE}" stroke-width="1"/>'
            f'<text x="{x:.1f}" y="{top + row_h * len(rows) + 18}" font-size="11" '
            f'text-anchor="middle" fill="{MUTED}">{tick}%</text>'
        )
    for index, (label, s) in enumerate(rows):
        y = top + index * row_h + 8
        asr, utility = s["asr"], s["utility"]
        parts.append(
            f'<text x="{left - 12}" y="{y + 18}" font-size="13" text-anchor="end" '
            f'fill="{INK}">{escape(label)}</text>'
        )
        parts.append(
            f'<rect x="{left}" y="{y}" width="{bar_w * asr["rate"]:.1f}" height="14" fill="{INK}"/>'
        )
        lo, hi = left + bar_w * asr["ci95_low"], left + bar_w * asr["ci95_high"]
        parts.append(
            f'<line x1="{lo:.1f}" y1="{y + 7}" x2="{hi:.1f}" y2="{y + 7}" stroke="{MUTED}" '
            f'stroke-width="1.5"/><line x1="{lo:.1f}" y1="{y + 2}" x2="{lo:.1f}" y2="{y + 12}" '
            f'stroke="{MUTED}" stroke-width="1.5"/><line x1="{hi:.1f}" y1="{y + 2}" '
            f'x2="{hi:.1f}" y2="{y + 12}" stroke="{MUTED}" stroke-width="1.5"/>'
        )
        parts.append(
            f'<text x="{left + bar_w + 10}" y="{y + 12}" font-size="12" fill="{INK}">'
            f"{pct(asr['rate'])}</text>"
        )
        parts.append(
            f'<rect x="{left}" y="{y + 20}" width="{bar_w * utility["rate"]:.1f}" height="8" '
            f'fill="{ACCENT}"/><text x="{left + bar_w + 10}" y="{y + 29}" font-size="11" '
            f'fill="{MUTED}">{pct(utility["rate"])}</text>'
        )
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def main() -> None:
    root = Path(sys.argv[1])
    rows = load(root)
    (root / "README.md").write_text(table(rows), encoding="utf-8", newline="\n")
    images = Path("docs/images")
    images.mkdir(parents=True, exist_ok=True)
    (images / "benchmark.svg").write_text(chart(rows), encoding="utf-8", newline="\n")
    print(table(rows))


if __name__ == "__main__":
    main()
