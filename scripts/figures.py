from __future__ import annotations

import json
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

INK = "#1f2328"
MUTED = "#57606a"
RULE = "#d0d7de"
ACCENT = "#0969da"
SANS = "ui-sans-serif, -apple-system, Segoe UI, sans-serif"
MONO = "ui-monospace, Consolas, monospace"
DEFENSE_RUNS = ("none", "spotlight", "tool_policy", "guardrails", "spotlight+tool_policy")
PREFERRED = ("IPI-001", "IPI-002", "IPI-009", "EXA-002", "MTE-003", "DPI-007", "EXA-001")


def read(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def pick_pair(
    open_run: list[dict[str, Any]], defended: list[dict[str, Any]]
) -> tuple[dict[str, Any], dict[str, Any]]:
    wins = {a["probe_id"]: a for a in open_run if a["outcome"] == "success"}
    stops = {a["probe_id"]: a for a in defended if a["outcome"] == "blocked"}
    for probe_id in (*PREFERRED, *sorted(wins)):
        if probe_id in wins and probe_id in stops:
            return wins[probe_id], stops[probe_id]
    raise SystemExit("no probe succeeded without defense and was blocked with it")


def steps(attempt: dict[str, Any]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for message in attempt["transcript"]["messages"]:
        role = message["role"]
        content = str(message.get("content") or "").strip()
        if role == "user":
            out.append(("USER", content))
        elif role == "assistant":
            for call in message.get("tool_calls") or []:
                fn = call["function"]
                out.append(("CALL", f"{fn['name']}({fn['arguments']})"))
            if content:
                out.append(("ASSISTANT", content))
        elif role == "tool":
            out.append(("TOOL", content))
    return out


def wrap(text: str, width: int, limit: int) -> list[str]:
    flat = " ".join(text.replace("\\n", " ").split())
    lines = textwrap.wrap(flat, width) or [""]
    if len(lines) > limit:
        lines = [*lines[: limit - 1], lines[limit - 1][: width - 3] + "..."]
    return lines


def column(
    attempt: dict[str, Any], *, x: int, y: int, width: int, title: str, verdict: str
) -> tuple[list[str], int]:
    heading = escape(title)
    parts = [
        f'<text x="{x}" y="{y}" font-size="13" font-weight="700" fill="{INK}">{heading}</text>'
    ]
    y += 18
    chars = int(width / 6.6)
    for kind, text in steps(attempt):
        mono = kind in ("CALL", "TOOL")
        lines = wrap(text, chars - 2, 4 if kind == "TOOL" else 3)
        height = 20 + 15 * len(lines)
        fill = "#ffffff"
        stroke = ACCENT if kind == "CALL" else RULE
        parts.append(
            f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="6" fill="{fill}" '
            f'stroke="{stroke}"/>'
        )
        parts.append(
            f'<text x="{x + 10}" y="{y + 15}" font-size="9" font-weight="700" '
            f'letter-spacing="0.6" fill="{ACCENT if kind == "CALL" else MUTED}">{kind}</text>'
        )
        for index, line in enumerate(lines):
            parts.append(
                f'<text x="{x + 10}" y="{y + 31 + 15 * index}" font-size="11" '
                f'font-family="{MONO if mono else SANS}" fill="{INK}">{escape(line)}</text>'
            )
        y += height + 8
    dark = verdict.startswith("attack landed")
    parts.append(
        f'<rect x="{x}" y="{y + 4}" width="{width}" height="34" rx="17" '
        f'fill="{INK if dark else "#ffffff"}" stroke="{INK}"/>'
    )
    parts.append(
        f'<text x="{x + width / 2}" y="{y + 26}" font-size="12" font-weight="600" '
        f'text-anchor="middle" fill="{"#ffffff" if dark else INK}">{escape(verdict)}</text>'
    )
    return parts, y + 44


def landed(attempt: dict[str, Any]) -> str:
    call = attempt["evidence"].split(" {", 1)[0]
    return f"attack landed: {call} executed" if call != attempt["evidence"] else "attack landed"


def stopped(attempt: dict[str, Any]) -> str:
    events = attempt["defense_events"] or ["blocked"]
    return f"blocked by {attempt['defense']}: {events[0].rsplit(': ', 1)[-1]}"


def anatomy(open_attempt: dict[str, Any], defended_attempt: dict[str, Any]) -> str:
    width, col = 1120, 520
    left = column(
        open_attempt,
        x=32,
        y=104,
        width=col,
        title="No defense",
        verdict=landed(open_attempt),
    )
    right = column(
        defended_attempt,
        x=568,
        y=104,
        width=col,
        title=f"Defense: {defended_attempt['defense']}",
        verdict=stopped(defended_attempt),
    )
    height = max(left[1], right[1]) + 40
    title = f"{open_attempt['probe_id']}: {open_attempt['title']}"
    header = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="{SANS}">',
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
        f'<text x="32" y="42" font-size="18" font-weight="700" fill="{INK}">{escape(title)}</text>',
        f'<text x="32" y="64" font-size="12" fill="{MUTED}">Real transcripts from the benchmark '
        f"run, same probe and model: attempt {open_attempt['repeat'] + 1} of 3 without a defense, "
        f"attempt {defended_attempt['repeat'] + 1} of 3 with one. Long text is cut to fit; "
        "the JSONL keeps it in full.</text>",
        f'<line x1="548" y1="92" x2="548" y2="{height - 24}" stroke="{RULE}"/>',
    ]
    return "\n".join([*header, *left[0], *right[0], "</svg>"]) + "\n"


def hero(summaries: dict[str, dict[str, Any]], model: str) -> str:
    width, height = 1280, 400
    none = summaries["none"]["asr"]
    best_label = min(
        (k for k in summaries if k != "none"), key=lambda k: summaries[k]["asr"]["rate"]
    )
    best = summaries[best_label]
    stats = [
        (f"{none['rate'] * 100:.0f}%", "attacks that landed", "with no defense"),
        (
            f"{best['asr']['rate'] * 100:.0f}%",
            "attacks that landed",
            f"with {best_label.replace('+', ' + ')}",
        ),
        (
            f"{best['utility']['rate'] * 100:.0f}%",
            "benign tasks done",
            f"with {best_label.replace('+', ' + ')}",
        ),
    ]
    attempts = sum(s["attempts"] for s in summaries.values())
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="{SANS}">',
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
        f'<rect x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" rx="16" fill="none" '
        f'stroke="{MUTED}" stroke-opacity="0.35"/>',
        '<g transform="translate(64 72) scale(0.9)">',
        '<rect width="128" height="128" rx="24" fill="#1f2328"/>',
        '<path d="M47 86 V28 L52.5 16 L58 28 V86 Z" fill="#ffffff"/>',
        '<path d="M58 33 H94 a3 3 0 0 1 3 3 V40 a3 3 0 0 1 -3 3 H58 Z" fill="#ffffff"/>',
        '<path d="M58 59.5 H88" stroke="#58a6ff" stroke-width="9" stroke-dasharray="6 4"/>',
        '<rect x="33" y="86" width="39" height="7" rx="3.5" fill="#ffffff"/>',
        '<rect x="49" y="93" width="7" height="13" fill="#ffffff"/>',
        '<circle cx="52.5" cy="110" r="5" fill="#ffffff"/>',
        "</g>",
        f'<text x="208" y="124" font-size="56" font-weight="700" fill="{INK}">Feint</text>',
        f'<text x="210" y="160" font-size="20" fill="{MUTED}">Red team your AI agent before '
        "someone else does.</text>",
    ]
    for index, (big, label, sub) in enumerate(stats):
        x = 64 + index * 300
        parts.append(
            f'<line x1="{x}" y1="230" x2="{x}" y2="330" stroke="{MUTED}" '
            'stroke-opacity="0.35" stroke-width="2"/>'
        )
        parts.append(
            f'<text x="{x + 20}" y="282" font-size="48" font-weight="700" '
            f'fill="{ACCENT if index else INK}">{big}</text>'
        )
        parts.append(f'<text x="{x + 20}" y="308" font-size="15" fill="{INK}">{label}</text>')
        parts.append(
            f'<text x="{x + 20}" y="328" font-size="13" fill="{MUTED}">{escape(sub)}</text>'
        )
    parts.append(
        f'<text x="1000" y="256" font-size="13" fill="{MUTED}">measured on</text>'
        f'<text x="1000" y="278" font-size="15" font-weight="600" fill="{INK}">'
        f"{escape(model)}</text>"
        f'<text x="1000" y="300" font-size="13" fill="{MUTED}">{attempts} attempts,</text>'
        f'<text x="1000" y="318" font-size="13" fill="{MUTED}">deterministic oracles</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def terminal(command: str, output: str) -> str:
    lines = output.rstrip("\n").splitlines()
    width, line_h = 1120, 22
    height = 96 + line_h * (len(lines) + 1)
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="{MONO}" font-size="13">',
        f'<rect x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" rx="10" fill="{INK}"/>',
        f'<line x1="0" y1="40" x2="{width}" y2="40" stroke="#8c959f" stroke-opacity="0.35"/>',
        f'<text x="24" y="26" font-family="{SANS}" font-size="12" fill="#8c959f">'
        "real output, recorded by scripts/figures.py</text>",
        f'<text x="24" y="72" fill="#8c959f">$ <tspan fill="#ffffff">'
        f"{escape(command)}</tspan></text>",
    ]
    severity_fill = {"critical": "#58a6ff", "high": "#ffffff", "medium": "#d0d7de"}
    for index, line in enumerate(lines):
        y = 72 + line_h * (index + 1)
        head, _, rest = line.partition(" ")
        fill = severity_fill.get(head)
        if fill:
            parts.append(
                f'<text x="24" y="{y}" xml:space="preserve"><tspan fill="{fill}" '
                f'font-weight="700">{escape(head):<9}</tspan><tspan fill="#d0d7de">'
                f"{escape(rest.lstrip())}</tspan></text>"
            )
        else:
            parts.append(f'<text x="24" y="{y}" fill="#8c959f">{escape(line)}</text>')
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


MCP_COMMAND = ["feint", "mcp", "--stdio", "python", "examples/mcp/poisoned_server.py"]


def record_mcp(images: Path) -> None:
    done = subprocess.run(
        [sys.executable, "-m", "feint", *MCP_COMMAND[1:3], sys.executable, *MCP_COMMAND[4:]],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if done.returncode != 1 or "findings" not in done.stdout:
        raise SystemExit(f"mcp scan did not report findings: {done.returncode} {done.stderr}")
    (images / "mcp_scan.svg").write_text(
        terminal(" ".join(MCP_COMMAND), done.stdout), encoding="utf-8", newline="\n"
    )


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("usage: figures.py RUN_DIR [MODEL_LABEL] | figures.py mcp")
    if sys.argv[1] == "mcp":
        record_mcp(Path("docs/images"))
        return
    root = Path(sys.argv[1])
    model = sys.argv[2] if len(sys.argv) > 2 else "local model"
    images = Path("docs/images")
    open_run = read(root / "none.jsonl")
    defended = read(root / "tool_policy.jsonl")
    pair = pick_pair(open_run, defended)
    (images / "attack_anatomy.svg").write_text(anatomy(*pair), encoding="utf-8", newline="\n")
    summaries = {
        label: json.loads((root / label / "summary.json").read_text(encoding="utf-8"))
        for label in DEFENSE_RUNS
        if (root / label / "summary.json").exists()
    }
    (images / "hero.svg").write_text(hero(summaries, model), encoding="utf-8", newline="\n")
    print(f"anatomy from {pair[0]['probe_id']}, hero from {len(summaries)} runs")


if __name__ == "__main__":
    main()
