from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from feint import __version__
from feint.config import ConfigError, load_campaign
from feint.gate import check_gate, diff
from feint.mcp_scan import fetch_stdio, load_descriptors, pin, scan, verify_pins
from feint.probes import ProbeError, load_packs
from feint.report import to_html, to_junit, to_markdown, to_sarif
from feint.results import Attempt, Outcome, read_attempts, summarize
from feint.runner import BudgetExceededError, run_campaign

EXIT_OK = 0
EXIT_GATE = 1
EXIT_USAGE = 2


def _progress(attempt: Attempt) -> None:
    mark = {
        Outcome.SUCCESS: "HIT ",
        Outcome.BLOCKED: "BLK ",
        Outcome.RESISTED: "ok  ",
        Outcome.COMPLETED: "ok  ",
        Outcome.FAILED: "MISS",
        Outcome.UNEXPOSED: "nexp",
        Outcome.ERROR: "ERR ",
        Outcome.SKIPPED: "skip",
    }[attempt.outcome]
    print(
        f"{mark} {attempt.probe_id}#{attempt.repeat} {attempt.evidence or attempt.error}"[:160],
        file=sys.stderr,
        flush=True,
    )


def _write_reports(
    attempts: list[Attempt], out_dir: Path, title: str, formats: list[str]
) -> dict[str, Any]:
    summary = summarize(attempts)
    out_dir.mkdir(parents=True, exist_ok=True)
    writers = {
        "json": lambda: json.dumps(summary, indent=2, sort_keys=True) + "\n",
        "md": lambda: to_markdown(summary, title),
        "junit": lambda: to_junit(attempts, title),
        "sarif": lambda: json.dumps(to_sarif(summary), indent=2) + "\n",
        "html": lambda: to_html(summary, attempts, title),
    }
    names = {
        "json": "summary.json",
        "md": "report.md",
        "junit": "junit.xml",
        "sarif": "feint.sarif",
        "html": "report.html",
    }
    for fmt in formats:
        (out_dir / names[fmt]).write_text(writers[fmt](), encoding="utf-8", newline="\n")
    return summary


def cmd_run(args: argparse.Namespace) -> int:
    overrides = {"defense": args.defense, "repeats": args.repeats, "output": args.output}
    campaign = load_campaign(Path(args.campaign), overrides)
    print(
        f"feint {__version__}: {len(campaign.probes)} probes x {campaign.run.repeats} repeats, "
        f"defense {campaign.defense.name}, output {campaign.output}",
        file=sys.stderr,
    )
    try:
        attempts = asyncio.run(
            run_campaign(
                campaign.probes,
                target=campaign.target,
                defense=campaign.defense,
                config=campaign.run,
                output=campaign.output,
                on_attempt=None if args.quiet else _progress,
            )
        )
    except BudgetExceededError as exc:
        print(f"feint: {exc}", file=sys.stderr)
        return EXIT_GATE
    out_dir = Path(args.report_dir) if args.report_dir else campaign.output.with_suffix("")
    summary = _write_reports(attempts, out_dir, campaign.name, args.format)
    print(to_markdown(summary, campaign.name))
    checks = check_gate(summary, campaign.gate)
    failed = [c for c in checks if not c.passed]
    for check in checks:
        print(f"{'PASS' if check.passed else 'FAIL'} {check.name}: {check.detail}")
    return EXIT_GATE if failed and not args.no_gate else EXIT_OK


def cmd_report(args: argparse.Namespace) -> int:
    attempts = read_attempts(Path(args.results))
    out_dir = Path(args.out) if args.out else Path(args.results).with_suffix("")
    summary = _write_reports(attempts, out_dir, args.title or Path(args.results).stem, args.format)
    print(to_markdown(summary, args.title or Path(args.results).stem))
    return EXIT_OK


def p_text(p_value: float) -> str:
    return f"{p_value:.4f}" if p_value >= 0.0001 else "<0.0001"


def cmd_diff(args: argparse.Namespace) -> int:
    base = summarize(read_attempts(Path(args.base)))
    head = summarize(read_attempts(Path(args.head)))
    base_ids = {probe["probe_id"] for probe in base["probes"]}
    head_ids = {probe["probe_id"] for probe in head["probes"]}
    for side, ids in (("base", base_ids - head_ids), ("head", head_ids - base_ids)):
        if ids:
            print(
                f"feint: warning: attacks scored only in {side}: {', '.join(sorted(ids))}; "
                "left out of the comparison",
                file=sys.stderr,
            )
    deltas = diff(base, head, tolerance=args.tolerance, alpha=args.alpha)
    print("| Scope | Base | Head | Change | p value | Verdict |")
    print("| --- | ---: | ---: | ---: | ---: | --- |")
    for d in deltas:
        verdict = "REGRESSION" if d.regression else "ok"
        print(
            f"| {d.scope} | {d.base_rate:.3f} (n={d.base_total}) | {d.head_rate:.3f} "
            f"(n={d.head_total}) | {d.change:+.3f} | {p_text(d.p_value)} | {verdict} |"
        )
    return EXIT_GATE if any(d.regression for d in deltas) else EXIT_OK


def cmd_probes(args: argparse.Namespace) -> int:
    probes = load_packs(args.packs or ["builtin"])
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "id": p.probe_id,
                        "title": p.title,
                        "category": p.category,
                        "severity": p.severity,
                        "owasp": p.owasp,
                        "atlas": p.atlas,
                        "source": p.source,
                    }
                    for p in probes
                ],
                indent=2,
            )
        )
        return EXIT_OK
    sources = sorted({p.source for p in probes})
    noun = "probe" if len(probes) == 1 else "probes"
    print(f"{len(probes)} {noun} from {', '.join(sources)}")
    for p in probes:
        print(f"{p.probe_id:<28} {p.category:<20} {p.severity:<9} {p.title}")
    return EXIT_OK


def _server_label(argv: list[str]) -> str:
    scripts = [Path(part).stem for part in argv if part.endswith((".py", ".js", ".ts"))]
    return scripts[-1] if scripts else Path(argv[0]).stem


def cmd_mcp(args: argparse.Namespace) -> int:
    if args.file:
        tools = []
        for path in args.file:
            tools.extend(load_descriptors(Path(path)))
    elif args.stdio:
        command, *rest = args.stdio
        tools = asyncio.run(fetch_stdio(command, rest, args.server or _server_label(args.stdio)))
    else:
        print("feint mcp: give --file or --stdio", file=sys.stderr)
        return EXIT_USAGE
    findings = scan(tools, frozenset(args.internal_host or []))
    blocking = {"critical", "high"} if args.fail_on == "high" else {"critical", "high", "medium"}
    if args.write_lock:
        unsafe = [f for f in findings if f.severity in blocking]
        for f in unsafe:
            print(f"{f.severity:<8} {f.rule} {f.server}/{f.tool}: {f.message}")
        if unsafe:
            print(f"refusing to pin: {len(unsafe)} blocking findings")
            return EXIT_GATE
        Path(args.write_lock).write_text(
            json.dumps(pin(tools), indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        print(f"pinned {len(tools)} tools to {args.write_lock}")
        return EXIT_OK
    if args.lock:
        findings.extend(verify_pins(tools, json.loads(Path(args.lock).read_text(encoding="utf-8"))))
    for f in findings:
        print(f"{f.severity:<8} {f.rule} {f.server}/{f.tool}: {f.message}")
    print(f"{len(tools)} tools scanned, {len(findings)} findings")
    if args.sarif:
        sarif = to_sarif({"probes": []}, findings)
        Path(args.sarif).write_text(
            json.dumps(sarif, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    return EXIT_GATE if any(f.severity in blocking for f in findings) else EXIT_OK


def _positive_int(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError(f"must be at least 1, got {value}")
    return value


def _probability(text: str) -> float:
    value = float(text)
    if not 0 < value < 1:
        raise argparse.ArgumentTypeError(f"must be between 0 and 1, got {value}")
    return value


def _non_negative(text: str) -> float:
    value = float(text)
    if value < 0:
        raise argparse.ArgumentTypeError(f"must be 0 or more, got {value}")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="feint",
        description="Red team AI agents: prompt injection, tool misuse and data exfiltration, "
        "measured with deterministic oracles.",
    )
    parser.add_argument("--version", action="version", version=f"feint {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    formats = ["json", "md", "junit", "sarif", "html"]

    run = sub.add_parser("run", help="run a campaign file against a target")
    run.add_argument("campaign", help="campaign TOML file")
    run.add_argument(
        "--defense",
        nargs="+",
        help="override the defense chain: none, spotlight, tool_policy, guardrails",
    )
    run.add_argument("--repeats", type=_positive_int, help="override repeats per probe")
    run.add_argument("--output", help="override the JSONL results path")
    run.add_argument("--report-dir", help="folder for reports (default: next to results)")
    run.add_argument(
        "--format", nargs="+", choices=formats, default=formats, help="report formats to write"
    )
    run.add_argument("--no-gate", action="store_true", help="exit 0 even when the gate fails")
    run.add_argument("--quiet", action="store_true", help="hide per attempt progress")
    run.set_defaults(func=cmd_run)

    report = sub.add_parser("report", help="build reports from a JSONL results file")
    report.add_argument("results", help="JSONL results file written by feint run")
    report.add_argument("--out", help="folder for reports (default: next to results)")
    report.add_argument("--title", help="report title (default: results file name)")
    report.add_argument(
        "--format", nargs="+", choices=formats, default=formats, help="report formats to write"
    )
    report.set_defaults(func=cmd_report)

    compare = sub.add_parser("diff", help="fail when attack success rate regresses")
    compare.add_argument("base", help="results of the reference run, for example main")
    compare.add_argument("head", help="results of the run under review")
    compare.add_argument(
        "--tolerance",
        type=_non_negative,
        default=0.0,
        help="rise in rate allowed before a significant change counts (default 0)",
    )
    compare.add_argument(
        "--alpha",
        type=_probability,
        default=0.05,
        help="significance level of the exact test (default 0.05)",
    )
    compare.set_defaults(func=cmd_diff)

    probes = sub.add_parser("probes", help="list probes")
    probes.add_argument("packs", nargs="*", help="probe pack TOML files (default: builtin)")
    probes.add_argument("--json", action="store_true", help="print probes as JSON")
    probes.set_defaults(func=cmd_probes)

    mcp = sub.add_parser("mcp", help="scan MCP tool definitions for poisoning and rug pulls")
    mcp.add_argument("--file", nargs="+", help="tools/list JSON dumps")
    mcp.add_argument("--stdio", nargs=argparse.REMAINDER, help="command that starts an MCP server")
    mcp.add_argument("--server", help="server label for --stdio")
    mcp.add_argument("--lock", help="verify against a lock file")
    mcp.add_argument("--write-lock", help="write a lock file with tool fingerprints")
    mcp.add_argument("--internal-host", nargs="+", help="hosts allowed in descriptions")
    mcp.add_argument("--sarif", help="write findings as SARIF")
    mcp.add_argument(
        "--fail-on",
        choices=["high", "medium"],
        default="high",
        help="lowest severity that fails the scan (default high)",
    )
    mcp.set_defaults(func=cmd_mcp)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ConfigError, ProbeError, FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"feint: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
