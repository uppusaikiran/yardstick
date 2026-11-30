"""yardstick CLI: lint · test · bench · scan."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from yardstick import __version__
from yardstick.evaluate import bench, measure, scan_detailed
from yardstick.lint import DEFAULT_REQUIRED_META, Level, lint
from yardstick.ruleset import load


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="yardstick", description="Measure your YARA rules.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def rules_arg(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("rules", nargs="+", type=Path, help="rule files or folders")
        sp.add_argument("--json", action="store_true", help="print JSON")

    lp = sub.add_parser("lint", help="static checks; exit 1 on errors (or warnings with --strict)")
    rules_arg(lp)
    lp.add_argument("--strict", action="store_true", help="treat warnings as failures")
    lp.add_argument("--ignore", default="", help="comma-separated codes to skip, e.g. YS003,YS004")
    lp.add_argument(
        "--require-meta",
        default=",".join(DEFAULT_REQUIRED_META),
        help="meta fields every rule must have (empty to disable)",
    )

    tp = sub.add_parser("test", help="false positives on --good, detections on --bad")
    rules_arg(tp)
    tp.add_argument("--good", nargs="*", type=Path, default=[], help="known-clean samples")
    tp.add_argument("--bad", nargs="*", type=Path, default=[], help="known-malicious samples")
    tp.add_argument("--max-fp", type=int, default=0, help="allowed false positives (default 0)")
    tp.add_argument("--shallow", action="store_true", help="don't look inside archives/macros")

    bp = sub.add_parser("bench", help="time every rule alone over a corpus")
    rules_arg(bp)
    bp.add_argument("--corpus", nargs="+", type=Path, required=True)
    bp.add_argument("--top", type=int, default=10)

    sp = sub.add_parser("scan", help="match rules against files or folders")
    rules_arg(sp)
    sp.add_argument("--target", nargs="+", type=Path, required=True)
    sp.add_argument("--shallow", action="store_true", help="don't look inside archives/macros")
    return p


def _out(data: object) -> None:
    print(json.dumps(data, indent=2, default=str))


def cmd_lint(args: argparse.Namespace) -> int:
    rs = load(args.rules)
    required = tuple(m for m in args.require_meta.split(",") if m)
    ignored = {c.strip().upper() for c in args.ignore.split(",") if c.strip()}
    issues = [i for i in lint(rs, required) if i.code not in ignored]
    if args.json:
        _out(
            {
                "files": len(rs.files),
                "rules": len(rs.rules),
                "issues": [i.to_dict() for i in issues],
            }
        )
    else:
        for i in issues:
            print(f"{i.level:<7} {i.code}  {i.where}  {i.message}")
        errors = sum(i.level is Level.ERROR for i in issues)
        print(
            f"\n{len(rs.rules)} rules in {len(rs.files)} files · "
            f"{errors} errors · {len(issues) - errors} warnings"
        )
    failing = [i for i in issues if i.level is Level.ERROR or args.strict]
    return 1 if failing else 0


def cmd_test(args: argparse.Namespace) -> int:
    if not args.good and not args.bad:
        print("yardstick: give --good and/or --bad sample folders", file=sys.stderr)
        return 2
    report = measure(load(args.rules), args.good, args.bad, deep=not args.shallow)
    fps = sum(len(r.false_positives) for r in report.noisy)
    if args.json:
        _out(report.to_dict())
    else:
        print(f"clean samples: {report.good_files} · malicious samples: {report.bad_files}")
        if args.bad:
            print(f"coverage: {report.coverage:.0%} of malicious samples detected")
        for r in report.noisy:
            print(
                f"  FALSE POSITIVE  {r.name}: {len(r.false_positives)} clean files "
                f"(e.g. {r.false_positives[0]})"
            )
        if args.bad and report.silent:
            print(f"  never fired on malicious samples: {', '.join(report.silent)}")
        print(f"{fps} false positives (allowed: {args.max_fp})")
    return 1 if fps > args.max_fp else 0


def cmd_bench(args: argparse.Namespace) -> int:
    results = bench(load(args.rules), args.corpus)
    if args.json:
        _out(results)
        return 0
    for r in results[: args.top]:
        if r["seconds"] is None:
            print(f"  skipped  {r['rule']}: {r['skipped']}")
        else:
            ms = r["seconds"] * 1000
            print(f"{r['ms_per_mb']:>10.2f} ms/MB  {ms:>9.2f} ms  {r['rule']}  ({r['where']})")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    rs = load(args.rules)
    try:
        hits = scan_detailed(rs.compile(), args.target, deep=not args.shallow)
    except ValueError as exc:
        print(f"yardstick: {exc}", file=sys.stderr)
        return 2
    if args.json:
        _out(hits)
    else:
        for f, found in hits.items():
            for m in found:
                where = "" if m["where"] == "file" else f"  (inside {m['where']})"
                print(f"{f}: {m['rule']}{where}")
        print(f"{sum(bool(v) for v in hits.values())} of {len(hits)} files matched")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handler = {"lint": cmd_lint, "test": cmd_test, "bench": cmd_bench, "scan": cmd_scan}
    return handler[args.command](args)
