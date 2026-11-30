"""Run rules against corpora: false positives, detections, coverage, and per-rule speed."""

from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yara

from yardstick import corpus, unpack
from yardstick.ruleset import Ruleset


@dataclass
class RuleStats:
    name: str
    false_positives: list[str] = field(default_factory=list)
    detections: list[str] = field(default_factory=list)


@dataclass
class CorpusReport:
    rules: dict[str, RuleStats]
    good_files: int
    bad_files: int
    bad_detected: int

    @property
    def coverage(self) -> float:
        return round(self.bad_detected / self.bad_files, 3) if self.bad_files else 0.0

    @property
    def noisy(self) -> list[RuleStats]:
        return sorted(
            (r for r in self.rules.values() if r.false_positives),
            key=lambda r: -len(r.false_positives),
        )

    @property
    def silent(self) -> list[str]:
        return sorted(n for n, r in self.rules.items() if not r.detections)

    def to_dict(self) -> dict[str, Any]:
        return {
            "good_files": self.good_files,
            "bad_files": self.bad_files,
            "coverage": self.coverage,
            "false_positives": {r.name: r.false_positives for r in self.noisy},
            "never_fired_on_bad": self.silent if self.bad_files else [],
            "detections": {n: len(r.detections) for n, r in self.rules.items()},
        }


def scan_detailed(
    rules: yara.Rules, targets: list[Path] | list[str], deep: bool = True
) -> dict[str, list[dict[str, str]]]:
    """file → [{rule, where}], where is "file" or a location inside it (zip:…, rar:…, vba:…)."""
    hits: dict[str, list[dict[str, str]]] = {}
    for f in corpus.files(targets):
        found: set[tuple[str, str]] = set()
        try:
            found |= {(m.rule, "file") for m in rules.match(str(f), timeout=60)}
        except yara.Error:
            continue
        if deep:
            for where, data in unpack.expand(f):
                try:
                    found |= {(m.rule, where) for m in rules.match(data=data, timeout=60)}
                except yara.Error:
                    continue
        hits[str(f)] = [{"rule": r, "where": w} for r, w in sorted(found)]
    return hits


def scan(
    rules: yara.Rules, targets: list[Path] | list[str], deep: bool = True
) -> dict[str, list[str]]:
    """file → names of matching rules (anywhere in the file, including inside containers)."""
    return {
        f: sorted({m["rule"] for m in ms}) for f, ms in scan_detailed(rules, targets, deep).items()
    }


def measure(rs: Ruleset, good: list[Path], bad: list[Path], deep: bool = True) -> CorpusReport:
    rules = rs.compile()
    stats: dict[str, RuleStats] = {
        r.name: RuleStats(r.name) for r in rs.rules if r.file in rs.compiled_files
    }
    good_hits = scan(rules, good, deep) if good else {}
    bad_hits = scan(rules, bad, deep) if bad else {}
    for f, names in good_hits.items():
        for n in names:
            stats.setdefault(n, RuleStats(n)).false_positives.append(f)
    for f, names in bad_hits.items():
        for n in names:
            stats.setdefault(n, RuleStats(n)).detections.append(f)
    return CorpusReport(
        stats, len(good_hits), len(bad_hits), sum(1 for v in bad_hits.values() if v)
    )


def bench(rs: Ruleset, targets: list[Path], repeat: int = 3) -> list[dict[str, Any]]:
    """Compile each rule alone and time it over the corpus. Slowest first."""
    samples = list(corpus.files(targets))
    total_mb = max(sum(f.stat().st_size for f in samples) / 1_048_576, 1e-6)
    results: list[dict[str, Any]] = []
    skipped: dict[str, str] = defaultdict(str)
    for rule in rs.rules:
        if rule.file not in rs.compiled_files:
            continue
        try:
            compiled = yara.compile(source=rule.source())
        except yara.Error as exc:  # e.g. depends on another rule
            skipped[rule.name] = str(exc)
            continue
        best = float("inf")
        for _ in range(repeat):
            start = time.perf_counter()
            for f in samples:
                compiled.match(str(f), timeout=60)
            best = min(best, time.perf_counter() - start)
        results.append(
            {
                "rule": rule.name,
                "where": f"{rule.file}:{rule.line}",
                "seconds": round(best, 4),
                "ms_per_mb": round(best * 1000 / total_mb, 2),
            }
        )
    results.sort(key=lambda r: -r["seconds"])
    for name, why in skipped.items():
        results.append(
            {"rule": name, "where": "", "seconds": None, "ms_per_mb": None, "skipped": why}
        )
    return results
