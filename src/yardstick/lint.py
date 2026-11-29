"""Static checks. Each finding has a stable code so CI can allow-list specific ones."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from enum import StrEnum

from yardstick.ruleset import Rule, Ruleset

DEFAULT_REQUIRED_META = ("description", "author")


class Level(StrEnum):
    ERROR = "error"
    WARNING = "warning"


@dataclass(frozen=True)
class Issue:
    code: str
    level: Level
    where: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "level": str(self.level),
            "where": self.where,
            "message": self.message,
        }


def lint(rs: Ruleset, required_meta: tuple[str, ...] = DEFAULT_REQUIRED_META) -> list[Issue]:
    issues: list[Issue] = []
    for f, err in rs.errors.items():
        issues.append(Issue("YS001", Level.ERROR, str(f), f"does not compile: {err}"))
    for f, warns in rs.warnings.items():
        issues += [Issue("YS008", Level.WARNING, str(f), f"compiler: {w}") for w in warns]

    by_name: dict[str, list[Rule]] = defaultdict(list)
    for rule in rs.rules:
        by_name[rule.name].append(rule)
    for name, copies in by_name.items():
        if len(copies) > 1:
            places = ", ".join(f"{r.file}:{r.line}" for r in copies)
            issues.append(
                Issue(
                    "YS002",
                    Level.ERROR,
                    copies[0].ref,
                    f"rule name '{name}' defined {len(copies)} times ({places})",
                )
            )

    for rule in rs.rules:
        issues += _rule_issues(rule, required_meta)
    return sorted(issues, key=lambda i: (i.level != Level.ERROR, i.where, i.code))


def _rule_issues(rule: Rule, required_meta: tuple[str, ...]) -> list[Issue]:
    out: list[Issue] = []
    missing = [m for m in required_meta if not rule.meta.get(m)]
    if missing:
        out.append(Issue("YS003", Level.WARNING, rule.ref, f"missing meta: {', '.join(missing)}"))

    cond = re.sub(r"\s+", " ", rule.condition).strip().lower()
    if cond in {"true", "1", "not false"}:
        out.append(Issue("YS006", Level.ERROR, rule.ref, "condition is always true"))
    elif not rule.strings and not re.search(r"filesize|uint|int\d|entrypoint|\w+\.\w+", cond):
        out.append(
            Issue(
                "YS006",
                Level.WARNING,
                rule.ref,
                "no strings and no file/module checks: condition may match broadly",
            )
        )

    for s in rule.strings:
        value, kind, name = s.get("value", ""), s.get("type", ""), s.get("name", "?")
        if kind == "text" and len(_unescape(value)) < 4:
            out.append(
                Issue(
                    "YS004",
                    Level.WARNING,
                    rule.ref,
                    f"{name} is {len(_unescape(value))} bytes: short atoms slow scanning",
                )
            )
        elif kind == "byte":
            tokens = value.strip("{} ").split()
            fixed = [t for t in tokens if re.fullmatch(r"[0-9A-Fa-f]{2}", t)]
            if len(fixed) < 4:
                out.append(
                    Issue(
                        "YS004",
                        Level.WARNING,
                        rule.ref,
                        f"{name} has {len(fixed)} fixed bytes: short atoms slow scanning",
                    )
                )
            elif len(tokens) - len(fixed) > len(fixed):
                out.append(
                    Issue(
                        "YS007",
                        Level.WARNING,
                        rule.ref,
                        f"{name} is mostly wildcards/jumps ({len(fixed)} of {len(tokens)})",
                    )
                )
        elif kind == "regex" and re.search(r"^/\.\*|[^\\]\.\*(?!\?)", value):
            out.append(
                Issue(
                    "YS005", Level.WARNING, rule.ref, f"{name} uses unbounded .* (prefer .{{0,N}})"
                )
            )
    return out


def _unescape(text: str) -> str:
    return re.sub(r"\\x[0-9a-fA-F]{2}|\\.", "x", text)
