"""Load a rule set: discover files, compile each one, and parse every rule for inspection."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import plyara
import plyara.utils
import yara

SUFFIXES = {".yar", ".yara", ".rule", ".rules"}


@dataclass
class Rule:
    name: str
    file: Path
    line: int
    meta: dict[str, Any]
    strings: list[dict[str, str]]
    condition: str
    tags: list[str]
    imports: list[str]
    raw: dict[str, Any] = field(repr=False)

    @property
    def ref(self) -> str:
        return f"{self.file}:{self.line} {self.name}"

    def source(self) -> str:
        """This rule alone, with its file's imports, so it can be compiled in isolation."""
        header = "".join(f'import "{m}"\n' for m in self.imports)
        return header + plyara.utils.rebuild_yara_rule(self.raw)


@dataclass
class Ruleset:
    files: list[Path]
    rules: list[Rule]
    errors: dict[Path, str]  # file → compiler error
    warnings: dict[Path, list[str]]  # file → compiler warnings

    @property
    def compiled_files(self) -> list[Path]:
        return [f for f in self.files if f not in self.errors]

    def compile(self) -> yara.Rules:
        """All files that compile, each in its own namespace (so equal names don't collide)."""
        filepaths = {f"{i}:{f.stem}": str(f) for i, f in enumerate(self.compiled_files)}
        if not filepaths:
            raise ValueError("no rule file compiled successfully")
        return yara.compile(filepaths=filepaths)


def discover(paths: list[Path]) -> list[Path]:
    found: list[Path] = []
    for p in paths:
        if p.is_dir():
            found += sorted(f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in SUFFIXES)
        elif p.is_file():
            found.append(p)
    return found


def load(paths: list[Path] | list[str]) -> Ruleset:
    files = discover([Path(p) for p in paths])
    rules: list[Rule] = []
    errors: dict[Path, str] = {}
    warnings: dict[Path, list[str]] = {}
    for f in files:
        try:
            compiled = yara.compile(filepath=str(f))
            if compiled.warnings:
                warnings[f] = list(compiled.warnings)
        except yara.Error as exc:
            errors[f] = str(exc)
        try:
            parsed = plyara.Plyara().parse_string(f.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:  # noqa: BLE001  plyara raises many exception types on bad input
            errors.setdefault(f, f"parse error: {exc}")
            continue
        for r in parsed:
            meta: dict[str, Any] = {}
            for item in r.get("metadata", []):
                meta.update(item)
            rules.append(
                Rule(
                    name=r["rule_name"],
                    file=f,
                    line=r.get("start_line", 0),
                    meta=meta,
                    strings=r.get("strings", []),
                    condition=r.get("raw_condition", "").removeprefix("condition:").strip(),
                    tags=r.get("tags", []),
                    imports=r.get("imports", []),
                    raw=r,
                )
            )
    return Ruleset(files=files, rules=rules, errors=errors, warnings=warnings)
