"""A small rule set with deliberate mistakes, and synthetic clean/malicious sample folders."""

from __future__ import annotations

from pathlib import Path

import pytest

GOOD_RULE = """
rule demo_dropper : demo
{
    meta:
        description = "Synthetic marker used by the yardstick tests"
        author = "yardstick"
    strings:
        $marker = "EVIL-DROPPER-MARKER"
        $mz = { 4D 5A 90 00 03 00 00 00 }
    condition:
        $marker and $mz at 0
}
"""

SLOPPY_RULES = """
rule too_broad
{
    strings:
        $a = "ab"
        $r = /http.*exe/
        $h = { 4D ?? ?? ?? ?? ?? ?? 5A }
    condition:
        any of them
}

rule always
{
    meta:
        description = "matches everything"
        author = "nobody"
    condition:
        true
}

rule demo_dropper
{
    meta:
        description = "duplicate name"
        author = "someone"
    strings:
        $x = "DIFFERENT-MARKER"
    condition:
        $x
}
"""


@pytest.fixture
def rules_dir(tmp_path: Path) -> Path:
    d = tmp_path / "rules"
    d.mkdir()
    (d / "good.yar").write_text(GOOD_RULE)
    (d / "sloppy.yar").write_text(SLOPPY_RULES)
    (d / "broken.yar").write_text("rule broken { condition: $missing }")
    (d / "notes.txt").write_text("not a rule file")
    return d


@pytest.fixture
def good_rule(tmp_path: Path) -> Path:
    f = tmp_path / "only_good.yar"
    f.write_text(GOOD_RULE)
    return f


@pytest.fixture
def corpora(tmp_path: Path) -> tuple[Path, Path]:
    good, bad = tmp_path / "clean", tmp_path / "malicious"
    good.mkdir()
    bad.mkdir()
    (good / "readme.txt").write_text("plain text about cabs and http downloads of setup.exe")
    (good / "notes.md").write_text("nothing to see")
    mz = bytes.fromhex("4D5A900003000000")
    (bad / "dropper1.bin").write_bytes(mz + b"..EVIL-DROPPER-MARKER..")
    (bad / "dropper2.bin").write_bytes(mz + b"EVIL-DROPPER-MARKER")
    (bad / "unknown.bin").write_bytes(b"benign-looking but labelled malicious")
    return good, bad
