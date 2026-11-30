import io
import json
import zipfile

import pytest
import yara

from yardstick import unpack
from yardstick.cli import main
from yardstick.evaluate import scan_detailed

MARKER_RULE = (
    'rule marker { meta: description = "d" author = "a" '
    'strings: $m = "HIDDEN-PAYLOAD" condition: $m }'
)


def _zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


@pytest.fixture
def rule_file(tmp_path):
    f = tmp_path / "marker.yar"
    f.write_text(MARKER_RULE)
    return f


@pytest.fixture
def rules():
    return yara.compile(source=MARKER_RULE)


def test_payload_inside_zip_is_found(tmp_path, rules):
    # deflate hides the marker from a raw scan of the archive bytes
    archive = tmp_path / "invoice.zip"
    archive.write_bytes(
        _zip_bytes({"readme.txt": b"hi", "bin/payload.dat": b"xx HIDDEN-PAYLOAD " * 50})
    )
    hits = scan_detailed(rules, [archive])[str(archive)]
    assert {"rule": "marker", "where": "zip:bin/payload.dat"} in hits
    assert scan_detailed(rules, [archive], deep=False)[str(archive)] == []


def test_nested_zip(tmp_path, rules):
    inner = _zip_bytes({"stage2.bin": b"HIDDEN-PAYLOAD" * 40})
    outer = tmp_path / "outer.zip"
    outer.write_bytes(_zip_bytes({"inner.zip": inner}))
    wheres = {m["where"] for m in scan_detailed(rules, [outer])[str(outer)]}
    assert "zip:inner.zip!zip:stage2.bin" in wheres


def test_vba_macros_are_scanned(tmp_path, rules, monkeypatch):
    doc = tmp_path / "report.docm"
    doc.write_bytes(_zip_bytes({"[Content_Types].xml": b"<Types/>", "word/vbaProject.bin": b"x"}))
    monkeypatch.setattr(
        unpack, "_vba", lambda path: iter([("vba:Module1", b"Sub x: HIDDEN-PAYLOAD")])
    )
    assert scan_detailed(rules, [doc])[str(doc)] == [{"rule": "marker", "where": "vba:Module1"}]


def test_limits_stop_oversized_archives(tmp_path, rules, monkeypatch):
    archive = tmp_path / "big.zip"
    archive.write_bytes(_zip_bytes({f"f{i}.bin": b"HIDDEN-PAYLOAD" * 100 for i in range(5)}))
    monkeypatch.setattr(unpack, "MAX_TOTAL_BYTES", 2000)
    members = list(unpack.expand(archive))
    assert 0 < len(members) < 5


def test_non_archives_yield_nothing(tmp_path):
    f = tmp_path / "plain.txt"
    f.write_text("just text")
    assert list(unpack.expand(f)) == []


def test_cli_scan_reports_location(tmp_path, rule_file, capsys):
    archive = tmp_path / "parcel.zip"
    archive.write_bytes(_zip_bytes({"a.bin": b"HIDDEN-PAYLOAD" * 30}))
    assert main(["scan", str(rule_file), "--target", str(archive)]) == 0
    assert "(inside zip:a.bin)" in capsys.readouterr().out
    assert main(["scan", str(rule_file), "--target", str(archive), "--json", "--shallow"]) == 0
    assert json.loads(capsys.readouterr().out) == {str(archive): []}


def test_test_command_counts_hidden_false_positives(tmp_path, rule_file):
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "backup.zip").write_bytes(_zip_bytes({"x.bin": b"HIDDEN-PAYLOAD" * 30}))
    assert main(["test", str(rule_file), "--good", str(clean)]) == 1
    assert main(["test", str(rule_file), "--good", str(clean), "--shallow"]) == 0
