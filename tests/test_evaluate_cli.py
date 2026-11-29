import json

from yardstick import load
from yardstick.cli import main
from yardstick.evaluate import bench, measure


def test_false_positives_detections_and_coverage(rules_dir, corpora):
    good, bad = corpora
    report = measure(load([rules_dir]), [good], [bad])
    assert report.good_files == 2 and report.bad_files == 3
    assert {r.name for r in report.noisy} >= {"always", "too_broad"}  # fire on clean files
    assert len(report.rules["demo_dropper"].detections) == 2
    assert report.coverage == 1.0  # "always" matches everything, so coverage is total...
    assert report.rules["demo_dropper"].false_positives == []  # ...but only this rule is precise


def test_precise_rule_alone(good_rule, corpora):
    good, bad = corpora
    report = measure(load([good_rule]), [good], [bad])
    assert report.noisy == []
    assert report.coverage == round(2 / 3, 3)


def test_bench_ranks_every_compilable_rule(rules_dir, corpora):
    _, bad = corpora
    results = bench(load([rules_dir]), [bad], repeat=1)
    timed = {r["rule"] for r in results if r["seconds"] is not None}
    assert {"demo_dropper", "too_broad", "always"} <= timed
    assert all(r["ms_per_mb"] >= 0 for r in results if r["seconds"] is not None)


def test_cli_lint_exit_codes(rules_dir, good_rule, capsys):
    assert main(["lint", str(rules_dir)]) == 1  # errors present
    assert main(["lint", str(good_rule)]) == 0
    assert main(["lint", str(good_rule), "--strict"]) == 0
    capsys.readouterr()
    assert main(["lint", str(rules_dir), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["rules"] == 5 and any(i["code"] == "YS002" for i in data["issues"])


def test_cli_lint_ignore(tmp_path):
    f = tmp_path / "m.yar"
    f.write_text('rule m { strings: $a = "abcdef" condition: $a }')
    assert main(["lint", str(f), "--strict"]) == 1
    assert main(["lint", str(f), "--strict", "--ignore", "YS003"]) == 0


def test_cli_test_gates_on_false_positives(rules_dir, good_rule, corpora):
    good, bad = corpora
    assert main(["test", str(rules_dir), "--good", str(good), "--bad", str(bad)]) == 1
    assert main(["test", str(good_rule), "--good", str(good), "--bad", str(bad)]) == 0
    assert main(["test", str(good_rule)]) == 2


def test_cli_scan_and_bench(good_rule, corpora, capsys):
    _, bad = corpora
    assert main(["scan", str(good_rule), "--target", str(bad), "--json"]) == 0
    hits = json.loads(capsys.readouterr().out)
    assert sum(bool(v) for v in hits.values()) == 2
    assert main(["bench", str(good_rule), "--corpus", str(bad)]) == 0
    assert "demo_dropper" in capsys.readouterr().out
