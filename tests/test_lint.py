from yardstick import load
from yardstick.lint import Level, lint


def codes(issues, rule=None):
    return {i.code for i in issues if rule is None or rule in i.where}


def test_discovery_skips_non_rule_files(rules_dir):
    rs = load([rules_dir])
    assert sorted(f.name for f in rs.files) == ["broken.yar", "good.yar", "sloppy.yar"]


def test_clean_rule_has_no_issues(good_rule):
    assert lint(load([good_rule])) == []


def test_every_check_fires(rules_dir):
    issues = lint(load([rules_dir]))
    assert "YS001" in codes(issues)  # broken.yar does not compile
    assert "YS002" in codes(issues)  # demo_dropper defined twice
    assert {"YS003", "YS004", "YS005"} <= codes(issues, "too_broad")
    assert "YS006" in codes(issues, "always")
    errors = {i.code for i in issues if i.level is Level.ERROR}
    assert errors == {"YS001", "YS002", "YS006"}


def test_mostly_wildcard_hex_is_flagged(tmp_path):
    f = tmp_path / "w.yar"
    f.write_text(
        'rule w { meta: description = "d" author = "a" '
        "strings: $h = { 4D 5A 90 00 ?? ?? ?? ?? ?? ?? ?? ?? ?? } condition: $h }"
    )
    assert "YS007" in codes(lint(load([f])))


def test_required_meta_is_configurable(tmp_path):
    f = tmp_path / "m.yar"
    f.write_text('rule m { strings: $a = "abcdef" condition: $a }')
    assert "YS003" in codes(lint(load([f])))
    assert "YS003" not in codes(lint(load([f]), required_meta=()))


def test_rule_source_compiles_alone(good_rule):
    import yara

    rule = load([good_rule]).rules[0]
    assert yara.compile(source=rule.source()).match(
        data=b"MZ\x90\x00\x03\x00\x00\x00EVIL-DROPPER-MARKER"
    )
