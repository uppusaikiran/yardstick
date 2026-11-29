# yardstick

**Measure your YARA rules.** Lint them, test them against known-clean and known-malicious
samples, find the slow ones, and fail the build before a noisy rule reaches production.

```console
$ yardstick lint rules/
error   YS002  rules/dropper.yar:2 demo_dropper  rule name 'demo_dropper' defined 2 times (…)
error   YS006  rules/legacy.yar:12 always  condition is always true
warning YS003  rules/legacy.yar:2 too_broad  missing meta: description, author
warning YS004  rules/legacy.yar:2 too_broad  $a is 2 bytes: short atoms slow scanning
warning YS005  rules/legacy.yar:2 too_broad  $r uses unbounded .* (prefer .{0,N})
warning YS008  rules/legacy.yar  compiler: string "$h" may slow down scanning

4 rules in 2 files · 2 errors · 6 warnings

$ yardstick test rules/ --good clean/ --bad malicious/
clean samples: 1 · malicious samples: 2
coverage: 100% of malicious samples detected
  FALSE POSITIVE  too_broad: 1 clean files (e.g. clean/readme.txt)
  FALSE POSITIVE  always: 1 clean files (e.g. clean/readme.txt)
2 false positives (allowed: 0)
```

## Why

Detection engineers ship YARA rules like code, but rarely test them like code. A rule that
compiles can still match every PDF in the company, take seconds per file, or never fire at all.
`yardstick` answers the questions a reviewer asks: *Is it valid? Is it precise? Does it catch
anything? Is it fast?*

## Commands

| Command | What it answers | Exit code |
|---|---|---|
| `yardstick lint RULES…` | Is every rule valid, unique, documented and efficient? | 1 on errors (`--strict`: on warnings too) |
| `yardstick test RULES… --good DIR --bad DIR` | False positives on clean files, detections and coverage on malicious ones, rules that never fire | 1 if false positives exceed `--max-fp` (default 0) |
| `yardstick bench RULES… --corpus DIR` | Each rule compiled **alone** and timed over the corpus, slowest first (ms per MB) | 0 |
| `yardstick scan RULES… --target DIR` | Plain matching, file → rules | 0 |

Every command takes files or folders (`.yar`, `.yara`, `.rule`, `.rules`) and `--json`.

## Lint checks

| Code | Level | Check |
|---|---|---|
| YS001 | error | File does not compile (message from libyara) |
| YS002 | error | Same rule name defined more than once across the set |
| YS003 | warning | Missing required meta (default `description`, `author`; set with `--require-meta`) |
| YS004 | warning | Text string under 4 bytes, or hex string with under 4 fixed bytes (poor atoms, slow) |
| YS005 | warning | Regex with unbounded `.*` |
| YS006 | error / warning | Condition always true / no strings and no file or module checks |
| YS007 | warning | Hex string that is mostly wildcards and jumps |
| YS008 | warning | Performance warnings reported by the YARA compiler itself |

Skip codes you accept with `--ignore YS003,YS004`.

## In CI

```yaml
- run: pip install "yardstick-yara @ git+https://github.com/uppusaikiran/yardstick"
- run: yardstick lint rules/ --strict
- run: yardstick test rules/ --good corpus/clean --bad corpus/malicious --max-fp 0
```

Keep sample corpora out of the repository (and out of any public CI logs). Mount them from
private storage.

## As a library

```python
from yardstick import load
from yardstick.lint import lint
from yardstick.evaluate import measure

rules = load(["rules/"])
for issue in lint(rules):
    print(issue.code, issue.where, issue.message)

report = measure(rules, good=["corpus/clean"], bad=["corpus/malicious"])
print(report.coverage, [r.name for r in report.noisy])
```

## How it works

```
src/yardstick/
├── ruleset.py   discover files · compile each with libyara · parse each rule with plyara
├── lint.py      static checks with stable codes
├── evaluate.py  scan corpora · false positives / detections / coverage · per-rule benchmark
├── corpus.py    walk sample folders (size-capped, symlinks skipped, nothing executed)
└── cli.py       lint · test · bench · scan
```

Benchmarks rebuild each rule as standalone source (keeping its file's `import`s), so one slow
rule can't hide behind the rest of the set. Rules that depend on other rules are reported as skipped.

## Develop

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest && ruff check .
```

Tests use a small rule set with deliberate mistakes and synthetic sample folders created on the fly.

## History

Version 1 (2018) was `yara-finder`, a Flask upload page that matched files against a bundled
copy of community rules. Version 2 is a rewrite focused on rule quality, and it no longer
bundles third-party rules (bring your own, under their licenses).

## License

MIT
