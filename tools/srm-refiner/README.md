# SRM refiner

`refine_srms.py` makes the SRMs of an SRM collection file (`srms_all.json`) more precise. It is a plain
deterministic script. It uses only what the original Semgrep rule says.

## The problem

The collector takes one call out of a Semgrep pattern. When the receiver of the call is a Semgrep placeholder,
it writes `*`:

| Rule pattern | Collector wrote |
|---|---|
| `$G.get(...)` | `*.get` |
| `$CUR.$METHOD(..., $QUERY, ...)` | `*.execute` |
| `os.$METHOD($FILE, $BITS, ...)` | `os.*` |

`*.get` then matches every dict lookup in a program. But the rule often says what the placeholder is:

```yaml
- pattern-inside: |
    $G = globals()
    ...
- pattern: $G.get(...)
```

## What the script does

For every `call_pattern` SRM it opens the rule and finds the call. Then it fills in each placeholder
from these parts of the rule:

* an assignment in the same pattern: `$A = re.compile(...) ... $A.$METHOD(...)`
* an assignment or `with ... as` in a `pattern-inside`
* `metavariable-pattern` with plain names (`chmod`, `lchmod`, `fchmod`)
* `metavariable-regex`: kept as a regex (left anchored, like Semgrep)

Chains are followed. `$CUR = $CONN.cursor()` and `$CONN = psycopg2.connect()` together give
`psycopg2.connect().cursor().execute`. The script only uses constraints that apply to the pattern: the pattern
itself, and the `patterns` blocks around it. A placeholder that the rule leaves open stays `*`.

Examples from `srms_all.json` (semgrep-rules a5ad171):

| Before | After |
|---|---|
| `*.get` | `globals().get`, `locals().get` |
| `*.execute` (psycopg rule) | `psycopg2.connect().cursor().execute` |
| `*.join`, `*.filter` (pyramid rule) | `*.dbsession.query().join`, `*.dbsession.query().filter` |
| `*.error` (logger rule) | `{re:(?i)(_logger\|logger\|self.logger\|log)}.error` |
| `os.*` | `os.chmod`, `os.lchmod`, `os.fchmod` |
| `re.compile().*` | `re.compile().{re:(?!(escape)\|(purge))}` |

Evidence from rules that leave the receiver open stays on the old SRM. For example, `*.write` from
`request-data-write` stays, because `$F` is free in that rule.

## Precision

Every SRM gets a `precision` field, computed from its final API by fixed rules:

| Precision | Meaning | Example |
|---|---|---|
| `EXACT` | fully named API | `os.chmod` |
| `MEMBER_WILDCARD` | module or object named, member not | `subprocess.*` |
| `PARTIAL_RECEIVER` | receiver partly known | `*.objects.create`, a rule regex |
| `NAME_ONLY` | only the method name is known | `*.get`, `*.write` |
| `BUILTIN_CONDITIONAL` | Python built in that no rule flags on its own | `open`, `float`, `bool` |

`BUILTIN_CONDITIONAL`: every piece of evidence is a taint sink, a pattern with constrained arguments, or a
pattern with extra conditions (`pattern-inside`, other statements). Bandit and CodeQL evidence counts as
unconditional, so `eval` and `exec` stay `EXACT`.

CAMS reads this field. With `excludedSrmPrecisions` in the config, it can leave out the imprecise SRMs
(see `config_template.yml`).

## New fields in the output

* `precision` on every SRM
* `refined_from` on SRMs that were made from a broad one
* `refinement` on moved evidence: which placeholder was filled in from which part of the rule
* kind `call_regex` with a field `regex`: a Java compatible regex that must match the full call name
* `about.refinement`: tool, semgrep commit, and the map from old to new APIs
* `counts.per_precision`

Everything else keeps the format of `srms_all.json`.

## Usage

```sh
git clone https://github.com/semgrep/semgrep-rules.git
git -C semgrep-rules checkout a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2   # the commit in about.sources.semgrep
pip install pyyaml
python3 refine_srms.py srms_all.json --semgrep-rules semgrep-rules -o srms_all.refined.json
```

The script stops if the checkout is at a different commit than the one in the SRM file. The output is the same
on every run. By default only Python is refined (`--languages python`); JavaScript patterns are not Python code.

The best place for this logic is the collector itself. This script can be merged into it later.
