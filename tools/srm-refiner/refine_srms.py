#!/usr/bin/env python3
"""
Refines an SRM collection file (srms_all.json) without any guessing.

Problem: the collector takes one call out of a Semgrep pattern. When the receiver of that call is a Semgrep
placeholder ($G in "$G.get(...)"), it writes "*.get". The rule itself often says what the placeholder is, for
example with "pattern-inside: $G = globals()". That part is lost, and "*.get" then matches every dict lookup.

This script reads the original Semgrep rule of every such SRM and fills in the placeholders from the rule:

  * an assignment in the same pattern            $A = re.compile(...) ... $A.$METHOD(...)
  * an assignment in a pattern-inside            pattern-inside: $G = globals()
  * a "with" in a pattern-inside                 with $CONN.cursor(...) as $CUR:
  * metavariable-pattern with plain names        $METHOD is chmod, lchmod or fchmod
  * metavariable-regex                           kept as a regular expression (left anchored, like Semgrep)

Placeholders that are bound by other placeholders are resolved again ($CUR = $CONN.cursor(), $CONN =
psycopg2.connect()). Only constraints that apply to the pattern are used: the pattern itself and the
"patterns" blocks around it. A placeholder that the rule does not pin down stays a wildcard.

Every SRM also gets a "precision" label, computed from its final API by fixed rules:

  EXACT             a fully named API (psycopg2.connect().cursor().execute, os.chmod)
  MEMBER_WILDCARD   the module or object is named, the member is not (subprocess.*, re.compile().*)
  PARTIAL_RECEIVER  the receiver is partly known (*.objects.create, *.dbsession.query().join, a rule regex)
  NAME_ONLY         only the method name is known (*.get, *.join, *.write)
  BUILTIN_CONDITIONAL  a Python built in (open, float, bool) that no rule flags on its own: every piece of evidence
                    is a taint sink, a pattern with constrained arguments, or a pattern with other conditions
                    (pattern-inside, other statements). Bandit and CodeQL evidence counts as unconditional.

Input:  srms_all.json and a checkout of semgrep-rules at the commit named in the file ("about.sources").
Output: the same format with refined SRMs, the precision field, and a "refinement" note on moved evidence.
New kind: "call_regex" (field "regex", a Java compatible regular expression on the full call name).

Usage:
  python3 refine_srms.py srms_all.json --semgrep-rules <semgrep-rules checkout> -o srms_all.refined.json
"""

import argparse
import ast
import builtins
import copy
import itertools
import json
import os
import re
import subprocess
import sys

import warnings

import yaml

warnings.filterwarnings("ignore", category=SyntaxWarning)

PRECISIONS = ["EXACT", "MEMBER_WILDCARD", "PARTIAL_RECEIVER", "NAME_ONLY", "BUILTIN_CONDITIONAL"]

# Same list as SrmCollectionProvider.PYTHON_BUILTINS in CAMS.
PYTHON_BUILTINS = {
    "abs", "aiter", "all", "anext", "any", "ascii", "bin", "bool", "breakpoint", "bytearray", "bytes",
    "callable", "chr", "classmethod", "compile", "complex", "delattr", "dict", "dir", "divmod", "enumerate",
    "eval", "exec", "filter", "float", "format", "frozenset", "getattr", "globals", "hasattr", "hash", "help",
    "hex", "id", "input", "int", "isinstance", "issubclass", "iter", "len", "list", "locals", "map", "max",
    "memoryview", "min", "next", "object", "oct", "open", "ord", "pow", "print", "property", "range", "repr",
    "reversed", "round", "set", "setattr", "slice", "sorted", "staticmethod", "str", "sum", "super", "tuple",
    "type", "vars", "zip", "__import__"}

MV = re.compile(r"\$(\.\.\.)?([A-Z_][A-Z0-9_]*)")
MAX_DEPTH = 5
MAX_ALTERNATIVES = 32

# Tokens inside a template string. A template is the call name in CAMS notation where some parts are still
# unknown. "*" is an unknown part. Regex parts are written as \x00r<regex>\x00 (whole receiver) or
# \x00m<regex>\x00 (one name part).
RE_TOKEN = re.compile("\x00([rm])(.*?)\x00", re.S)


# ---------------------------------------------------------------------------------------------------------------------
# Semgrep pattern code to CAMS notation
# ---------------------------------------------------------------------------------------------------------------------

def to_python(code):
    """Semgrep pattern code to code that the Python parser accepts."""
    code = re.sub(r"<\.\.\.(.*?)\.\.\.>", r"(\1)", code, flags=re.S)
    return MV.sub(lambda m: ("__mvs_" if m.group(1) else "__mv_") + m.group(2), code)


def parse_pattern(code):
    """All statements of a pattern that the Python parser accepts (whole pattern first, then line by line)."""
    text = to_python(code)
    for candidate in (text, "\n".join(line.strip() for line in text.splitlines())):
        try:
            return ast.parse(candidate).body
        except SyntaxError:
            pass
    body = []
    for line in text.splitlines():
        line = line.strip().rstrip(":")
        if not line:
            continue
        try:
            body.extend(ast.parse(line).body)
        except SyntaxError:
            if line.startswith("with "):
                try:
                    body.extend(ast.parse(line + ":\n  ...").body)
                except SyntaxError:
                    pass
    return body


def notation(node):
    """CAMS notation of an expression ("psycopg2.connect().cursor"), placeholders as $NAME. None if it has no name."""
    if isinstance(node, ast.Name):
        if node.id.startswith("__mv_"):
            return "$" + node.id[5:]
        if node.id.startswith("__mvs_"):
            return None
        return node.id
    if isinstance(node, ast.Attribute):
        base = notation(node.value)
        if base is None:
            return None
        attr = "$" + node.attr[5:] if node.attr.startswith("__mv_") else node.attr
        return base + "." + attr
    if isinstance(node, ast.Call):
        base = notation(node.func)
        return None if base is None else base + "()"
    return None


def call_name(call):
    """Name of a called function in CAMS notation; a receiver without a name (a string literal) becomes '?'."""
    func = call.func
    name = notation(func)
    if name is not None:
        return name
    if isinstance(func, ast.Attribute):
        attr = "$" + func.attr[5:] if func.attr.startswith("__mv_") else func.attr
        return "?." + attr
    return None


def free_argument(node):
    """True for an argument that accepts anything: '...', a placeholder, *$X or **$X."""
    if isinstance(node, ast.Constant) and node.value is Ellipsis:
        return True
    if isinstance(node, ast.Name) and (node.id.startswith("__mv_") or node.id.startswith("__mvs_")):
        return True
    if isinstance(node, ast.Starred):
        return free_argument(node.value)
    return False


def calls_in(statements):
    for statement in statements:
        for node in ast.walk(statement):
            if isinstance(node, ast.Call):
                yield node


def bindings_in(statements):
    """Placeholder bindings in statements: $X = expr and 'with expr as $X'."""
    result = {}
    for statement in statements:
        for node in ast.walk(statement):
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = notation(node.targets[0])
                value = notation(node.value)
                if target and target.startswith("$") and "." not in target and value is not None:
                    result.setdefault(target, value)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        target = notation(item.optional_vars)
                        value = notation(item.context_expr)
                        if target and target.startswith("$") and "." not in target and value is not None:
                            result.setdefault(target, value)
    return result


def star_form(name):
    """'$G.get' -> '*.get', '?.format' -> '*.format': the form the collector wrote."""
    return re.sub(r"\$[A-Z_][A-Z0-9_]*|^\?", "*", name)


# ---------------------------------------------------------------------------------------------------------------------
# Walking a Semgrep rule
# ---------------------------------------------------------------------------------------------------------------------

def positive_patterns(item, context, taint_part=None):
    """
    Yields (pattern code, context, taint part) for every positive pattern below 'item'. The context is the list of
    'patterns' blocks (conjunctions) around the pattern; their other items constrain the pattern.
    """
    if isinstance(item, str):
        yield item, context, taint_part
        return
    if not isinstance(item, dict):
        return
    for key in ("pattern", "pattern-inside"):
        if isinstance(item.get(key), str):
            yield item[key], context, taint_part
    if isinstance(item.get("patterns"), list):
        block = item["patterns"]
        for child in block:
            yield from positive_patterns(child, context + [block], taint_part)
    if isinstance(item.get("pattern-either"), list):
        for child in item["pattern-either"]:
            yield from positive_patterns(child, context, taint_part)
    for part in ("pattern-sinks", "pattern-sources", "pattern-sanitizers", "pattern-propagators"):
        if isinstance(item.get(part), list):
            for child in item[part]:
                yield from positive_patterns(child, context, part)


def binds(item, mv):
    """Values that a pattern-inside item (or a pattern-either of them) gives to placeholder mv; None if not all do."""
    if not isinstance(item, dict):
        return None
    if isinstance(item.get("pattern-inside"), str):
        value = bindings_in(parse_pattern(item["pattern-inside"])).get(mv)
        return [value] if value else None
    if isinstance(item.get("patterns"), list):
        for child in item["patterns"]:
            values = binds(child, mv)
            if values:
                return values
        return None
    if isinstance(item.get("pattern-either"), list):
        values = []
        for child in item["pattern-either"]:
            child_values = binds(child, mv)
            if not child_values:
                return None  # in this alternative the placeholder can be anything
            values.extend(child_values)
        return values
    return None


def simple_names(item):
    """Plain names of a metavariable-pattern ('chmod', 'flask.Flask()'); None if any pattern is not a plain name."""
    if isinstance(item, dict) and isinstance(item.get("pattern"), str):
        body = parse_pattern(item["pattern"])
        if len(body) == 1 and isinstance(body[0], ast.Expr):
            name = notation(body[0].value)
            if name and "$" not in name:
                return [name]
        return None
    if isinstance(item, dict) and isinstance(item.get("pattern-either"), list):
        names = []
        for child in item["pattern-either"]:
            child_names = simple_names(child)
            if child_names is None:
                return None
            names.extend(child_names)
        return names
    if isinstance(item, dict) and isinstance(item.get("patterns"), list) and len(item["patterns"]) == 1:
        return simple_names(item["patterns"][0])
    return None


def constraints(mv, context, own_bindings):
    """
    What the rule says about placeholder mv: ('bind', [values]), ('regex', regex) or None. Bindings in the pattern
    itself win, then pattern-inside, then metavariable-pattern, then metavariable-regex.
    """
    if mv in own_bindings:
        origin = ("name given by the collector" if mv in own_bindings.get("__collector__", ())
                  else "assignment in the pattern")
        return "bind", [own_bindings[mv]], origin
    for block in reversed(context):
        for item in block:
            values = binds(item, mv)
            if values:
                return "bind", values, "pattern-inside"
    for block in reversed(context):
        for item in block:
            if isinstance(item, dict) and isinstance(item.get("metavariable-pattern"), dict):
                spec = item["metavariable-pattern"]
                if spec.get("metavariable") == mv:
                    names = simple_names(spec)
                    if names:
                        return "bind", names, "metavariable-pattern"
    for block in reversed(context):
        for item in block:
            if isinstance(item, dict) and isinstance(item.get("metavariable-regex"), dict):
                spec = item["metavariable-regex"]
                if spec.get("metavariable") == mv and isinstance(spec.get("regex"), str):
                    return "regex", spec["regex"], "metavariable-regex"
    return None


def resolve(template, context, own_bindings, depth=0, notes=None):
    """All alternatives of a template with its placeholders filled in as far as the rule allows."""
    match = re.search(r"\$[A-Z_][A-Z0-9_]*", template)
    if match is None:
        return [template]
    mv = match.group(0)
    at_start = match.start() == 0
    before, after = template[:match.start()], template[match.end():]

    found = constraints(mv, context, own_bindings) if depth < MAX_DEPTH else None
    if found is None:
        replacements = ["*"]
    elif found[0] == "bind":
        replacements = []
        for value in found[1]:
            if at_start or ("." not in value and "(" not in value):
                replacements.extend(resolve(value, context, own_bindings, depth + 1, notes))
            else:
                replacements.append("*")  # a whole expression as one name part: not representable
        if notes is not None:
            notes.append(f"{mv} from {found[2]}: {', '.join(dict.fromkeys(found[1]))}")
    else:
        replacements = ["\x00" + ("r" if at_start else "m") + found[1] + "\x00"]
        if notes is not None:
            notes.append(f"{mv} from {found[2]}: {found[1]}")

    results = []
    for replacement in replacements:
        for rest in resolve(after, context, own_bindings, depth, notes):
            results.append(before + replacement + rest)
            if len(results) >= MAX_ALTERNATIVES:
                return results
    return results


# ---------------------------------------------------------------------------------------------------------------------
# Templates to SRMs and precision
# ---------------------------------------------------------------------------------------------------------------------

def has_regex(template):
    return "\x00" in template


def display(template):
    """Readable API for a template with regex parts: {re:...}."""
    return RE_TOKEN.sub(lambda m: "{re:" + m.group(2) + "}", template)


def scoped_flags(regex):
    """A leading inline flag group '(?i)x' becomes '(?i:x)', so it can stand inside a larger regex."""
    match = re.match(r"\(\?([a-zA-Z]+)\)", regex)
    return f"(?{match.group(1)}:{regex[match.end():]})" if match else regex


def to_java_regex(template):
    """
    Full match regex on the call name. '*' at the start: any receiver; other '*': one name part.
    Receiver regex: left anchored on the receiver (Semgrep semantics). Member regex: left anchored on one part.
    """
    out = []
    tokens = RE_TOKEN.split(template)
    # split gives: text, kind, regex, text, kind, regex, ...
    for index in range(0, len(tokens), 3):
        text = tokens[index]
        for position, char in enumerate(text):
            if char == "*":
                out.append(".+" if (index == 0 and position == 0) else "[^.()]+")
            else:
                out.append(re.escape(char) if char not in "_" else char)
        if index + 2 < len(tokens):
            kind, regex = tokens[index + 1], tokens[index + 2]
            regex = scoped_flags(regex)
            if kind == "r":
                out.append("(?=(?:" + regex + ")).+")
            else:
                out.append("(?=(?:" + regex + "))[^.()]+")
    return "".join(out)


def precision_of(api, kind, language, evidence_unconditional):
    if kind == "import":
        return "EXACT"
    if kind == "call_regex":
        return "PARTIAL_RECEIVER" if api.startswith("{re:") else "MEMBER_WILDCARD"
    if "*" not in api:
        if (language == "python" and kind == "call" and api in PYTHON_BUILTINS and not evidence_unconditional):
            return "BUILTIN_CONDITIONAL"
        return "EXACT"
    if api.startswith("*."):
        rest = api[2:]
        return "NAME_ONLY" if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", rest) else "PARTIAL_RECEIVER"
    if api.startswith("*"):
        return "NAME_ONLY"
    return "MEMBER_WILDCARD"


# ---------------------------------------------------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------------------------------------------------

class RuleStore:
    def __init__(self, root):
        self.root = root
        self.cache = {}

    def rule(self, evidence):
        how = evidence.get("how_found", "")
        path = how.rsplit(", ", 1)[-1].strip() if ", " in how else None
        if not path or not path.endswith((".yaml", ".yml")):
            return None
        if path not in self.cache:
            full = os.path.join(self.root, path)
            try:
                with open(full, encoding="utf-8") as handle:
                    self.cache[path] = yaml.safe_load(handle).get("rules", [])
            except (OSError, yaml.YAMLError):
                self.cache[path] = []
        wanted = evidence.get("rule_name") or evidence["rule_id"].rsplit(".", 1)[-1]
        for rule in self.cache[path]:
            if rule.get("id") == wanted:
                return rule
        return None


def name_regex(name):
    """
    Regex that matches the collector form of a call name. Each placeholder becomes a named group; the collector
    wrote '*' for it, or already a fixed name ($LOGGER_CALL written as 'error').
    """
    out, groups, position = [], [], 0
    for match in re.finditer(r"\$[A-Z_][A-Z0-9_]*|^\?", name):
        out.append(re.escape(name[position:match.start()]))
        group = f"g{len(groups)}"
        groups.append((group, match.group(0)))
        if match.group(0) == "?":
            out.append(f"(?P<{group}>\\*)")  # a receiver without a name (string literal): only '*'
        elif match.start() == 0:
            out.append(f"(?P<{group}>.+?)")
        else:
            out.append(f"(?P<{group}>\\*|[^.()]+)")
        position = match.end()
    out.append(re.escape(name[position:]))
    return re.compile("".join(out)), groups


def occurrences(rule, api):
    """
    Every call in the rule's positive patterns whose collector form is 'api'.
    Yields (call name, context, bindings, call node, taint part, pattern code, statements). Placeholders that the
    collector already wrote as a fixed name are bound to that name.
    """
    for code, context, taint_part in positive_patterns(rule, []):
        statements = parse_pattern(code)
        own = bindings_in(statements)
        for call in calls_in(statements):
            name = call_name(call)
            if name is None:
                continue
            regex, groups = name_regex(name)
            match = regex.fullmatch(api)
            if match is None:
                continue
            bound = dict(own)
            bound["__collector__"] = set()
            for group, mv in groups:
                value = match.group(group)
                if value != "*" and mv != "?":
                    bound[mv] = value
                    bound["__collector__"].add(mv)
            yield name, context, bound, call, taint_part, code, statements


def is_positive(item):
    return isinstance(item, str) or (isinstance(item, dict) and any(
        k in item for k in ("pattern", "pattern-inside", "pattern-either", "patterns")))


def unconditional(evidence, rule, api):
    """
    Evidence that flags every call of a built in: Bandit, CodeQL, or a search rule where the call is the whole
    pattern, its arguments are free, and no other positive pattern (pattern-inside, ...) constrains it.
    """
    if evidence["source"] in ("bandit", "codeql"):
        return True
    if rule is None or rule.get("mode") == "taint":
        return False
    for name, context, _, call, _, code, statements in occurrences(rule, api):
        alone = len(statements) == 1 and isinstance(statements[0], ast.Expr) and statements[0].value is call
        free = all(free_argument(a) for a in call.args) and all(free_argument(k.value) for k in call.keywords)
        others = [item for block in context for item in block
                  if is_positive(item) and not (isinstance(item, dict) and item.get("pattern") == code)]
        if alone and free and not others:
            return True
    return False


def refine_evidence(evidence, rule, api):
    """New APIs for one piece of evidence: list of (template, note). Empty if nothing was gained."""
    results = []
    for name, context, own, call, taint_part, _, _ in occurrences(rule, api):
        notes = []
        for template in resolve(name.replace("?.", "\x01."), context, own, notes=notes):
            template = template.replace("\x01", "*")
            results.append((template, "; ".join(dict.fromkeys(notes))))
    unique = {}
    for template, note in results:
        unique.setdefault(template, note)
    if not unique or set(unique) == {api}:
        return []
    return list(unique.items())


def semgrep_commit(path):
    try:
        return subprocess.run(["git", "-C", path, "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("srms", help="srms_all.json")
    parser.add_argument("--semgrep-rules", required=True, help="checkout of semgrep-rules")
    parser.add_argument("-o", "--output", required=True, help="output file")
    parser.add_argument("--languages", default="python", help="languages to refine (comma separated)")
    args = parser.parse_args()

    with open(args.srms, encoding="utf-8") as handle:
        data = json.load(handle)

    expected = data.get("about", {}).get("sources", {}).get("semgrep", {}).get("commit")
    actual = semgrep_commit(args.semgrep_rules)
    if expected and actual and expected != actual:
        sys.exit(f"semgrep-rules is at {actual}, but the SRM file was collected at {expected}. "
                 f"Run: git -C {args.semgrep_rules} checkout {expected}")

    store = RuleStore(args.semgrep_rules)
    languages = set(args.languages.split(","))
    catalog = data.get("cwe_catalog", {})

    def cwe_object(cwe_id, known):
        if cwe_id in known:
            return known[cwe_id]
        entry = catalog.get(cwe_id, {})
        number = cwe_id.split("-")[-1]
        return {"id": cwe_id, "name": entry.get("name", ""), "type": entry.get("type", "weakness"),
                "url": f"https://cwe.mitre.org/data/definitions/{number}.html"}

    output = []            # list of SRM dicts, in order
    by_id = {}
    moved = 0
    refined_from = {}

    def add(srm):
        if srm["id"] in by_id:
            target = by_id[srm["id"]]
            keys = {(e["source"], e["rule_id"], e.get("pattern")) for e in target["evidence"]}
            for e in srm["evidence"]:
                if (e["source"], e["rule_id"], e.get("pattern")) not in keys:
                    target["evidence"].append(e)
            ids = {c["id"] for c in target["cwes"]}
            target["cwes"].extend(c for c in srm["cwes"] if c["id"] not in ids)
            target["found_by"] = sorted({e["source"] for e in target["evidence"]})
            for old in srm.get("refined_from", []):
                target.setdefault("refined_from", [])
                if old not in target["refined_from"]:
                    target["refined_from"].append(old)
        else:
            by_id[srm["id"]] = srm
            output.append(srm)

    # existing entries first, so that refined APIs that already exist are merged into them
    originals = [copy.deepcopy(srm) for srm in data["srms"]]
    pending = []
    for srm in originals:
        if srm["language"] in languages and "*" in srm["api"] and srm["kind"] == "call_pattern":
            pending.append(srm)
        else:
            add(srm)

    for srm in pending:
        known_cwes = {c["id"]: c for c in srm["cwes"]}
        keep, new_entries = [], {}
        for evidence in srm["evidence"]:
            rule = store.rule(evidence) if evidence["source"] == "semgrep" else None
            refined = refine_evidence(evidence, rule, srm["api"]) if rule else []
            if not refined:
                keep.append(evidence)
                continue
            moved += 1
            for template, note in refined:
                if template == srm["api"]:
                    keep.append(evidence)
                    continue
                kind = "call_regex" if has_regex(template) else ("call_pattern" if "*" in template else "call")
                api = display(template)
                entry = new_entries.setdefault(api, {
                    "id": f"{srm['language']}:{api}", "language": srm["language"], "api": api, "kind": kind,
                    "cwes": [], "found_by": [], "evidence": [], "refined_from": [srm["api"]]})
                if kind == "call_regex":
                    entry["regex"] = to_java_regex(template)
                item = dict(evidence)
                item["refinement"] = f"refined from {srm['api']}: {note}"
                entry["evidence"].append(item)
                for cwe_id in evidence.get("rule_cwes", []):
                    if cwe_id not in {c["id"] for c in entry["cwes"]}:
                        entry["cwes"].append(cwe_object(cwe_id, known_cwes))
        for entry in new_entries.values():
            entry["found_by"] = sorted({e["source"] for e in entry["evidence"]})
            if not entry["cwes"]:
                entry["cwes"] = list(srm["cwes"])
            refined_from.setdefault(srm["api"], []).append(entry["api"])
        if keep:
            srm["evidence"] = keep
            srm["found_by"] = sorted({e["source"] for e in keep})
            kept_cwes = {c for e in keep for c in e.get("rule_cwes", [])}
            if kept_cwes:
                srm["cwes"] = [c for c in srm["cwes"] if c["id"] in kept_cwes] or srm["cwes"]
            add(srm)
        for entry in new_entries.values():
            add(entry)

    # precision for every SRM
    for srm in output:
        free = False
        if srm["language"] == "python" and srm["kind"] == "call" and srm["api"] in PYTHON_BUILTINS:
            free = any(unconditional(e, store.rule(e) if e["source"] == "semgrep" else None, srm["api"])
                       for e in srm["evidence"])
        srm["precision"] = precision_of(srm["api"], srm["kind"], srm["language"], free)

    data["srms"] = output

    # counts
    counts = data.get("counts", {})
    counts["srms"] = len(output)
    counts["per_language"] = {lang: sum(1 for s in output if s["language"] == lang)
                              for lang in dict.fromkeys(s["language"] for s in output)}
    counts["per_source"] = {src: sum(1 for s in output if src in s["found_by"])
                            for src in sorted({f for s in output for f in s["found_by"]})}
    counts["per_kind"] = {k: sum(1 for s in output if s["kind"] == k)
                          for k in dict.fromkeys(s["kind"] for s in output)}
    counts["found_by_2_or_more_sources"] = sum(1 for s in output if len(s["found_by"]) >= 2)
    counts["without_any_cwe"] = sum(1 for s in output if not s["cwes"])
    counts["distinct_cwes"] = len({c["id"] for s in output for c in s["cwes"]})
    counts["per_precision"] = {p: sum(1 for s in output if s["precision"] == p) for p in PRECISIONS}
    data["counts"] = counts
    if isinstance(data.get("cwes"), list):
        per_cwe = {}
        for s in output:
            for c in s["cwes"]:
                per_cwe[c["id"]] = per_cwe.get(c["id"], 0) + 1
        for entry in data["cwes"]:
            entry["srms"] = per_cwe.get(entry["id"], 0)

    data.setdefault("about", {})["refinement"] = {
        "tool": "CAMS tools/srm-refiner/refine_srms.py",
        "semgrep_rules_commit": actual or expected,
        "languages": sorted(languages),
        "what": "Semgrep placeholders in call_pattern SRMs filled in from the rule itself (pattern-inside, "
                "assignments, metavariable-pattern, metavariable-regex). Every SRM has a precision field.",
        "precision": {
            "EXACT": "fully named API",
            "MEMBER_WILDCARD": "module or object named, member not",
            "PARTIAL_RECEIVER": "receiver partly known",
            "NAME_ONLY": "only the method name is known",
            "BUILTIN_CONDITIONAL": "Python built in that rules flag only under extra conditions"},
        "evidence_moved": moved,
        "refined": dict(sorted(refined_from.items())),
    }

    with open(args.output, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)
        handle.write("\n")

    print(f"{len(output)} SRMs, {moved} pieces of evidence refined")
    for precision in PRECISIONS:
        print(f"  {precision:17} {counts['per_precision'][precision]}")


if __name__ == "__main__":
    main()
