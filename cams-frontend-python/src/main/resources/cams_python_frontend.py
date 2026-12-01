#!/usr/bin/env python3
"""
CAMS code front end for Python.

Reads every .py file below a directory with Python's own `ast` module (standard library only, nothing to install)
and writes the program facts that CAMS needs as JSON:

    python3 cams_python_frontend.py <source directory> <output facts.json>

Facts per method: method id, call sites (called API + line), imports, decorators and the first line.

Method ids: "<module>:<qualified name>", for example "app.views:UserView.get".
    "<module>:<module>"       code at module level (runs at import time)
    "<module>:Cls.<class>"    code in a class body (runs when the class is created)
    nested functions follow Python's __qualname__: "app.views:outer.<locals>.inner"

Call targets use the notation of the CAMS Python SRMs:
    imports and aliases are resolved:     import subprocess as sp; sp.run()   ->  subprocess.run
    "()" marks the result of a call:       sqlite3.connect(db).execute(q)      ->  sqlite3.connect().execute
    simple local variables are followed:   conn = sqlite3.connect(db); conn.execute(q)  ->  sqlite3.connect().execute
    self attributes set in the class:      self.s = requests.Session(); self.s.get(u)  ->  requests.Session().get
    built in functions keep their name:    eval(x)                              ->  eval
    anything that cannot be resolved keeps its text, with "?" for an unknown root:
                                           cursor.execute(q) (cursor unknown)  ->  cursor.execute
The result is deterministic: the same input always gives the same output.
"""
import ast
import builtins
import json
import os
import sys

FORMAT_VERSION = 1
BUILTINS = set(dir(builtins))
SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", "node_modules", "site-packages", ".tox", ".nox",
             "venv", ".venv", "env", ".env", ".mypy_cache", ".pytest_cache"}

UNKNOWN = object()  # a name that is bound, but to a value we cannot resolve (shadows outer names)


def module_name_of(root, path):
    rel = os.path.relpath(path, root)
    parts = rel[:-3].split(os.sep)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) if parts else "__init__"


def is_package(path):
    return os.path.basename(path) == "__init__.py"


class Scope:
    """Names bound in one scope. A value is a resolved string or UNKNOWN."""

    def __init__(self, parent=None):
        self.parent = parent
        self.names = {}

    def bind(self, name, value):
        self.names[name] = value if value is not None else UNKNOWN

    def lookup(self, name):
        scope = self
        while scope is not None:
            if name in scope.names:
                value = scope.names[name]
                return None if value is UNKNOWN else value
            scope = scope.parent
        if name in BUILTINS:
            return name
        return None


class Method:
    def __init__(self, module, qualname, line, params=None, decorators=None):
        self.module = module
        self.qualname = qualname
        self.line = line
        self.params = params or []
        self.decorators = decorators or []
        self.call_sites = []   # (line, col, target)
        self.imports = []      # (line, name)

    def to_json(self):
        call_sites = sorted(self.call_sites, key=lambda c: (c[0], c[1], c[2]))
        return {
            "id": f"{self.module}:{self.qualname}",
            "displaySignature": f"{self.module}:{self.qualname}({', '.join(self.params)})",
            "firstSourceLine": self.line,
            "methodAnnotations": self.decorators,
            "parameterAnnotations": [],
            "callSites": [{"target": t, "line": l} for (l, c, t) in call_sites],
            "imports": [{"name": n, "line": l} for (l, n) in self.imports],
        }


class ModuleAnalyzer:
    def __init__(self, module, package, tree):
        self.module = module
        self.package = package          # package used for relative imports
        self.tree = tree
        self.methods = []
        self.module_scope = Scope()
        self.class_attrs = {}           # class qualname -> {attr: value}
        self.class_methods = {}         # class qualname -> set of method names

    # ---------- resolution ----------
    def resolve(self, node, scope, cls=None):
        """Resolved name of an expression, or None."""
        if isinstance(node, ast.Name):
            return scope.lookup(node.id)
        if isinstance(node, ast.Attribute):
            if cls is not None and isinstance(node.value, ast.Name) and node.value.id == "self":
                attrs = self.class_attrs.get(cls, {})
                if node.attr in attrs:
                    value = attrs[node.attr]
                    return None if value is UNKNOWN else value
                if node.attr in self.class_methods.get(cls, set()):
                    return f"{self.module}.{cls}.{node.attr}"
                return None
            base = self.resolve(node.value, scope, cls)
            return f"{base}.{node.attr}" if base else None
        if isinstance(node, ast.Call):
            func = self.resolve(node.func, scope, cls)
            return f"{func}()" if func else None
        return None

    def text(self, node):
        """Fallback text of a call target that cannot be resolved."""
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return f"{self.text(node.value)}.{node.attr}"
        if isinstance(node, ast.Call):
            return f"{self.text(node.func)}()"
        return "?"

    def target(self, func, scope, cls):
        return self.resolve(func, scope, cls) or self.text(func)

    # ---------- imports ----------
    def absolute_module(self, node):
        if node.level == 0:
            return node.module or ""
        base = self.package.split(".") if self.package else []
        if node.level > 1:
            base = base[: len(base) - (node.level - 1)] if node.level - 1 <= len(base) else []
        if node.module:
            base = base + node.module.split(".")
        return ".".join(p for p in base if p)

    def handle_import(self, node, scope, method):
        if isinstance(node, ast.Import):
            for alias in node.names:
                method.imports.append((node.lineno, alias.name))
                if alias.asname:
                    scope.bind(alias.asname, alias.name)
                else:
                    first = alias.name.split(".")[0]
                    scope.bind(first, first)
        else:
            mod = self.absolute_module(node)
            for alias in node.names:
                if alias.name == "*":
                    method.imports.append((node.lineno, mod))
                    continue
                full = f"{mod}.{alias.name}" if mod else alias.name
                method.imports.append((node.lineno, full))
                scope.bind(alias.asname or alias.name, full)

    # ---------- binding of assignment targets ----------
    def bind_target(self, target, value, scope, cls):
        if isinstance(target, ast.Name):
            scope.bind(target.id, value)
        elif (isinstance(target, ast.Attribute) and cls is not None and isinstance(target.value, ast.Name)
              and target.value.id == "self"):
            attrs = self.class_attrs.setdefault(cls, {})
            # first assignment wins, so the result does not depend on the order of the methods
            attrs.setdefault(target.attr, value if value is not None else UNKNOWN)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self.bind_target(element, None, scope, cls)
        elif isinstance(target, ast.Starred):
            self.bind_target(target.value, None, scope, cls)

    # ---------- calls inside expressions ----------
    def collect_calls(self, node, scope, cls, method):
        if node is None:
            return
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                method.call_sites.append((child.lineno, child.col_offset, self.target(child.func, scope, cls)))

    # ---------- statements ----------
    def run_body(self, stmts, scope, cls, method, qual_prefix):
        for stmt in stmts:
            self.run_stmt(stmt, scope, cls, method, qual_prefix)

    def run_stmt(self, stmt, scope, cls, method, qual_prefix):
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in stmt.decorator_list:
                self.collect_calls(d, scope, cls, method)
            qualname = f"{qual_prefix}{stmt.name}"
            scope.bind(stmt.name, f"{self.module}.{qualname}")
            self.function(stmt, qualname, scope, None)
            return
        if isinstance(stmt, ast.ClassDef):
            for e in list(stmt.bases) + [k.value for k in stmt.keywords] + list(stmt.decorator_list):
                self.collect_calls(e, scope, cls, method)
            qualname = f"{qual_prefix}{stmt.name}"
            scope.bind(stmt.name, f"{self.module}.{qualname}")
            self.klass(stmt, qualname, scope)
            return
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            self.handle_import(stmt, scope, method)
            return
        if isinstance(stmt, ast.Assign):
            self.collect_calls(stmt.value, scope, cls, method)
            value = self.resolve(stmt.value, scope, cls)
            for t in stmt.targets:
                self.collect_calls_in_target(t, scope, cls, method)
                self.bind_target(t, value, scope, cls)
            return
        if isinstance(stmt, ast.AnnAssign):
            self.collect_calls(stmt.value, scope, cls, method)
            self.collect_calls_in_target(stmt.target, scope, cls, method)
            if stmt.value is not None:
                self.bind_target(stmt.target, self.resolve(stmt.value, scope, cls), scope, cls)
            return
        if isinstance(stmt, ast.AugAssign):
            self.collect_calls(stmt.value, scope, cls, method)
            self.collect_calls_in_target(stmt.target, scope, cls, method)
            return
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            self.collect_calls(stmt.iter, scope, cls, method)
            self.bind_target(stmt.target, None, scope, cls)
            self.run_body(stmt.body, scope, cls, method, qual_prefix)
            self.run_body(stmt.orelse, scope, cls, method, qual_prefix)
            return
        if isinstance(stmt, ast.While):
            self.collect_calls(stmt.test, scope, cls, method)
            self.run_body(stmt.body, scope, cls, method, qual_prefix)
            self.run_body(stmt.orelse, scope, cls, method, qual_prefix)
            return
        if isinstance(stmt, ast.If):
            self.collect_calls(stmt.test, scope, cls, method)
            self.run_body(stmt.body, scope, cls, method, qual_prefix)
            self.run_body(stmt.orelse, scope, cls, method, qual_prefix)
            return
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                self.collect_calls(item.context_expr, scope, cls, method)
                if item.optional_vars is not None:
                    self.bind_target(item.optional_vars, self.resolve(item.context_expr, scope, cls), scope, cls)
            self.run_body(stmt.body, scope, cls, method, qual_prefix)
            return
        if isinstance(stmt, ast.Try) or type(stmt).__name__ == "TryStar":
            self.run_body(stmt.body, scope, cls, method, qual_prefix)
            for handler in stmt.handlers:
                self.collect_calls(handler.type, scope, cls, method)
                if handler.name:
                    scope.bind(handler.name, None)
                self.run_body(handler.body, scope, cls, method, qual_prefix)
            self.run_body(stmt.orelse, scope, cls, method, qual_prefix)
            self.run_body(stmt.finalbody, scope, cls, method, qual_prefix)
            return
        if type(stmt).__name__ == "Match":
            self.collect_calls(stmt.subject, scope, cls, method)
            for case in stmt.cases:
                self.collect_calls(case.guard, scope, cls, method)
                self.run_body(case.body, scope, cls, method, qual_prefix)
            return
        # every other statement: all calls in it
        self.collect_calls(stmt, scope, cls, method)

    def collect_calls_in_target(self, target, scope, cls, method):
        # calls can appear in targets, for example x[f()] = 1
        if not isinstance(target, ast.Name):
            self.collect_calls(target, scope, cls, method)

    # ---------- functions and classes ----------
    def params_of(self, node):
        a = node.args
        names = [p.arg for p in getattr(a, "posonlyargs", [])] + [p.arg for p in a.args]
        if a.vararg:
            names.append("*" + a.vararg.arg)
        names += [p.arg for p in a.kwonlyargs]
        if a.kwarg:
            names.append("**" + a.kwarg.arg)
        return names

    def function(self, node, qualname, outer_scope, cls):
        decorators = []
        for d in node.decorator_list:
            target = d.func if isinstance(d, ast.Call) else d
            decorators.append(self.target(target, outer_scope, cls))
        method = Method(self.module, qualname, node.lineno, self.params_of(node), decorators)
        self.methods.append(method)
        scope = Scope(outer_scope)
        for p in self.params_of(node):
            scope.bind(p.lstrip("*"), None)
        self.run_body(node.body, scope, cls, method, f"{qualname}.<locals>.")

    def klass(self, node, qualname, outer_scope):
        body_method = Method(self.module, f"{qualname}.<class>", node.lineno)
        class_scope = Scope(outer_scope)
        methods = []
        for stmt in node.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                methods.append(stmt)
            elif isinstance(stmt, ast.ClassDef):
                self.run_stmt(stmt, class_scope, None, body_method, f"{qualname}.")
            else:
                self.run_stmt(stmt, class_scope, None, body_method, f"{qualname}.")
                # class level attributes are also reachable as self.<name>
                if isinstance(stmt, ast.Assign):
                    value = self.resolve(stmt.value, class_scope, None)
                    for t in stmt.targets:
                        if isinstance(t, ast.Name):
                            self.class_attrs.setdefault(qualname, {}).setdefault(t.id, value if value is not None else UNKNOWN)
        self.class_methods[qualname] = {m.name for m in methods}
        # first pass: collect self.<attr> = ... from all methods (any method may set an attribute another uses)
        for m in methods:
            self.collect_self_attrs(m, qualname, outer_scope)
        if body_method.call_sites or body_method.imports:
            self.methods.append(body_method)
        for m in methods:
            # methods do not see the class scope (Python rule), only the enclosing scope
            self.function(m, f"{qualname}.{m.name}", outer_scope, qualname)

    def collect_self_attrs(self, func, cls, outer_scope):
        scope = Scope(outer_scope)
        for p in self.params_of(func):
            scope.bind(p.lstrip("*"), None)
        for node in ast.walk(func):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                self.handle_import(node, scope, Method("", "", 0))
            elif isinstance(node, ast.Assign):
                value = self.resolve(node.value, scope, None)
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        scope.bind(t.id, value)
                    elif isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                        self.class_attrs.setdefault(cls, {}).setdefault(t.attr, value if value is not None else UNKNOWN)

    # ---------- module ----------
    def analyze(self):
        module_method = Method(self.module, "<module>", 1)
        self.methods.append(module_method)
        # first pass: module level names (functions see the final module scope, as at run time)
        for stmt in self.tree.body:
            self.prebind(stmt)
        self.run_body(self.tree.body, self.module_scope, None, module_method, "")
        return self.methods

    def prebind(self, stmt):
        scope = self.module_scope
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            self.handle_import(stmt, scope, Method("", "", 0))
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            scope.bind(stmt.name, f"{self.module}.{stmt.name}")
        elif isinstance(stmt, ast.Assign):
            value = self.resolve(stmt.value, scope)
            for t in stmt.targets:
                if isinstance(t, ast.Name):
                    scope.bind(t.id, value)
        elif isinstance(stmt, (ast.If, ast.Try)):
            for s in getattr(stmt, "body", []) + getattr(stmt, "orelse", []):
                self.prebind(s)
            for h in getattr(stmt, "handlers", []):
                for s in h.body:
                    self.prebind(s)


def main():
    if len(sys.argv) != 3:
        print("usage: cams_python_frontend.py <source directory> <output facts.json>", file=sys.stderr)
        return 2
    root = os.path.abspath(sys.argv[1])
    out = sys.argv[2]
    units, warnings = [], []

    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for f in sorted(filenames):
            if f.endswith(".py"):
                files.append(os.path.join(dirpath, f))

    for path in sorted(files):
        module = module_name_of(root, path)
        package = module if is_package(path) else module.rpartition(".")[0]
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                tree = ast.parse(fh.read(), filename=path)
        except (SyntaxError, ValueError) as e:
            warnings.append(f"skipped {os.path.relpath(path, root)}: {e.__class__.__name__}: {e}")
            continue
        methods = ModuleAnalyzer(module, package, tree).analyze()
        units.append({
            "name": module,
            "file": os.path.relpath(path, root),
            "methods": [m.to_json() for m in methods],
        })

    facts = {
        "formatVersion": FORMAT_VERSION,
        "frontend": "python-ast",
        "signatureNotation": "python",
        "pythonVersion": sys.version.split()[0],
        "warnings": warnings,
        "units": units,
    }
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(facts, fh, indent=1, sort_keys=False)
    print(f"cams python front end: {len(units)} modules, "
          f"{sum(len(u['methods']) for u in units)} methods, {len(warnings)} warnings", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
