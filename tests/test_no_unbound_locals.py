"""No function may read a local name before it first assigns it.

That compiles fine and raises UnboundLocalError when reached. Two shipped:

* display.py, GC9A01 ``_render``: ``font_title = fit(font_title)`` made the
  name local to the closure, so every dashboard frame raised.
* webapp_modern.py, ``sync_all_counts``: a late ``import traceback`` made the
  name local to the whole body, so an earlier except block raised.

Each function is walked in evaluation order (a value before its target); a
name the function binds must not be read first.
"""
import ast
import os
import warnings

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Vendored third-party code, tests, and runtime data are not linted.
SKIP = ("pager_lib", "resources", "python/nrf_sniffer", "tests", "data")
# Already known and still open; listed by name so any new hit still fails.
KNOWN = {
    ("actions/rdp_connector.py", "run_bruteforce", "mac_address"),
    ("actions/rdp_connector.py", "run_bruteforce", "hostname"),
}
FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)


class Order(ast.NodeVisitor):
    """First event (load/store) per name in one function's own scope."""

    def __init__(self):
        self.first, self.bound, self.declared = {}, set(), set()

    def note(self, name, kind, node):
        self.first.setdefault(name, (kind, node.lineno))
        if kind == "store":
            self.bound.add(name)

    def visit_Name(self, n):
        self.note(n.id, "load" if isinstance(n.ctx, ast.Load) else "store", n)

    def visit_Global(self, n):
        self.declared.update(n.names)
    visit_Nonlocal = visit_Global

    def visit_Assign(self, n):
        self.visit(n.value)
        for t in n.targets:
            self.visit(t)

    def visit_AnnAssign(self, n):
        if n.value:
            self.visit(n.value)
            self.visit(n.target)

    def visit_AugAssign(self, n):
        if isinstance(n.target, ast.Name):
            self.note(n.target.id, "load", n)
        self.visit(n.value)
        self.visit(n.target)

    def visit_NamedExpr(self, n):
        self.visit(n.value)
        self.visit(n.target)

    def visit_For(self, n):
        self.visit(n.iter)
        self.visit(n.target)
        for s in n.body + n.orelse:
            self.visit(s)
    visit_AsyncFor = visit_For

    def visit_Import(self, n):
        for a in n.names:
            self.note((a.asname or a.name).split(".")[0], "store", n)
    visit_ImportFrom = visit_Import

    def visit_ExceptHandler(self, n):
        if n.type:
            self.visit(n.type)
        if n.name:
            self.note(n.name, "store", n)
        for s in n.body:
            self.visit(s)

    def visit_FunctionDef(self, n):
        for d in n.decorator_list + n.args.defaults + [d for d in n.args.kw_defaults if d]:
            self.visit(d)
        self.note(n.name, "store", n)
    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, n):
        for d in n.decorator_list + n.bases:
            self.visit(d)
        self.note(n.name, "store", n)

    def visit_Lambda(self, n):
        for d in n.args.defaults:
            self.visit(d)

    def visit_ListComp(self, n):
        self.visit(n.generators[0].iter)   # the only part run in this scope
    visit_SetComp = visit_DictComp = visit_GeneratorExp = visit_ListComp


def _hits(tree):
    for fn in ast.walk(tree):
        if not isinstance(fn, FUNCS):
            continue
        o = Order()
        for stmt in fn.body:
            o.visit(stmt)
        a = fn.args
        params = {p.arg for p in a.posonlyargs + a.args + a.kwonlyargs + [a.vararg, a.kwarg] if p}
        for name in o.bound - o.declared - params:
            kind, line = o.first[name]
            if kind == "load":
                yield fn.name, name, line


def _python_files():
    for d, dirs, files in os.walk(ROOT):
        rel = os.path.relpath(d, ROOT)
        dirs[:] = [x for x in dirs if not x.startswith(".") and x not in ("venv", "node_modules")
                   and os.path.normpath(os.path.join(rel, x)) not in SKIP]
        for f in files:
            if f.endswith(".py"):
                yield os.path.normpath(os.path.join(rel, f))


def test_no_local_read_before_assignment():
    problems, seen = [], 0
    for rel in sorted(_python_files()):
        with open(os.path.join(ROOT, rel), encoding="utf-8") as fh, warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(fh.read())
        seen += 1
        problems += ["%s:%d %s() reads %r before assigning it" % (rel, line, fn, name)
                     for fn, name, line in _hits(tree) if (rel, fn, name) not in KNOWN]
    assert seen > 100
    assert not problems, "\n".join(problems)


@pytest.mark.parametrize("src,expected", [
    ("def outer():\n    font = 1\n    def f():\n        font = g(font)\n", ["font"]),
    ("import tb\ndef f():\n    tb.x()\n    import tb\n", ["tb"]),
    ("def f():\n    n += 1\n", ["n"]),
    ("def f():\n    a = 1\n    a = a + 1\n", []),
    ("def f(a):\n    a = a + 1\n", []),
    ("def f():\n    global G\n    G = G + 1\n", []),
    ("def f(xs):\n    for x in xs:\n        y = x\n", []),
    ("def f(xs):\n    return [x for x in xs]\n", []),
])
def test_scanner_shapes(src, expected):
    assert sorted(name for _, name, _ in _hits(ast.parse(src))) == expected
