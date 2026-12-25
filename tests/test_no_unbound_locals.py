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
import shutil
import subprocess
import warnings

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Vendored third-party code, tests, and runtime data are not linted.
SKIP = ("pager_lib", "resources", "python/nrf_sniffer", "tests", "data")
# Git-ignored trees that hold other projects' Python on a working box (tools/ gets
# AirSnitch's hostap sources, some of them Python 2). In a git checkout every ignored
# path is left out already; this list covers an install without git.
IGNORED = ("tools",)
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


def _skipped(rel):
    return any(rel == s or rel.startswith(s + os.sep) for s in SKIP)


def _git_python_files(root):
    """Tracked files plus new ones .gitignore lets in; None when root is not a git
    checkout (or git is missing)."""
    try:
        out = subprocess.run(["git", "-c", "safe.directory=*", "-C", root, "ls-files", "-z",
                              "--cached", "--others", "--exclude-standard", "--", "*.py"],
                             capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return [os.path.normpath(p) for p in out.decode("utf-8", "surrogateescape").split("\0") if p]


def _python_files(root=ROOT):
    """Ragnar's own Python. In a git checkout: what git tracks or would add, so nothing
    .gitignore excludes is read. Without git: the tree, less SKIP and IGNORED."""
    listed = _git_python_files(root)
    if listed is not None:
        for rel in sorted(set(listed)):
            if not _skipped(rel) and os.path.isfile(os.path.join(root, rel)):
                yield rel
        return
    for d, dirs, files in os.walk(root):
        rel = os.path.relpath(d, root)
        dirs[:] = [x for x in dirs if not x.startswith(".") and x not in ("venv", "node_modules")
                   and os.path.normpath(os.path.join(rel, x)) not in SKIP + IGNORED]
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


def _tree(root):
    """A checkout-like tree: own code, a git-ignored tools/ with Python 2 in it, a
    skipped data/ file, and a file under a skipped name that is only a prefix match."""
    for rel, text in (("own.py", "def f():\n    return 1\n"),
                      ("pkg/mod.py", "x = 1\n"),
                      ("tools/airsnitch/py2.py", 'print "python 2"\n'),
                      ("data/runtime.py", "y = 2\n"),
                      ("database.py", "z = 3\n"),
                      (".gitignore", "tools/\n")):
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_checkout_lists_only_what_git_would_keep(tmp_path):
    _tree(str(tmp_path))
    subprocess.run(["git", "-C", str(tmp_path), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "add", "own.py", ".gitignore"], check=True)
    # own.py tracked, pkg/mod.py and database.py new but not ignored, tools/ ignored,
    # data/ skipped by name.
    assert sorted(_python_files(str(tmp_path))) == ["database.py", "own.py",
                                                    os.path.join("pkg", "mod.py")]


def test_tree_without_git_leaves_out_ignored_tools(tmp_path, monkeypatch):
    # git must not find a checkout above tmp_path either.
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    _tree(str(tmp_path))
    assert _git_python_files(str(tmp_path)) is None
    assert sorted(_python_files(str(tmp_path))) == ["database.py", "own.py",
                                                    os.path.join("pkg", "mod.py")]
