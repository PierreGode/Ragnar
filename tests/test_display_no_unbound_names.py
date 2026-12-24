"""display.py renders on many panels through deeply nested closures. A name
used in one closure but only assigned in a sibling closure is not a syntax
error and compiles fine; it raises NameError only when that panel renders.
`_render_wd_gc9a01` hit exactly this with `font_side`, crashing the wardrive
screen on the round GC9A01 display.

This walks display.py's symbol table and fails if any nested function uses a
name that is neither a local/closure binding, a module-level name, nor a
builtin — i.e. an implicit global that nothing defines.
"""
import builtins
import os
import symtable

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DISPLAY = os.path.join(ROOT, "display.py")

BUILTINS = set(dir(builtins))
# Module dunders are present in every scope of a module.
DUNDERS = {"__file__", "__name__", "__doc__", "__spec__", "__loader__",
           "__package__", "__builtins__", "__dict__"}


def _module_names(top):
    names = set(top.get_identifiers())
    # names imported/defined at module level are visible to every nested scope
    return names


def _walk(table, module_names, path, problems):
    for sym in table.get_symbols():
        if sym.is_global() and not sym.is_assigned():
            name = sym.get_name()
            if name not in module_names and name not in BUILTINS and name not in DUNDERS:
                problems.append(f"{'.'.join(path)}: uses undefined name {name!r}")
    for child in table.get_children():
        _walk(child, module_names, path + [child.get_name()], problems)


def test_display_has_no_implicit_undefined_names():
    top = symtable.symtable(open(DISPLAY).read(), "display.py", "exec")
    problems = []
    for child in top.get_children():
        _walk(child, _module_names(top), [child.get_name()], problems)
    assert not problems, "undefined names in display.py:\n  " + "\n  ".join(sorted(set(problems)))
