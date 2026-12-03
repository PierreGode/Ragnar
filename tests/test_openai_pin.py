"""openai stays on 2.x everywhere Ragnar installs it.

openai 3.x (with httpx2) broke every AI call on 2026-12-03 ("process() takes no keyword arguments")
after an update upgraded it from the unbounded `openai>=2.0.0`. requirements.txt and the self-heal
installs in the installer and both updaters must carry the same upper bound."""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = "openai>=2.0.0,<3"


def _read(p):
    return open(os.path.join(ROOT, p)).read()


def test_requirements_pin_below_3():
    lines = [ln.split("#")[0].strip() for ln in _read("requirements.txt").splitlines()]
    assert SPEC in lines


def test_every_install_line_uses_the_same_bound():
    for f in ("install_ragnar.sh", "update_ragnar.sh", "scripts/post_update.sh"):
        specs = re.findall(r"""pip3? install[^\n]*?["']?(openai[^"'\s|]*)""", _read(f))
        assert specs, f"{f}: no openai install line found"
        assert all(s == SPEC for s in specs), f"{f}: {specs}"
