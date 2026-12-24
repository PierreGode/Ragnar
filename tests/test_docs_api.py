"""Offline tests for the read-only wiki endpoints (/api/docs).

The docs_service tests are pure filesystem tests. The route tests use the
Flask test client and skip if webapp_modern cannot be imported in this
environment.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import docs_service as ds  # noqa: E402


@pytest.fixture
def docs_dir(tmp_path):
    d = tmp_path / "docs"
    d.mkdir()
    (d / "watchtower.md").write_text(
        "# Watchtower — one pane\n\n"
        "Watchtower gathers **alerts** from every [watcher](watch.md) into `one` place.\n"
        "It keeps going.\n\nMore text.\n",
        encoding="utf-8",
    )
    (d / "no-title.md").write_text("Just a paragraph here.\n", encoding="utf-8")
    (d / "h2-only.md").write_text("## Second level title\n\nBody.\n", encoding="utf-8")
    (d / "notes.txt").write_text("not markdown", encoding="utf-8")
    (d / "sub").mkdir()
    (d / "sub" / "nested.md").write_text("# Nested", encoding="utf-8")
    (tmp_path / "secret.md").write_text("# Secret outside docs", encoding="utf-8")
    return d


def test_list_only_top_level_markdown(docs_dir):
    slugs = sorted(x["slug"] for x in ds.list_docs(docs_dir))
    assert slugs == ["h2-only", "no-title", "watchtower"]


def test_list_fields_title_summary_category(docs_dir):
    docs = {x["slug"]: x for x in ds.list_docs(docs_dir)}
    wt = docs["watchtower"]
    assert wt["title"] == "Watchtower — one pane"
    assert wt["summary"] == "Watchtower gathers alerts from every watcher into one place. It keeps going."
    assert wt["category"] == "Defense & Alerts"
    assert wt["size"] > 0 and wt["updated"].endswith("+00:00")
    assert docs["no-title"]["title"] == "No title"
    assert docs["h2-only"]["title"] == "Second level title"


def test_summary_trimmed_to_about_160_chars():
    text = "# T\n\n" + ("word " * 100)
    s = ds.extract_summary(text)
    assert len(s) <= 161 and s.endswith("…")


def test_summary_skips_code_lists_and_tables():
    text = "# T\n\n```\ncode line\n```\n\n- item\n\n| a | b |\n\nReal paragraph.\n"
    assert ds.extract_summary(text) == "Real paragraph."


def test_categories_are_known():
    for doc in ds.list_docs():
        assert doc["category"] in ds.CATEGORIES


def test_get_doc(docs_dir):
    doc = ds.get_doc("watchtower", docs_dir)
    assert doc["slug"] == "watchtower"
    assert doc["markdown"].startswith("# Watchtower")
    assert doc["category"] == "Defense & Alerts"


@pytest.mark.parametrize("slug", [
    "../secret", "..", ".", "sub/nested", "sub%2Fnested", "watchtower.md",
    "a\\b", "/etc/passwd", "", "bad slug", "x;y",
])
def test_rejects_traversal_and_bad_slugs(docs_dir, slug):
    with pytest.raises(ds.DocError) as ei:
        ds.get_doc(slug, docs_dir)
    assert ei.value.status in (400, 404)


def test_rejects_non_markdown(docs_dir):
    with pytest.raises(ds.DocError):
        ds.get_doc("notes", docs_dir)


def test_missing_is_404(docs_dir):
    with pytest.raises(ds.DocError) as ei:
        ds.get_doc("does-not-exist", docs_dir)
    assert ei.value.status == 404


def test_rejects_symlink_file(docs_dir, tmp_path):
    link = docs_dir / "leak.md"
    try:
        link.symlink_to(tmp_path / "secret.md")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unsupported")
    with pytest.raises(ds.DocError):
        ds.get_doc("leak", docs_dir)
    assert "leak" not in [x["slug"] for x in ds.list_docs(docs_dir)]


def test_rejects_symlink_inside_docs_too(docs_dir):
    link = docs_dir / "alias.md"
    try:
        link.symlink_to(docs_dir / "watchtower.md")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unsupported")
    with pytest.raises(ds.DocError):
        ds.get_doc("alias", docs_dir)


def test_symlink_to_directory_rejected(docs_dir, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x.md").write_text("# x")
    link = docs_dir / "dirlink.md"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unsupported")
    with pytest.raises(ds.DocError):
        ds.get_doc("dirlink", docs_dir)


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #
try:
    import webapp_modern as webapp
except Exception as exc:  # pragma: no cover
    webapp = None
    _IMPORT_ERR = exc

needs_app = pytest.mark.skipif(webapp is None, reason="webapp_modern unimportable here")


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(webapp.auth_mgr, "is_configured", lambda: False)
    return webapp.app.test_client()


@needs_app
def test_route_list(client):
    r = client.get("/api/docs")
    assert r.status_code == 200
    data = r.get_json()
    assert data["success"] is True
    assert data["count"] == len(data["docs"]) >= 90
    assert {"slug", "title", "summary", "category", "size", "updated"} <= set(data["docs"][0])


@needs_app
def test_route_get(client):
    r = client.get("/api/docs/watchtower")
    assert r.status_code == 200
    data = r.get_json()
    assert data["slug"] == "watchtower" and "Watchtower" in data["markdown"]


@needs_app
@pytest.mark.parametrize("path,codes", [
    ("/api/docs/..%2F..%2Fwebapp_modern", (400, 404)),
    ("/api/docs/%2e%2e", (400, 404)),
    ("/api/docs/watchtower.md", (400,)),
    ("/api/docs/nope-not-here", (404,)),
])
def test_route_rejects(client, path, codes):
    r = client.get(path)
    assert r.status_code in codes


@needs_app
def test_route_requires_auth_when_configured(monkeypatch):
    monkeypatch.setattr(webapp.auth_mgr, "is_configured", lambda: True)
    c = webapp.app.test_client()
    r = c.get("/api/docs")
    assert r.status_code == 401
    r = c.get("/api/docs/watchtower")
    assert r.status_code == 401

# ------------------------------------------------------- glossary / ? help
def _glossary():
    import json
    with open(os.path.join(ds.REPO_ROOT if hasattr(ds, "REPO_ROOT") else os.path.join(os.path.dirname(__file__), ".."),
                          "web", "glossary.json"), encoding="utf-8") as fh:
        return json.load(fh)


def test_glossary_guide_slugs_exist():
    g = _glossary()
    slugs = {d["slug"] for d in ds.list_docs()}
    missing = [f["id"] for f in g["features"] if f.get("doc") and f["doc"] not in slugs]
    missing += [t["term"] for t in g["terms"] if t.get("doc") and t["doc"] not in slugs]
    assert not missing, missing


def test_help_buttons_have_features():
    import re
    g = _glossary()
    ids = [f["id"] for f in g["features"]]
    assert len(ids) == len(set(ids)), "duplicate feature ids"
    root = os.path.join(os.path.dirname(__file__), "..")
    html = open(os.path.join(root, "web", "index_modern.html"), encoding="utf-8").read()
    js = open(os.path.join(root, "web", "scripts", "ragnar_modern.js"), encoding="utf-8").read()
    keys = set(re.findall(r'data-ragnar-help="([^"]+)"', html))
    block = js[js.index("const HELP_TARGETS"):js.index("];", js.index("const HELP_TARGETS"))]
    keys |= set(re.findall(r"\['([^']+)',", block))
    assert keys, "no help buttons found"
    assert not (keys - set(ids)), sorted(keys - set(ids))
    assert not (set(ids) - keys), sorted(set(ids) - keys)
    assert all(f["mode"] in {"passive", "active", "mixed", "intrusive", "utility"} for f in g["features"])
