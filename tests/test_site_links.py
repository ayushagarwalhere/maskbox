"""Every internal link and asset in site/ must resolve, including #fragments."""
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit, unquote

import pytest

SITE = Path(__file__).resolve().parent.parent / "site"
PAGES = sorted(SITE.rglob("*.html"))


class _Collect(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs, self.ids = [], set()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.add(a["id"])
        for key in ("href", "src"):
            if a.get(key) and not (tag == "use" and a[key].startswith("#")):
                self.refs.append(a[key])


def _parse(path):
    p = _Collect()
    p.feed(path.read_text(encoding="utf-8"))
    return p


def _broken(page):
    parsed = _parse(page)
    bad = []
    for ref in parsed.refs:
        parts = urlsplit(ref)
        if parts.scheme or ref.startswith("//"):
            continue  # external
        target = page if not parts.path else (page.parent / unquote(parts.path)).resolve()
        if target.is_dir():
            target = target / "index.html"
        if not target.is_file() or SITE.resolve() not in target.resolve().parents:
            bad.append(ref)
        elif parts.fragment and target.suffix == ".html" and parts.fragment not in _parse(target).ids:
            bad.append(ref)
    return bad


def test_site_has_pages():
    assert len(PAGES) >= 15


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.relative_to(SITE).as_posix())
def test_internal_links_resolve(page):
    assert _broken(page) == []


def test_sitemap_lists_every_page():
    sitemap = (SITE / "sitemap.xml").read_text(encoding="utf-8")
    for page in PAGES:
        rel = page.relative_to(SITE).as_posix().replace("index.html", "")
        assert f"/{rel}</loc>" in sitemap, rel
