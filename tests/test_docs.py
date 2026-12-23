"""Every link in the documentation leads somewhere, and every feature page can be reached."""

import re

import pytest

from kit import ROOT

PAGES = [ROOT / "README.md", ROOT / "DOCUMENTATION.md", ROOT / "AGENTS.md", *sorted((ROOT / "docs").glob("*.md"))]
LINK = re.compile(r"\]\(([^)\s]+)\)")


def text(page):
    return re.sub(r"(?ms)^```.*?^```", "", page.read_text(encoding="utf-8"))


def anchors(page):
    """Headings the way GitHub turns them into link targets."""
    return {re.sub(r"[^\w -]", "", title.lower()).strip().replace(" ", "-") for title in re.findall(r"(?m)^#+ (.*)", text(page))}


@pytest.mark.parametrize("page", PAGES, ids=lambda page: str(page.relative_to(ROOT)))
def test_links_work(page):
    for link in LINK.findall(text(page)):
        if "://" in link:
            continue
        path, _, anchor = link.partition("#")
        goal = (page.parent / path) if path else page
        assert goal.exists(), link
        assert not anchor or anchor in anchors(goal), link


@pytest.mark.parametrize("index", ["README.md", "docs/README.md", "DOCUMENTATION.md"])
def test_every_feature_is_linked(index):
    index = ROOT / index
    linked = {(index.parent / link.partition("#")[0]).resolve() for link in LINK.findall(text(index))}
    assert not {page for page in (ROOT / "docs").glob("*.md") if page.name != "README.md"} - linked
