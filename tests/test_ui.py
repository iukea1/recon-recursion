"""The browser code has no build step, so these tests catch what a compiler would."""

import re
import shutil
import subprocess

import pytest

from kit import ROOT

UI = ROOT / "kit" / "ui"
SCRIPTS = sorted(UI.glob("*.js"))
CODE = "\n".join(path.read_text() for path in SCRIPTS)
PAGE = (UI / "index.html").read_text()
STYLE = (UI / "style.css").read_text()


def test_scan_text_can_never_become_html():
    unsafe = r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|srcdoc|DOMParser|javascript:"
    assert not re.search(unsafe, CODE)
    assert not re.search(r"\son\w+=|style=|<script(?![^>]*src=)", PAGE)  # the content policy would block them


def test_nothing_is_loaded_from_elsewhere():
    outside = re.findall(r"https?://[^\s\"'`)]+", PAGE + STYLE + CODE)
    assert set(outside) <= {"http://www.w3.org/2000/svg"}
    for name in re.findall(r"(?:src|href)=\"/?([^\"#]+)\"", PAGE) + re.findall(r"url\(/([^)]+)\)", STYLE):
        assert (UI / name).is_file(), name


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda path: path.name)
def test_imports_exist(path):
    for names, source in re.findall(r"import \{([^}]+)\} from \"\./(\w+\.js)\"", path.read_text()):
        text = (UI / source).read_text()
        for name in names.split(","):
            assert re.search(rf"export (async )?(const|let|function\*?|class) {name.strip()}\b", text), f"{name} in {source}"


def test_icons_exist():
    drawn = set(re.findall(r"^  (\w+): \"[Mm]", (UI / "ui.js").read_text(), re.M))
    assert set(re.findall(r"icon\(\"(\w+)\"\)", CODE)) == drawn


def test_every_color_is_set_in_both_themes():
    blocks = re.findall(r"color-scheme: (light|dark);([^}]+)", STYLE)
    colors = [(scheme, dict(re.findall(r"--([\w-]+): ([^;]+);", block))) for scheme, block in blocks]
    assert [scheme for scheme, _ in colors] == ["light", "dark", "dark"]
    assert colors[1][1] == colors[2][1]  # chosen by hand, and by the system
    assert set(colors[1][1]) <= set(colors[0][1])
    known = set(colors[0][1]) | set(re.findall(r"\"--(\w+)\":", CODE)) | set(re.findall(r"--([\w-]+):", STYLE))
    assert set(re.findall(r"var\(--([\w-]+)\)", STYLE + CODE)) <= known


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda path: path.name)
@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_syntax(path):
    done = subprocess.run(["node", "--input-type=module", "--check"], input=path.read_text(), capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_all_motion_respects_the_system_setting():
    assert [s.name for s in SCRIPTS if ".animate(" in s.read_text()] == ["motion.js"]
    calm = STYLE.split("prefers-reduced-motion: reduce")[1]
    assert "animation: none !important" in calm and "transition: none !important" in calm
