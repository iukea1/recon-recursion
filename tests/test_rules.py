"""Exposure rules: what they match, and that a changed rule never proves a fix."""

import asyncio
import json
from pathlib import Path

import pytest
import yaml

import kit
from kit import KitError, check, model, playbook, register, rules, scanner, scope

RULE = {"title": "Close it", "risk": "It is open.", "severity": "HIGH", "steps": ["Block it."]}
HEALTHY = {"failed": {}, "skipped": {}}


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(rules, "RULES", tmp_path)
    monkeypatch.setattr(check, "RULES", tmp_path)

    def write(name="own", **found):
        text = yaml.safe_dump({k.replace("_", "-"): {**RULE, **v} for k, v in found.items()})
        (tmp_path / f"{name}.yml").write_text(text)
        return rules.load()

    return write


def snapshot(ports=(), title="Home", tech=(), status=200, modules=("http", "gowitness", "portscan"), marks=None):
    snap = model.Snapshot("a.full.20270101-000000", "a", "full", "20270101-000000", Path("."), finished=True)
    snap.modules = list(modules)
    snap.hosts = {"dev.a.test": {"host": "dev.a.test", "ips": [], "tags": [], "path": []}}
    path = [{"type": "OPEN_TCP_PORT", "value": "", "module": "portscan", "text": ""}]
    snap.ports = {f"db.a.test:{p}": {"host": "db.a.test", "port": p, "path": path} for p in ports}
    url = "https://dev.a.test/"
    site = {"url": url, "host": "dev.a.test", "port": 443, "title": title, "status": status, "path": []}
    snap.sites = {model.origin(url): site}
    for name, version in tech:
        snap.tech.append({"name": name, "version": version, "host": "dev.a.test", "port": 443, "url": url})
        step = {"type": "TECHNOLOGY", "value": name, "module": "gowitness", "text": ""}
        snap.tech_paths[(model.origin(url), name, version)] = [step]
    snap.rules = marks or {}
    snap.modules += snap.rules
    return snap


def places(found, snap):
    return sorted(f["place"] for f in rules.findings(found, snap))


@pytest.mark.parametrize(
    ("when", "expected"),
    [
        ({"port": 5432}, ["db.a.test:5432"]),
        ({"port": 443}, ["dev.a.test:443"]),  # a website proves its port
        ({"port": [5432, 443], "host": "^db"}, ["db.a.test:5432"]),
        ({"host": "^dev"}, ["https://dev.a.test/"]),
        ({"title": "^sign in"}, ["https://dev.a.test/"]),
        ({"tech": r"jenkins 2\."}, ["https://dev.a.test/"]),
        ({"tech": "jenkins", "title": "welcome"}, []),
        ({"tech": "jenkins", "port": 8080}, []),
        ([{"port": 1}, {"port": 5432}], ["db.a.test:5432"]),
    ],
)
def test_conditions(folder, when, expected):
    snap = snapshot(ports=[5432, 8443], title="Sign in", tech=[("Jenkins", "2.426")])
    assert places(folder(r={"when": when}), snap) == expected


def test_a_website_behind_a_login_does_not_break_a_rule(folder):
    assert places(folder(r={"when": {"title": "home"}}), snapshot(status=401)) == []


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"when": {}}, "at least one"),
        ({"when": []}, "empty"),
        ({"when": {"prot": 1}}, "unknown condition 'prot'"),
        ({"when": {"port": "22"}}, "port number"),
        ({"when": {"title": "("}}, "regular expression"),
        ({"when": {"title": ""}}, "match everything"),
        ({"when": {"port": 1}, "severity": "BAD"}, "severity"),
        ({"when": {"port": 1}, "steps": []}, "steps"),
        ({"when": {"port": 1}, "oops": 1}, "unknown key 'oops'"),
    ],
)
def test_mistakes_are_explained(folder, change, message):
    with pytest.raises(KitError, match=message):
        folder(r=change)
    [(_, ok, text)] = check.rules()
    assert not ok and message in text


def test_the_same_id_in_two_files_is_refused(folder):
    folder(r={"when": {"port": 1}})
    with pytest.raises(KitError, match="another file"):
        folder("second", r={"when": {"port": 2}})
    assert [ok for _, ok, _ in check.rules()] == [True, False]


def test_shipped_rules_are_valid_and_mounted_in_docker():
    assert all(ok for _, ok, _ in check.rules()) and rules.load()
    assert "$root/rules:/recon/rules:ro" in (kit.ROOT / "bbot.sh").read_text()


def test_advice_comes_from_the_rule_and_a_better_title_keeps_the_history(folder):
    found = folder(r={"when": {"port": 5432}})
    [before] = rules.findings(found, snapshot(ports=[5432]))
    assert playbook.guide(before)["steps"] == RULE["steps"]
    [after] = rules.findings(folder(r={"when": {"port": 5432}, "title": "Much better title"}), snapshot(ports=[5432]))
    assert (after["id"], after["rule"]) == (before["id"], before["rule"]) and after["name"] != before["name"]


def tool_issue(found):
    snap = snapshot(tech=[("Jenkins", "2")], marks=rules.marks(found))
    [finding] = rules.findings(found, snap)
    return register._new_issue(finding, snap)


def test_gone_from_a_website_is_a_fix_only_if_the_same_rule_and_its_source_worked(folder):
    found = folder(r={"when": {"tech": "jenkins"}})
    issue, marks = tool_issue(found), rules.marks(found)
    assert issue["needs"] == ["gowitness"]
    assert register._verdict(issue, snapshot(marks=marks), HEALTHY) == "fixed"
    broken = {"failed": {"gowitness": "crashed"}, "skipped": {}}
    assert register._verdict(issue, snapshot(marks=marks), broken) == "unseen"
    without = snapshot(marks=marks, modules=("http",))
    assert register._verdict(issue, without, HEALTHY) == "unseen"
    edited = rules.marks(folder(r={"when": {"tech": "gitlab"}}))
    assert register._verdict(issue, snapshot(marks=edited), HEALTHY) == "unseen"
    assert register._verdict(issue, snapshot(), HEALTHY) is None


def test_a_port_that_is_missing_from_a_scan_is_not_proven_closed(folder):
    found = folder(r={"when": {"port": 5432}})
    snap = snapshot(ports=[5432], marks=rules.marks(found))
    issue = register._new_issue(rules.findings(found, snap)[0], snap)
    assert register._verdict(issue, snapshot(marks=rules.marks(found)), HEALTHY) == "unseen"


def test_issues_of_a_deleted_rule_are_hidden_but_kept(folder, tmp_path):
    issue = tool_issue(folder(r={"when": {"tech": "jenkins"}}))
    assert not rules.retired(issue)
    (tmp_path / "own.yml").unlink()
    assert rules.retired(issue)
    (tmp_path / "own.yml").write_text("[")  # a mistake must not make issues vanish
    assert not rules.retired(issue)
    assert not rules.retired({"module": "nuclei"})


def port_issue(port):
    return {"module": "rule-r", "rule": "x", "url": "", "host": "127.0.0.1", "port": port, "name": "n", "place": "p"}


def allowed(level="standard"):
    auth = {"granted_by": "Test", "expires": __import__("datetime").date(2999, 1, 1), "max_intensity": level}
    return scope.parse("a", {"targets": ["127.0.0.1"], "authorization": auth}, "a.yml")


def test_a_port_is_checked_again_with_one_connection(monkeypatch):
    async def start():
        return await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)

    async def scenario():
        server = await start()
        port = server.sockets[0].getsockname()[1]
        opened = await asyncio.to_thread(scanner._verify_port, allowed(), port_issue(port), lambda _: None)
        server.close()
        await server.wait_closed()
        closed = await asyncio.to_thread(scanner._verify_port, allowed(), port_issue(port), lambda _: None)
        return opened[0], closed[0]

    assert asyncio.run(scenario()) == ("still-there", "gone")

    async def silence(*_):
        raise asyncio.TimeoutError

    monkeypatch.setattr(asyncio, "open_connection", silence)
    assert scanner._verify_port(allowed(), port_issue(9), lambda _: None)[0] == "unreachable"


def test_a_port_is_not_touched_when_only_passive_scans_are_allowed():
    with pytest.raises(KitError, match="only allows passive"):
        scanner._verify_port(allowed("passive"), port_issue(9), lambda _: None)


def test_a_scan_records_which_rules_it_was_checked_against(folder, tmp_path, monkeypatch):
    from kit import checks

    found = folder(r={"when": {"port": 5432}})
    monkeypatch.setattr(model, "load", lambda _: snapshot(ports=[5432]))
    monkeypatch.setattr(checks, "run", lambda *a, **k: {"ran": [], "findings": [], "failed": {}})
    scanner._add_checks(allowed(), tmp_path, {"http"}, False, [], found)
    saved = json.loads((tmp_path / model.EXTRA).read_text())
    assert saved["rules"] == rules.marks(found) and saved["modules"] == ["http", "rule-r"]
    assert [f["name"] for f in saved["findings"]] == ["Close it"]
