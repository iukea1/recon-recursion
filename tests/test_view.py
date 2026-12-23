"""The State behind the UI, built from small made-up scans."""

import json
import shutil

import pytest

import kit
from kit import KitError, model, view

SEED = {"type": "DNS_NAME", "value": "corp.test", "module": "SEED", "text": ""}


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(model, "SCANS", tmp_path / "scans")
    monkeypatch.setattr(model, "STATE", tmp_path / "state")
    monkeypatch.setattr(kit, "TARGETS", tmp_path / "targets")
    view._states.clear()
    view._scans.clear()
    (tmp_path / "targets").mkdir()
    write_scope(tmp_path, "corp")
    return tmp_path


def write_scope(world, name, extra=""):
    text = f"description: Corp\nauthorization: {{granted_by: Jo, expires: 2099-01-01}}\ntargets: [corp.test]\n{extra}"
    (world / "targets" / f"{name}.yml").write_text(text)


def event(kind, data, uuid, chain=(), **more):
    row = {"type": kind, "uuid": f"{kind}:{uuid}", "scope_distance": 0, **more}
    row["data_json" if isinstance(data, dict) else "data"] = data
    row["parent_chain"] = [*chain, row["uuid"]]
    row["discovery_path"] = [""] * len(row["parent_chain"])
    return row


def host(name, parent=None, module="crt"):
    chain = [f"DNS_NAME:{parent}"] if parent else []
    return event("DNS_NAME", name, name, chain, host=name, module=module, resolved_hosts=["192.0.2.1"])


def site(name, title="Hello"):
    data = {"url": f"https://{name}/", "http_title": title}
    return event("URL", data, name, [f"DNS_NAME:{name}"], host=name, port=443, module="http", tags=["status-200"])


def problem(name, text="Exposed .git config", severity="HIGH"):
    data = {"name": text, "severity": severity, "url": f"https://{name}/.git/config", "description": text}
    return event("FINDING", data, f"{name}{text}", [f"DNS_NAME:{name}"], host=name, port=443, module="git")


def scan(world, stamp, *events, profile="standard", target="corp", status="FINISHED", modules=("git", "http", "crt")):
    folder = world / "scans" / f"{target}.{profile}.{stamp}"
    folder.mkdir(parents=True)
    start = {"type": "SCAN", "data_json": {"status": "STARTING", "preset": {"modules": list(modules)}}}
    rows = [start, host("corp.test", module="SEED"), *events, {"type": "SCAN", "data_json": {"status": status}}]
    (folder / "output.json").write_text("\n".join(map(json.dumps, rows)) + "\n")
    return folder


def assets(state):
    return {a["host"]: a for a in state["assets"]}


def test_a_target_without_scans_still_has_a_state(world):
    state = view.build("corp")
    assert state["target"]["last_scan"] is None and state["target"]["open"] == 0
    assert state["issues"] == state["assets"] == state["scans"] == []
    assert [n["kind"] for n in state["map"]["nodes"]] == ["root"]
    json.dumps(state)


def test_state_combines_profiles_and_scans(world):
    scan(world, "20260101-000000", host("www.corp.test", "corp.test"), site("www.corp.test"))
    www = host("www.corp.test", "corp.test")
    scan(world, "20260102-000000", host("old.corp.test", "corp.test"), www, profile="passive")
    scan(world, "20260103-000000", host("new.corp.test", "www.corp.test", "excavate"), site("new.corp.test"),
         host("www.corp.test", "corp.test"), problem("new.corp.test"))  # fmt: skip
    state = view.build("corp")
    seen = assets(state)
    assert set(seen) == {"corp.test", "www.corp.test", "old.corp.test", "new.corp.test"}
    assert seen["new.corp.test"]["new"] and not seen["www.corp.test"]["new"]
    assert seen["www.corp.test"]["first_seen"] == "2026-01-01T00:00:00Z"
    assert seen["www.corp.test"]["last_seen"] == "2026-01-03T00:00:00Z"
    assert seen["new.corp.test"]["ports"] == [443] and seen["new.corp.test"]["open_issues"] == 1
    assert state["changes"]["since"] == "2026-01-01T00:00:00Z"  # the same profile, not the passive scan between
    assert state["changes"]["new"]["hosts"] == ["new.corp.test"]
    assert state["target"]["open"] == state["target"]["new"] == 1
    assert state["target"]["top_score"] == state["issues"][0]["score"]["value"] > 0
    assert [s["at"][:10] for s in state["scans"]] == ["2026-01-03", "2026-01-02", "2026-01-01"]


def test_changed_findings_are_compared_by_id(world):
    scan(world, "20260101-000000", problem("a.corp.test"), problem("b.corp.test"))
    scan(world, "20260102-000000", problem("b.corp.test", severity="LOW"), problem("c.corp.test"))
    state = view.build("corp")
    (new,), (gone,) = state["changes"]["new"]["findings"], state["changes"]["gone"]["findings"]
    assert new["host"] == "c.corp.test" and gone["host"] == "a.corp.test"
    issue = next(i for i in state["issues"] if i["id"] == new["id"])
    assert new == {"id": issue["id"], "title": issue["playbook"]["title"], "host": "c.corp.test", "severity": "HIGH"}


def test_other_checks_are_not_a_change(world):
    without = ("http", "crt")
    scan(world, "20260101-000000", modules=without)
    scan(world, "20260102-000000", problem("a.corp.test"))
    assert view.build("corp")["changes"]["new"]["findings"] == []
    scan(world, "20260103-000000", modules=without)
    assert view.build("corp")["changes"]["gone"]["findings"] == []
    scan(world, "20260104-000000", problem("a.corp.test"))
    broken = scan(world, "20260105-000000")
    (broken / "scan.log").write_text("2026-01-05 00:00:00,000 [ERROR] bbot.modules.git base.py:1 Setting error state\n")
    assert view.build("corp")["changes"]["gone"]["findings"] == []


def test_every_path_step_has_a_short_label(world):
    path = [
        ("DNS_NAME", "corp.test", "SEED", "Listed in the scope file"),
        ("DNS_NAME", "www.corp.test", "crt", "Listed in certificate logs"),
        ("OPEN_TCP_PORT", "www.corp.test:443", "speculate", "Answers on port 443"),
        ("URL", "https://www.corp.test/", "http", "Website opened"),
        ("HTTP_RESPONSE", "", "", "Page read"),
        ("DNS_NAME", "dev.corp.test", "excavate", "Linked on www"),
        ("DNS_NAME", "api.dev.corp.test", "sslcert", "Named in the certificate of dev"),
        ("DNS_NAME", "mail.corp.test", "MX", "Named in the DNS record"),
        ("DNS_NAME", "x.corp.test", "newmodule", "Found by newmodule"),
        ("MOBILE_APP", "", "", "Mobile app found"),
    ]
    steps = [{"type": kind, "value": value, "module": module, "text": "raw"} for kind, value, module, _ in path]
    shown = view.labelled(steps, ["corp.test"])
    assert [s["label"] for s in shown] == [label for *_, label in path]
    assert all(s["text"] == "raw" and len(s["label"].split()) <= 8 for s in shown)
    assert "label" not in steps[0]  # these also live in the register
    assert {words for words in view.SOURCES.values()} - {"port scan"} == set(view.LISTED)
    assert set(view.ON_PAGE.values()) == set(view.MENTIONED)
    scan(world, "20260101-000000", host("dev.corp.test", "corp.test"), problem("dev.corp.test"))
    state = view.build("corp")
    assert state["issues"][0]["path"][-1]["label"] == "Problem found"
    assert all(step["label"] for asset in state["assets"] for step in asset["path"])


def test_only_invasive_rechecks_need_a_confirmation():
    step = {"type": "URL", "value": "", "text": ""}
    assert not view.needs_confirm({"module": "git", "path": [{**step, "module": "http"}]})
    assert not view.needs_confirm({"module": "email", "path": []})
    assert view.needs_confirm({"module": "nuclei", "path": []})
    assert view.needs_confirm({"module": "badsecrets", "path": [{**step, "module": "trufflehog"}]})


def test_only_a_change_on_disk_causes_work(world, monkeypatch):
    scan(world, "20260101-000000", site("www.corp.test"))
    view.build("corp")
    built = []
    real = view._build
    monkeypatch.setattr(view, "_build", lambda *a: built.append(1) or real(*a))
    view.build("corp")
    assert not built
    scan(world, "20260102-000000", problem("www.corp.test"))
    assert view.build("corp")["target"]["open"] == 1
    assert built
    issue = view.build("corp")["issues"][0]
    from kit import register

    register.act("corp", issue["id"], "assign", owner="Kim")
    assert view.build("corp")["issues"][0]["owner"] == "Kim"


def test_deleted_scan_folders_keep_their_issues(world):
    folder = scan(world, "20260101-000000", problem("www.corp.test"))
    view.build("corp")
    shutil.rmtree(folder)
    state = view.build("corp")
    assert state["target"]["open"] == 1
    assert "host:www.corp.test" in {n["id"] for n in state["map"]["nodes"]}


def test_unfinished_scans_do_not_count(world):
    scan(world, "20260101-000000", host("www.corp.test"), status="ABORTED")
    assert view.build("corp")["assets"] == []


def test_map_follows_the_discovery_path(world):
    scan(world, "20260101-000000", host("www.corp.test", "corp.test"), site("www.corp.test"),
         host("dev.corp.test", "www.corp.test", "excavate"), site("dev.corp.test"), problem("dev.corp.test"))  # fmt: skip
    nodes = {n["id"]: n for n in view.build("corp")["map"]["nodes"]}
    assert nodes["host:corp.test"]["parent"] == "root"
    www, dev = nodes["host:www.corp.test"], nodes["host:dev.corp.test"]
    assert (www["parent"], www["via"]) == ("host:corp.test", "certificate logs")
    assert (dev["parent"], dev["via"]) == ("host:www.corp.test", "link on www.corp.test")
    issue = next(n for n in nodes.values() if n["kind"] == "issue")
    assert issue["parent"] == "site:https://dev.corp.test:443"
    listed = list(nodes)
    assert all(n["parent"] is None or listed.index(n["parent"]) < listed.index(i) for i, n in nodes.items())


def test_loops_in_the_discovery_path_are_cut():
    step = {"type": "DNS_NAME", "module": "excavate", "text": ""}
    a, b = {**step, "value": "a.corp.test"}, {**step, "value": "b.corp.test"}
    rows = [{"host": "a.corp.test", "path": [b, a]}, {"host": "b.corp.test", "path": [a, b]}]
    parents = {host: parent for host, (parent, _) in view._parents(rows).items()}
    assert sorted(map(str, parents.values())) == ["None", "a.corp.test"]


def test_large_maps_keep_the_problems_and_count_the_rest(world):
    many = [host(f"h{i:04}.corp.test", "corp.test") for i in range(3000)]
    scan(world, "20260101-000000", *many, problem("h2999.corp.test"), site("h2999.corp.test"))
    state = view.build("corp")
    nodes = state["map"]["nodes"]
    assert len(nodes) <= view.MAX_NODES + view.MAX_ISSUES_PER_HOST + 2
    assert "host:h2999.corp.test" in {n["id"] for n in nodes}
    assert state["map"]["more"] + sum(n["kind"] == "host" for n in nodes) == 3001


def test_screenshots_get_a_served_address():
    assert view.shot("corp", "corp.lab.1", "gowitness/a b?.jpeg") == "/shot/corp/corp.lab.1/gowitness/a%20b%3F.jpeg"
    assert view.shot("corp", "corp.lab.1", "") == ""


def test_the_list_of_targets_survives_a_broken_file(world):
    write_scope(world, "broken", "blacklst: []")
    write_scope(world, "example")
    rows = {row["name"]: row for row in view.targets()}
    assert set(rows) == {"corp", "broken"}
    assert "unknown key" in rows["broken"]["error"]
    with pytest.raises(KitError):
        view.build("missing")


def test_demo_targets_are_marked(world):
    assert view.build("corp")["target"]["kind"] == "owned"
    state = view.build("corp", demo=True)
    assert state["demo"] and state["target"]["kind"] == "demo"


def test_a_server_that_showed_no_certificate_is_not_a_change(world):
    expired = {"name": "Expired or expiring certificate", "module": "certificate", "severity": "MEDIUM", "confidence": "HIGH"}
    expired |= {"id": "0123456789ab", "place": "a.corp.test:443", "cves": [], "path": [], "host": "a.corp.test", "port": 443, "url": "", "description": "Expired on 2026-01-01"}
    for stamp, extra in (("20260101-000000", {"findings": [expired]}), ("20260102-000000", {"silent": ["a.corp.test:443"]})):
        folder = scan(world, stamp, site("a.corp.test"))
        kit = {"modules": ["certificate", "http"], "findings": [], "failed": {}, **extra}
        (folder / "kit.json").write_text(json.dumps(kit))
    state = view.build("corp")
    assert not state["changes"]["gone"]["findings"]
    assert state["issues"][0]["status"] == "unseen"
