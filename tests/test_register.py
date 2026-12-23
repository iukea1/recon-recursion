"""The life of an issue, told with tiny scan folders. Days are in January 2026."""

import os
import datetime as dt
import json
import multiprocessing
import shutil
import sys
import types

import pytest

import kit
from kit import KitError, model, register

GIT = "http://web.a.test:8081/.git/config"
STANDARD = ("git", "http")
FULL = ("git", "http", "nuclei", "portscan")


@pytest.fixture(autouse=True)
def world(tmp_path, monkeypatch):
    """Empty folders, a fake health module and a fixed clock."""
    monkeypatch.setattr(model, "SCANS", tmp_path / "scans")
    monkeypatch.setattr(model, "STATE", tmp_path / "state")
    model.SCANS.mkdir()
    fake = types.ModuleType("kit.health")
    fake.reports = {}
    healthy = {"ok": True, "failed": {}, "skipped": {}, "blind": []}
    fake.report = lambda folder: {**healthy, **fake.reports.get(folder.name, {})}
    monkeypatch.setitem(sys.modules, "kit.health", fake)
    monkeypatch.setattr(kit, "health", fake, raising=False)
    today(monkeypatch, 31)
    return fake.reports


def today(monkeypatch, day):
    monkeypatch.setattr(register, "_now", lambda: dt.datetime(2026, 1, day, 12, tzinfo=dt.timezone.utc))


def at(day):
    return f"2026-01-{day:02}T00:00:00Z"


def dns(name):
    return {"type": "DNS_NAME", "data": name, "host": name, "scope_distance": 0}


def port(host, number):
    return {"type": "OPEN_TCP_PORT", "data": f"{host}:{number}", "host": host, "port": number, "scope_distance": 0}


def site(url="http://web.a.test:8081/", status=200):
    host, number = url.split("/")[2].split(":")
    tags = [f"status-{status}"]
    event = {"type": "URL", "data_json": {"url": url}, "host": host, "port": int(number), "tags": tags}
    return {**event, "scope_distance": 0, "module": "http"}


def finding(module="git", url=GIT, host="web.a.test", number=8081, severity="MEDIUM", text="", name="Exposed .git"):
    data = {"name": name, "url": url, "host": host, "severity": severity, "description": text}
    event = {"type": "FINDING", "data_json": data, "host": host, "port": number, "module": module}
    return {**event, "scope_distance": 0}


def scan(day, *events, profile="standard", modules=STANDARD, status="FINISHED", target="a", kit_json=None):
    folder = model.SCANS / f"{target}.{profile}.202601{day:02}-000000"
    folder.mkdir()
    first = {"type": "SCAN", "data_json": {"status": "RUNNING", "preset": {"modules": list(modules)}}}
    last = {"type": "SCAN", "data_json": {"status": status}}
    (folder / "output.json").write_text("\n".join(map(json.dumps, [first, *events, last])) + "\n")
    if kit_json is not None:
        (folder / model.EXTRA).write_text(json.dumps(kit_json))
    return folder


def only(target="a"):
    [issue] = register.sync(target)["issues"].values()
    return issue


def events(issue):
    return [(int(e["at"][8:10]), e["event"]) for e in issue["history"]]


# Gone or not?

PLACE = [dns("web.a.test"), port("web.a.test", 8081), site()]
QUIET = {"profile": "passive", "modules": ("crt",)}


@pytest.mark.parametrize(
    "seen, later, report, status",
    [
        # the same place was probed by the same module, and it was gone
        (finding(), dict(events=PLACE), {}, "fixed"),
        (finding(), dict(events=PLACE, profile="full", modules=FULL), {}, "fixed"),
        (finding(url="", number=8081), dict(events=PLACE), {}, "fixed"),
        (finding(url="", number=None), dict(events=[dns("WEB.a.test")]), {}, "fixed"),
        (finding("email", "", "a.test", None), dict(events=[dns("a.test")], modules=("email",)), {}, "fixed"),
        (finding("excavate"), dict(events=PLACE), {}, "fixed"),  # always runs, never listed
        # the scan looked, but could not tell
        (finding(), dict(events=[]), {}, "unseen"),
        (finding(), dict(events=[dns("web.a.test"), port("web.a.test", 8081)]), {}, "unseen"),
        (finding(), dict(events=[site("http://web.a.test:80/")]), {}, "unseen"),
        (finding(), dict(events=[site("https://web.a.test:8081/")]), {}, "unseen"),
        (finding(), dict(events=[site(status=503)]), {}, "unseen"),
        (finding(), dict(events=[site(status=429)]), {}, "unseen"),
        (finding(), dict(events=[site(status=401)]), {}, "unseen"),  # a firewall in front of everything
        (finding(), dict(events=[site(status=403)]), {}, "unseen"),
        (finding(), dict(events=[site(status=407)]), {}, "unseen"),
        (finding(), dict(events=[site(GIT, status=403)]), {}, "fixed"),  # only this page is locked now
        (finding(), dict(events=[site(), site(GIT, status=403)]), {}, "fixed"),
        (finding(), dict(events=[site(), site("http://web.a.test:8081/x", status=403)]), {}, "fixed"),
        (finding(), dict(events=[site("http://web.a.test:8081/x", status=403)]), {}, "unseen"),
        (finding(), dict(events=[site(status=404)]), {}, "fixed"),
        (finding(url="", number=8081), dict(events=[dns("web.a.test")]), {}, "unseen"),
        (finding(url="", number=None), dict(events=[dns("a.test")]), {}, "unseen"),
        (finding(), dict(events=PLACE), {"ok": False, "failed": {"git": "crashed"}}, "unseen"),
        (finding("certificate", ""), dict(events=PLACE, modules=("certificate",)), {}, "unseen"),  # was not HTTPS
        # the scan does not look for it
        (finding(), dict(events=PLACE, modules=("http",)), {}, "open"),
        (finding(), dict(events=[], **QUIET), {}, "open"),
        (finding(), dict(events=PLACE), {"skipped": {"git": "no API key"}}, "open"),
        (finding("certificate", "", number=443), dict(events=[port("web.a.test", 443)]), {}, "open"),
        # still there
        (finding(), dict(events=[finding()]), {"ok": False, "failed": {"git": "crashed"}}, "open"),
    ],
)
def test_missing_is_not_fixed(world, seen, later, report, status):
    scan(1, *PLACE, seen, modules=(*STANDARD, seen["module"]) if seen["module"] != "excavate" else STANDARD)
    register.sync("a")
    second = scan(2, *later.pop("events"), **later)
    world[second.name] = report
    issue = only()
    assert issue["status"] == status
    assert issue["fixed_at"] == (at(2) if status == "fixed" else None)
    assert events(issue) == [(1, "found")] + ([(2, status)] if status != "open" else [])


def test_a_place_only_a_louder_profile_finds(world):
    """The port scan led to it. A profile without one never gets there, though it runs `git` too."""
    way = [{**port("web.a.test", 8081), "uuid": "OPEN_TCP_PORT:1", "module": "portscan"}]
    found = {**finding(), "parent_chain": ["OPEN_TCP_PORT:1", "FINDING:1"], "uuid": "FINDING:1"}
    scan(1, *way, site(), found, profile="full", modules=FULL)
    scan(2, dns("web.a.test"))
    assert only()["status"] == "open"
    scan(3, dns("web.a.test"), profile="full", modules=FULL)
    assert only()["status"] == "unseen"


def test_unseen_then_back_then_fixed_then_returned(world):
    scan(1, *PLACE, finding())
    scan(2)
    scan(3)
    scan(4, *PLACE, finding())
    scan(5, *PLACE)
    scan(6)  # says nothing new: it was already proven gone
    scan(7, *PLACE, finding())
    issue = only()
    assert events(issue) == [(1, "found"), (2, "unseen"), (4, "seen"), (5, "fixed"), (7, "returned")]
    assert (issue["status"], issue["returned"], issue["fixed_at"]) == ("open", 1, None)
    assert (issue["first_seen"], issue["last_seen"]) == (at(1), at(7))


# New, trend, time to fix


def test_new_means_the_newest_scan_but_never_the_first(world):
    scan(1, *PLACE, finding())
    assert not only()["new"]
    scan(2, *PLACE, finding(), finding(name="Open panel"))
    new = {i["name"]: i["new"] for i in register.sync("a")["issues"].values()}
    assert new == {"Exposed .git": False, "Open panel": True}
    scan(3, *PLACE, finding(), finding(name="Open panel"))
    assert not any(i["new"] for i in register.sync("a")["issues"].values())


def test_trend_and_time_to_fix(world):
    assert register.time_to_fix(register.sync("a")) is None
    scan(1, *PLACE, finding(), finding(name="Panel"))
    scan(3, *PLACE, finding(), finding(name="Late"))
    scan(5, finding())
    scan(8, *PLACE)
    state = register.sync("a")
    assert register.trend(state) == [
        {"at": at(1), "open": 2, "new": 0, "fixed": 0},
        {"at": at(3), "open": 2, "new": 1, "fixed": 1},
        {"at": at(5), "open": 2, "new": 0, "fixed": 0},  # one is only unseen, which is not progress
        {"at": at(8), "open": 0, "new": 0, "fixed": 2},
    ]
    assert register.time_to_fix(state) == 5.0  # 2, 5 and 7 days
    row = state["scans"][0]
    assert (row["name"], row["profile"], row["hosts"], row["ports"], row["sites"]) == (
        "a.standard.20260101-000000", "standard", 1, 1, 1,
    )  # fmt: skip
    assert row["health"]["ok"]


def test_a_fix_proven_by_hand_counts_in_the_next_scan(world, monkeypatch):
    scan(1, *PLACE, finding())
    today(monkeypatch, 2)
    register.record_check("a", only()["id"], "gone", "404 now", "a.verify-standard.20260102-000000")
    scan(3, *PLACE)
    assert [p["fixed"] for p in register.trend(register.sync("a"))] == [0, 1]


# Which scans count


def test_other_scans_are_ignored(world):
    scan(1, *PLACE, finding())
    before = register.sync("a")
    scan(2, status="ABORTED")
    scan(3, profile="verify-standard")
    scan(4, target="ab")
    broken = scan(5)
    (broken / model.EXTRA).write_text('{"modules": [')
    after = register.sync("a")
    assert after.pop("unreadable") == [broken.name]
    before.pop("unreadable")
    assert after == before
    (broken / model.EXTRA).write_text("{}")
    assert [row["name"] for row in register.sync("a")["scans"]][1:] == [broken.name]
    assert not (model.STATE / "ab").exists()


def test_nothing_changes_without_news(world):
    folder = scan(1, *PLACE, finding())
    scan(2, status="ABORTED")
    scan(3, *PLACE, finding())
    register.sync("a")
    file = model.STATE / "a/register.json"
    before = file.stat().st_mtime_ns, file.read_text()
    register._ignored.clear()  # as in a new process
    register.sync("a")
    shutil.rmtree(folder)
    register.sync("a")
    assert (file.stat().st_mtime_ns, file.read_text()) == before


def test_deleted_scans_leave_their_results(world):
    scan(1, *PLACE, finding())
    register.sync("a")
    shutil.rmtree(model.SCANS)
    model.SCANS.mkdir()
    scan(2, *PLACE)
    assert events(only()) == [(1, "found"), (2, "fixed")]
    assert len(register.sync("a")["scans"]) == 2


def test_kit_checks_that_finish_after_someone_looked(world):
    spf = model.finding("SPF does not protect the domain", module="email", host="a.test")
    scan(1, dns("a.test"), kit_json={"modules": ["email"], "findings": [spf]})
    folder = scan(2, dns("a.test"))
    assert only()["status"] == "open"  # the check has not run yet
    dmarc = model.finding("DMARC does not protect the domain", module="email", host="a.test")
    (folder / model.EXTRA).write_text(json.dumps({"modules": ["email"], "findings": [dmarc]}))
    state = register.sync("a")
    assert {i["name"]: (i["status"], i["new"]) for i in state["issues"].values()} == {
        "SPF does not protect the domain": ("fixed", False),
        "DMARC does not protect the domain": ("open", True),
    }
    assert register.trend(state)[-1] == {"at": at(2), "open": 1, "new": 1, "fixed": 1}


def certificate(severity, text):
    return model.finding(
        "Expired or expiring certificate", module="certificate", severity=severity, host="web.a.test", port=443,
        description=text,
    )  # fmt: skip


def test_a_certificate_that_runs_out_stays_one_issue(world):
    for day, found in ((1, ("LOW", "expires on 2026-01-02")), (3, ("MEDIUM", "expired on 2026-01-02"))):
        scan(day, port("web.a.test", 443), kit_json={"modules": ["certificate"], "findings": [certificate(*found)]})
    issue = only()
    assert (issue["status"], issue["severity"], issue["description"]) == ("open", "MEDIUM", "expired on 2026-01-02")


def test_a_silent_place_keeps_only_its_own_certificate_issue_open(world):
    other = {**certificate("LOW", "x"), "id": "other", "host": "b.a.test", "place": "b.a.test:443"}
    ports = port("web.a.test", 443), port("b.a.test", 443)
    scan(1, *ports, kit_json={"modules": ["certificate"], "findings": [certificate("LOW", "x"), other]})
    scan(2, *ports, kit_json={"modules": ["certificate"], "findings": [], "silent": ["web.a.test:443"]})
    issues = register.sync("a")["issues"].values()
    assert {i["host"]: i["status"] for i in issues} == {"web.a.test": "unseen", "b.a.test": "fixed"}


# Scans that arrive late

THERE, GONE, BLIND = (*PLACE, finding()), PLACE, ()


@pytest.mark.parametrize(
    "days, late",
    [
        ([THERE, THERE, THERE], 1),
        ([THERE, THERE, THERE], 2),
        ([GONE, THERE, GONE], 2),
        ([THERE, THERE, GONE], 1),
        ([THERE, BLIND, GONE], 1),
    ],
)
def test_late_scans_end_in_the_same_place(world, days, late):
    """Same outcome and same trend as when every scan had arrived in order."""
    folders = [scan(n, *found) for n, found in enumerate(days, 1)]
    expected = register.sync("a")
    shutil.rmtree(model.STATE)
    away = folders[late - 1].rename(model.SCANS / "elsewhere")
    register.sync("a")
    away.rename(folders[late - 1])
    assert register.sync("a") == expected


def test_a_very_late_scan_moves_the_start_only(world):
    """The fix in between is not written into the past. What holds today is right."""
    first = scan(1, *THERE).rename(model.SCANS / "elsewhere")
    scan(2, *GONE)
    scan(3, *THERE)
    assert only()["new"]
    first.rename(model.SCANS / "a.standard.20260101-000000")
    issue = only()
    assert (issue["status"], issue["first_seen"], issue["new"], events(issue)) == ("open", at(1), False, [(1, "found")])


def test_a_late_scan_does_not_undo_newer_proof(world):
    scan(1, *PLACE, finding())
    scan(3, *PLACE)
    scan(5, *PLACE)
    register.sync("a")
    scan(4, *PLACE, finding())
    issue = only()
    assert events(issue) == [(1, "found"), (3, "fixed"), (4, "returned"), (5, "fixed")]
    assert (issue["status"], issue["fixed_at"], issue["last_seen"], issue["returned"]) == ("fixed", at(5), at(4), 1)
    scan(2)
    assert only() == issue


def test_a_late_scan_does_not_undo_a_newer_decision(world, monkeypatch):
    """A check at noon knows more than a scan that began at midnight and ended in the evening."""
    scan(1, *PLACE, finding())
    today(monkeypatch, 2)
    register.record_check("a", only()["id"], "gone", "", "")
    scan(2, *PLACE, finding())
    assert only()["status"] == "fixed"
    scan(3, *PLACE, finding())
    assert (only()["status"], only()["returned"]) == ("open", 1)


# Accepted risk


@pytest.mark.parametrize(
    "later, during, after",
    [
        (THERE, "open", "open"),
        (BLIND, "unseen", "unseen"),
        (GONE, "fixed", "fixed"),
    ],
)
def test_acceptance_hides_nothing_and_ends(world, monkeypatch, later, during, after):
    scan(1, *PLACE, finding())
    today(monkeypatch, 1)
    key = only()["id"]
    issue = register.act("a", key, "accept", until="2026-01-10", reason="Moves in\nspring")
    assert (issue["status"], issue["reason"]) == ("accepted", "Moves in spring")
    scan(5, *later)
    today(monkeypatch, 10)
    issue = only()
    assert (issue["status"], issue["evidence"], issue["accepted_until"]) == ("accepted", during, "2026-01-10")
    assert register.trend(register.sync("a"))[-1]["open"] == 0
    today(monkeypatch, 11)
    issue = only()
    assert (issue["status"], issue["accepted_until"], issue["reason"]) == (after, None, "")
    assert ((11, "reopened") in events(issue)) == (after != "fixed")
    assert only() == issue


def test_expired_acceptance_opens_even_if_nobody_looked_for_weeks(world, monkeypatch):
    scan(1, *PLACE, finding())
    today(monkeypatch, 1)
    register.act("a", only()["id"], "accept", until="2026-01-10", reason="Later")
    scan(9, *THERE)
    scan(12, *THERE)
    today(monkeypatch, 31)
    assert [p["open"] for p in register.trend(register.sync("a"))] == [1, 0, 1]


def test_an_accepted_risk_that_grows_is_open_again(world, monkeypatch):
    scan(1, *PLACE, finding(severity="LOW"))
    today(monkeypatch, 2)
    register.act("a", only()["id"], "accept", until="2026-03-01", reason="Small")
    scan(3, *PLACE, finding(severity="LOW"))
    assert only()["status"] == "accepted"
    scan(4, *PLACE, finding(severity="HIGH"))
    issue = only()
    assert (issue["status"], issue["accepted_until"]) == ("open", None)
    assert (4, "reopened") in events(issue)
    today(monkeypatch, 5)
    register.act("a", issue["id"], "accept", until="2026-03-01", reason="Still fine")
    scan(6, *PLACE, finding(severity="MEDIUM"))
    assert only()["status"] == "accepted"


# What people do


def test_actions(world):
    scan(1, *PLACE, finding())
    key = only()["id"]
    assert register.act("a", key, "assign", owner=" Web team ")["owner"] == "Web team"
    register.act("a", key, "assign", owner="Web team")
    issue = register.act("a", key, "note", text="Asked them.\nWaiting.")
    assert issue["notes"] == [{"at": "2026-01-31T12:00:00Z", "text": "Asked them.\nWaiting."}]
    issue = register.act("a", key, "close", reason="Server shut down")
    assert (issue["status"], issue["reason"]) == ("fixed", "Server shut down")
    assert issue["fixed_at"] == "2026-01-31T12:00:00Z"
    assert issue["history"][-1]["detail"] == "Closed by hand: Server shut down"
    issue = register.act("a", key, "reopen")
    assert (issue["status"], issue["fixed_at"], issue["reason"], issue["returned"]) == ("open", None, "", 0)
    register.act("a", key, "reopen")
    assert [e for _, e in events(issue)] == ["found", "assigned", "note", "fixed", "reopened"]
    assert only() == issue


@pytest.mark.parametrize(
    "action, fields, message",
    [
        ("accept", {"until": "soon", "reason": "x"}, "YYYY-MM-DD"),
        ("accept", {"until": "2026-01-30", "reason": "x"}, "in the past"),
        ("accept", {"until": "2026-02-01"}, "why this risk"),
        ("close", {"reason": " "}, "why this is closed"),
        ("note", {}, "empty"),
        ("delete", {}, "no action 'delete'"),
    ],
)
def test_refused_actions(world, action, fields, message):
    scan(1, *PLACE, finding())
    before = only()
    with pytest.raises(KitError, match=message):
        register.act("a", before["id"], action, **fields)
    assert only() == before


def test_wrong_names(world):
    with pytest.raises(KitError, match="no issue 'nope'"):
        register.act("a", "nope", "reopen")
    with pytest.raises(KitError, match="not a target name"):
        register.sync("../a")


@pytest.mark.parametrize(
    "days, result, status, last_event",
    [
        ([THERE], "gone", "fixed", "fixed"),
        ([THERE], "still-there", "open", "checked"),
        ([THERE], "unreachable", "open", "checked"),
        ([THERE, BLIND], "gone", "fixed", "fixed"),
        ([THERE, BLIND], "still-there", "open", "seen"),
        ([THERE, BLIND], "inconclusive", "unseen", "checked"),
        ([THERE, GONE], "still-there", "open", "returned"),
        ([THERE, GONE], "unreachable", "fixed", "checked"),
        ([THERE, GONE], "gone", "fixed", "checked"),
    ],
)
def test_checks(world, days, result, status, last_event):
    for n, found in enumerate(days, 1):
        scan(n, *found)
    key = only()["id"]
    issue = register.record_check("a", key, result, "Secret: [abcdefghijklmnop]", "a.verify-standard.20260131-110000")
    assert (issue["status"], issue["history"][-1]["event"]) == (status, last_event)
    assert issue["last_check"] == {
        "at": "2026-01-31T12:00:00Z",
        "result": result,
        "detail": "Secret: [abc…op]",
        "scan": "a.verify-standard.20260131-110000",
    }
    assert only() == issue


def test_checks_on_an_accepted_issue(world):
    scan(1, *PLACE, finding())
    key = only()["id"]
    register.act("a", key, "accept", until="2026-03-01", reason="Later")
    assert register.record_check("a", key, "still-there", "", "")["status"] == "accepted"
    issue = register.record_check("a", key, "gone", "", "")
    assert (issue["status"], issue["accepted_until"]) == ("fixed", None)


# Details and size


def test_details_follow_the_newest_scan(world):
    scan(1, *PLACE, finding(severity="LOW", text="one"))
    scan(2, *PLACE, finding(severity="LOW", text="two CVE-2026-12345"))
    issue = only()
    assert (issue["description"], issue["cves"], len(issue["history"])) == ("two CVE-2026-12345", ["CVE-2026-12345"], 1)
    scan(3, *PLACE, finding(severity="HIGH", text="three"), profile="full", modules=FULL)
    issue = only()
    assert (issue["severity"], issue["profile"]) == ("HIGH", "full")
    assert issue["history"][-1] == {"at": at(3), "event": "seen", "detail": "Severity changed from LOW to HIGH"}


def test_history_stays_short_and_keeps_decisions(world):
    scan(1, *PLACE, finding())
    issue = only()
    register._log(issue, at(2), "accepted", "Until spring")
    for n in range(1000):
        register._log(issue, at(3), ("unseen", "seen")[n % 2])
    assert len(issue["history"]) == register.MAX_HISTORY
    assert events(issue)[:2] == [(1, "found"), (2, "accepted")]


# The file


def test_a_write_that_was_cut_off(world):
    scan(1, *PLACE, finding())
    key = only()["id"]
    register.act("a", key, "assign", owner="Web team")
    register.act("a", key, "note", text="Latest")
    file = model.STATE / "a/register.json"
    file.with_suffix(".tmp").write_text('{"target": "a", "iss')  # stopped before the file was replaced
    assert only()["notes"]
    whole = file.read_text()
    file.write_text(whole[: len(whole) // 2])
    assert only()["owner"] == "Web team"  # from the copy before the last change
    assert file.with_suffix(".damaged").read_text() == whole[: len(whole) // 2]
    assert json.loads(file.read_text())["issues"]

    file.write_text("")
    file.with_suffix(".json.bak").write_text("")
    with pytest.raises(KitError, match="is damaged"):
        register.sync("a")


def _write_notes(state, key, number):
    model.STATE = state
    for n in range(10):
        register.act("a", key, "note", text=f"{number}-{n}")


def test_two_processes_at_once(world):
    scan(1, *PLACE, finding())
    key = only()["id"]
    fork = multiprocessing.get_context("fork")
    workers = [fork.Process(target=_write_notes, args=(model.STATE, key, n)) for n in range(4)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(30)
    assert len({note["text"] for note in only()["notes"]}) == 40


def test_files_written_in_the_container_go_to_the_user(world, monkeypatch):
    given = {}
    monkeypatch.setenv("RECON_OWNER", "1234:99")
    monkeypatch.setattr(os, "chown", lambda path, *owner: given.update({path.name: owner}))
    scan(1, *PLACE, finding())
    register.sync("a")
    assert {"register.json", "register.lock", "a", "state"} <= given.keys()
    assert set(given.values()) == {(1234, 99)}
