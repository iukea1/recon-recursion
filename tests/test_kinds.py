"""Kinds of problems, attack paths and audit controls."""

import pytest

from kit import kinds, playbook


def issue(key, title, host="a.corp.test", module="nuclei", status="open"):
    return {"id": key, "playbook": {"title": title}, "host": host, "module": module, "status": status}


def test_every_playbook_has_a_kind_and_every_name_is_used():
    book = playbook._book()
    titles = {entry["title"] for entry in (*book["playbooks"], *book["fallback"].values())}
    known = {title for kind in kinds.book()["kinds"].values() for title in kind["titles"]}
    assert titles == known


def test_the_book_is_consistent():
    book = kinds.book()
    used = {str(c) for kind in book["kinds"].values() for f, controls in kind["controls"].items() for c in controls if f in book["frameworks"]}
    assert used == set(book["controls"])
    for path in book["paths"]:
        assert set(path["from"]) | set(path["to"]) <= set(book["kinds"]) and path["near"] in ("host", "address", "domain")


SECRET, DOOR = "Revoke the leaked secret", "Hide the admin login"


@pytest.mark.parametrize("host, found", [("b.corp.test", True), ("corp.test", True), ("b.evilcorp.test", False), ("b.other.test", False)])
def test_a_path_stays_below_one_target(host, found):
    issues = [issue("1", SECRET), issue("2", DOOR, host)]
    paths = kinds.paths(issues, [], ["corp.test"])
    assert [(p["start"], p["others"]) for p in paths] == ([("1", ["2"])] if found else [])


def test_a_shared_address_connects_two_hosts():
    issues = [issue("1", "Stop the remote code execution"), issue("2", DOOR, "b.corp.test")]
    assets = [{"host": "a.corp.test", "ips": ["192.0.2.1"]}, {"host": "b.corp.test", "ips": ["192.0.2.1", "192.0.2.2"]}]
    assert [p["others"] for p in kinds.paths(issues, assets, ["corp.test"])] == [["2"]]
    assets[1]["ips"] = ["192.0.2.2"]
    assert kinds.paths(issues, assets, ["corp.test"]) == []
    assert kinds.paths(issues, [], ["corp.test"]) == []


def test_an_own_rule_counts_as_a_door():
    assert kinds.of(issue("1", SECRET, module="rule-anything")) == ["door"]


def test_controls_are_counted_by_what_became_of_the_issues():
    rows = kinds.controls([issue("1", SECRET), issue("2", SECRET, status="fixed"), issue("3", SECRET, status="unseen"), issue("4", SECRET, status="accepted")])
    assert [(r["framework"], r["control"], r["open"], r["fixed"], r["accepted"]) for r in rows] == [
        ("PCI DSS 4.0.1", "8.6.2", 2, 1, 1), ("ISO/IEC 27001:2022", "A.5.17", 2, 1, 1), ("SOC 2", "CC6.1", 2, 1, 1)]  # fmt: skip
