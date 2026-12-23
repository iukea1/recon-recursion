import json

import pytest

from kit import KitError, diff


def event(kind, data, **extra):
    return {"type": kind, "data": data, "scope_distance": 0, **extra}


def finding(name, url, severity="HIGH"):
    data = {"name": name, "url": url, "host": "a.test", "severity": severity}
    return {"type": "FINDING", "data_json": data, "scope_distance": 0}


def write(root, name, *events, status="FINISHED", tail=""):
    folder = root / name
    folder.mkdir()
    lines = [{"type": "SCAN", "data_json": {"status": "RUNNING"}}, *events]
    if status:
        lines.append({"type": "SCAN", "data_json": {"status": status}})
    (folder / "output.json").write_text("\n".join(map(json.dumps, lines)) + "\n" + tail)


def test_new_and_gone(tmp_path):
    write(tmp_path, "a.passive.20260101-000000", event("DNS_NAME", "old.a.test"), event("DNS_NAME", "a.test"))
    write(
        tmp_path,
        "a.passive.20260102-000000",
        event("DNS_NAME", "a.test"),
        event("DNS_NAME", "cdn.elsewhere.test", scope_distance=1),
        event("OPEN_TCP_PORT", "a.test:8080"),
        finding("Exposed .git", "http://a.test/.git"),
    )
    (_, before), (_, after) = diff.latest_pair(tmp_path, "a")
    changes = diff.compare(before, after)
    assert changes == {
        "hosts": {"new": [], "gone": ["old.a.test"]},
        "ports": {"new": ["a.test:8080"], "gone": []},
        "findings": {"new": ["[HIGH] Exposed .git (http://a.test/.git)"], "gone": []},
    }
    assert "+ port    a.test:8080" in diff.to_text(changes, "o", "n")
    assert "## Gone hosts (1)" in diff.to_markdown(changes, "o", "n")


@pytest.mark.parametrize("broken", [{"status": "ABORTED"}, {"status": None}, {"tail": '{"type": "DNS_'}])
def test_unfinished_scans_are_ignored(tmp_path, broken):
    """Otherwise everything an aborted scan missed would look as if it had vanished."""
    write(tmp_path, "a.passive.20260101-000000", event("DNS_NAME", "a.test"))
    write(tmp_path, "a.passive.20260102-000000", **broken)
    write(tmp_path, "a.passive.20260103-000000", event("DNS_NAME", "a.test"))
    (old, _), (new, _) = diff.latest_pair(tmp_path, "a")
    assert (old.name[-15:], new.name[-15:]) == ("20260101-000000", "20260103-000000")


def test_only_like_with_like(tmp_path):
    write(tmp_path, "a.standard.20260101-000000")
    write(tmp_path, "ab.passive.20260102-000000")
    write(tmp_path, "a.passive.20260103-000000")
    with pytest.raises(KitError, match="only one finished 'passive' scan"):
        diff.latest_pair(tmp_path, "a")


def test_proof_of_fix_scans_are_left_out(tmp_path):
    """They look at one place, so everything else would seem to have vanished."""
    write(tmp_path, "a.standard.20260101-000000", event("DNS_NAME", "a.test"))
    write(tmp_path, "a.standard.20260102-000000", event("DNS_NAME", "a.test"))
    write(tmp_path, "a.verify-standard.20260103-000000")
    write(tmp_path, "a.verify-standard.20260104-000000")
    (old, _), (new, _) = diff.latest_pair(tmp_path, "a")
    assert (old.name[-15:], new.name[-15:]) == ("20260101-000000", "20260102-000000")
    assert diff.history(tmp_path, "a", "verify-standard") == []


def test_no_scans(tmp_path):
    with pytest.raises(KitError, match="no finished scans"):
        diff.latest_pair(tmp_path / "absent", "a")


def test_no_changes_is_stated(tmp_path):
    same = diff.compare(diff.Results(), diff.Results())
    assert "No new or vanished" in diff.to_markdown(same, "o", "n")
