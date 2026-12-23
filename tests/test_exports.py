"""Spreadsheets, JSON and the printable report."""

import csv
import io
import json
import re

import pytest

from kit import exports, kinds, report

ISSUE = {
    "id": "0123456789ab", "name": "Exposed .git config", "module": "git", "severity": "HIGH", "confidence": "HIGH",
    "host": "dev.corp.test", "port": 443, "url": "https://dev.corp.test/.git/config",
    "place": "https://dev.corp.test/.git/config", "description": "text", "cves": ["CVE-2024-0001"], "path": [],
    "status": "open", "new": True, "owner": "", "reason": "", "first_seen": "2026-12-01T00:00:00Z",
    "last_seen": "2026-12-20T00:00:00Z", "ticket": None, "history": [], "fixed_at": None, "accepted_until": None, "exploited": False,
    "score": {"value": 85, "reasons": []},
    "playbook": {"title": "Public source code", "risk": "Anyone can download it.", "steps": ["Block /.git"],
                 "effort": "minutes", "owner_hint": "Web team", "reference": ""},
}  # fmt: skip


def state(*issues, **changes):
    target = {
        "name": "corp", "description": "Corp", "targets": ["corp.test"], "granted_by": "Jo", "expires": "2027-01-01",
        "expired": False, "max_intensity": "standard", "last_scan": "2026-12-20T00:00:00Z",
    }  # fmt: skip
    asset = {
        "host": "dev.corp.test", "ips": ["192.0.2.1"], "ports": [80, 443], "open_issues": 1, "top_score": 85,
        "new": False,
        "sites": [{"url": "https://dev.corp.test/", "title": "", "status": 200, "screenshot": ""}],
        "tech": [{"name": "nginx", "version": "1.2"}], "first_seen": "2026-12-01T00:00:00Z",
        "last_seen": "2026-12-20T00:00:00Z",
        "path": [{"type": "DNS_NAME", "value": "dev.corp.test", "module": "crt", "text": ""}],
        "cloud": {"verdict": "missing", "text": "Runs at AWS"},
        "mine": {"state": "confirmed", "score": 90, "tags": ["=1", "Berlin"]},
    }  # fmt: skip
    trend = [
        {"at": "2026-12-01T00:00:00Z", "open": 4, "new": 0, "fixed": 0},
        {"at": "2026-12-20T00:00:00Z", "open": 1, "new": 1, "fixed": 4},
    ]
    health = {"ok": True, "failed": {}, "skipped": {}, "blind": ["Subdomains from Shodan"]}
    base = {"target": target, "generated": "2026-12-23T00:00:00Z", "issues": list(issues), "assets": [asset]}
    return {**base, "trend": trend, "time_to_fix": 6.5, "health": health, "scans": [{}, {}], "paths": [],
            "controls": kinds.controls(issues), "demo": False, **changes}


def rows(text):
    return list(csv.DictReader(io.StringIO(text.removeprefix("\ufeff"))))


def test_issues_csv():
    (row,) = rows(exports.issues_csv(state(ISSUE)))
    assert row["score"] == "85" and row["cves"] == "CVE-2024-0001" and row["first_step"] == "Block /.git"
    assert row["found_through"] == "certificate logs" and row["exploited"] == "no"


def test_assets_csv():
    (row,) = rows(exports.assets_csv(state(ISSUE)))
    assert row["ports"] == "80; 443" and row["technologies"] == "nginx 1.2" and row["sites"] == "https://dev.corp.test/"
    assert (row["ownership"], row["confidence"], row["tags"]) == ("confirmed", "90", "'=1; Berlin")


@pytest.mark.parametrize("bad", ["=cmd|' /C calc'!A0", "+1", "-1", "@SUM(A1)", "\t=1", " =1", "\r\n=1", "|x"])
def test_scan_text_can_not_become_a_formula(bad):
    (row,) = rows(exports.issues_csv(state({**ISSUE, "name": bad, "cves": [bad]})))
    assert row["name"].startswith("'") and row["cves"].startswith("'")


@pytest.mark.parametrize("bad", ["a;=1+1", "a; @SUM(A1)", 'a";"=1', "a;\t+1", "a\n;-1"])
def test_a_formula_can_not_hide_behind_a_semicolon(bad):
    text = exports.cell(bad)
    assert not re.search(r"""(^|;)[\s"]*[=+@-]""", text) and "'" in text


def test_ordinary_text_stays_as_it_is():
    for text in ("80; 443", "a = b, 100%", "nginx 1.2-3", "https://x.test/?a=1&b=-2"):
        assert exports.cell(text) == text


def test_issues_json():
    data = json.loads(exports.issues_json(state(ISSUE)))
    assert data["target"] == "corp" and data["issues"][0]["id"] == ISSUE["id"]


def test_report_tells_a_leader_what_matters():
    fixed = {**ISSUE, "id": "f", "status": "fixed", "fixed_at": "2026-12-19T00:00:00Z", "host": "old.corp.test"}
    page = report.html(state(ISSUE, fixed))
    summary = "1 problem needs attention now. 1 was fixed"
    for text in (summary, "Block /.git", "Web team", "6 days", "old.corp.test", "19 Dec 2026", "Shodan", "Jo", "<polyline"):
        assert text in page


def test_report_escapes_everything_from_a_scan():
    bad = "<script>alert(1)</script><img src=x onerror=y>"
    guide = {**ISSUE["playbook"], "title": bad, "steps": [bad]}
    issue = {**ISSUE, "name": bad, "host": bad, "owner": bad, "playbook": guide}
    fixed = {**issue, "status": "fixed", "fixed_at": "2026-12-19T00:00:00Z"}
    data = state(issue, fixed)
    data["target"].update(description=bad, granted_by=bad)
    data["health"]["blind"] = [bad]
    page = report.html(data)
    assert "<script" not in page and "<img" not in page


def test_report_works_with_nothing_to_show():
    page = report.html(state(trend=[], time_to_fix=None, scans=[]))
    assert "No open problems were found." in page and "after the second scan" in page
    assert "Nothing is waiting" in page


def test_evidence_has_a_row_per_control_with_the_proof():
    fixed = {**ISSUE, "status": "fixed", "fixed_at": "2026-12-22T00:00:00Z", "playbook": {**ISSUE["playbook"], "title": "Block the exposed .git folder"}}
    fixed["history"] = [{"at": "2026-12-22T00:00:00Z", "event": "fixed", "detail": "Proven by a check: 404"}]
    found = rows(exports.evidence_csv(state(fixed)))
    assert [(row["framework"], row["control"]) for row in found][:2] == [("PCI DSS 4.0.1", "2.2.6"), ("ISO/IEC 27001:2022", "A.8.4")]
    assert {row["proof"] for row in found} == {"Proven by a check: 404"}


def test_sarif_keeps_what_was_not_seen_and_drops_what_is_fixed():
    odd = {**ISSUE, "id": "b" * 12, "status": "unseen", "name": "[click](https://evil.test) Secret: [AKIAIOSFODNN7EXAMPLE]", "score": {"value": 20, "reasons": []}}
    done = {**ISSUE, "id": "c" * 12, "status": "fixed"}
    [run] = json.loads(exports.sarif(state(ISSUE, odd, done)))["runs"]
    ids = [result["partialFingerprints"]["primaryLocationLineHash"] for result in run["results"]]
    assert ids == ["0123456789ab:1", "bbbbbbbbbbbb:1"]
    levels = {rule["id"]: rule["properties"]["security-severity"] for rule in run["tool"]["driver"]["rules"]}
    assert levels == {"public-source-code/critical": "9.5", "public-source-code/low": "2.0"}
    said = run["results"][1]["message"]["text"]
    assert "[" not in said and "AKIAIOSFODNN7EXAMPLE" not in said


def test_the_report_names_what_is_worse_together():
    other = {**ISSUE, "id": "b" * 12, "host": "<b>vpn.corp.test"}
    path = {"id": "1", "title": "A leaked secret", "why": "", "start": ISSUE["id"], "others": [other["id"]]}
    page = report.html(state(ISSUE, other, paths=[path, path]))
    assert page.count("A leaked secret") == 1 and "dev.corp.test, &lt;b&gt;vpn.corp.test" in page
    assert "Worse together" not in report.html(state(ISSUE))
