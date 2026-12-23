import json
from types import SimpleNamespace

import pytest

import kit
from kit import KitError, affected, intel, model


def tech(host, name, *, port=443, cpe=""):
    data = {"technology": name, "host": host, "url": "" if cpe else f"https://{host}/", "cpe": cpe}
    return {"type": "TECHNOLOGY", "host": host, "port": port, "data_json": data, "scope_distance": 0}


def host(name):
    return {"type": "DNS_NAME", "host": name, "data": name, "scope_distance": 0}


def issue(name, cve, status="open", confidence="HIGH", **extra):
    found = model.finding(name, module="nuclei", host="wiki.a.test", confidence=confidence, cves=[cve])
    dates = {"last_seen": "2026-02-01T00:00:00Z", "last_scan": "a.standard.20260201-000000", "fixed_at": None}
    return {**found, "status": status, **dates, **extra}


@pytest.fixture
def world(tmp_path, monkeypatch):
    """scan(name, *events) saves a scan; issues is what the register knows."""
    monkeypatch.setattr(model, "SCANS", tmp_path)
    issues = []
    register = SimpleNamespace(sync=lambda target: {"issues": {row["id"]: row for row in issues}})
    monkeypatch.setattr(kit, "register", register, raising=False)
    kev = {
        "CVE-2023-22515": ("Atlassian", "Confluence Data Center and Server"),
        "CVE-2024-4577": ("PHP Group", "PHP"),
        "CVE-2021-41773": ("Apache", "HTTP Server"),
        "CVE-2020-3452": ("Cisco", "Multiple Products"),
    }
    entries = {
        cve: {"cve": cve, "vendor": v, "product": p, "name": "", "ransomware": False, "added": ""}
        for cve, (v, p) in kev.items()
    }
    monkeypatch.setattr(intel, "load", lambda: intel.Intel({"at": "2026-01-01T00:00:00Z", "exploited": entries}))

    def scan(name, *events, status="FINISHED"):
        (tmp_path / name).mkdir()
        lines = [*events, {"type": "SCAN", "data_json": {"status": status}}]
        (tmp_path / name / "output.json").write_text("\n".join(map(json.dumps, lines)) + "\n")

    return SimpleNamespace(scan=scan, issues=issues)


def found(result):
    return [(match["host"], match["name"], match["version"], match["certainty"]) for match in result["matches"]]


def test_product_with_and_without_version(world):
    world.scan(
        "a.standard.20260101-000000",
        tech("one.a.test", "Nginx:1.18.0"),
        tech("two.a.test", "Nginx:1.20.1"),
        tech("three.a.test", "Nginx"),
        tech("four.a.test", "nginx", cpe="cpe:/a:f5:nginx:1.18.3"),
        tech("five.a.test", "Nginx:1.180"),
    )
    assert len(affected.search("a", "nginx")["matches"]) == 5
    result = affected.search("a", " NGINX  1.18 ")
    assert found(result) == [
        ("four.a.test", "nginx", "1.18.3", "likely"),
        ("one.a.test", "Nginx", "1.18.0", "likely"),
        ("three.a.test", "Nginx", "", "possible"),
    ]
    assert (result["kind"], result["products"]) == ("product", ["NGINX"])
    assert (
        result["note"] == "2 hosts run another version of NGINX. Data is from saved scans, the newest from 2026-01-01."
    )
    first = result["matches"][1]
    assert (first["scan"], first["at"]) == ("a.standard.20260101-000000", "2026-01-01T00:00:00Z")
    assert found(affected.search("a", "nginx/1.18.0")) == found(affected.search("a", "nginx v1.18.0"))
    assert found(affected.search("a", "nginx 1.18.x")) == found(result)


def test_a_known_other_version_beats_an_unknown_one_on_the_same_port(world):
    world.scan("a.standard.20260101-000000", tech("one.a.test", "Nginx"), tech("one.a.test", "nginx:1.20"))
    assert affected.search("a", "nginx 1.18")["matches"] == []


@pytest.mark.parametrize(
    "query, seen, certainty",
    [
        ("go", "MongoDB", None),
        ("php", "phpMyAdmin", None),
        ("java", "JavaScript", None),
        ("js", "Next.js", None),
        ("server", "Apache HTTP Server", None),
        ("apache tomcat", "Apache HTTP Server", None),
        ("jquery 3.5", "jQuery UI:3.5", None),
        ("go", "Go", "likely"),
        ("confluence", "Atlassian Confluence", "likely"),
        ("atlassian confluence", "Confluence", "likely"),
        ("confluence server", "Confluence", "likely"),
        ("httpd", "Apache HTTP Server", "likely"),
        ("microsoft iis", "IIS", "likely"),
        ("next", "Next.js", "possible"),
        ("apache", "Apache Tomcat", "possible"),
        ("oracle http server", "Apache HTTP Server", None),
    ],
)
def test_names_match_by_whole_words(world, query, seen, certainty):
    world.scan("a.standard.20260101-000000", tech("one.a.test", seen))
    assert [match["certainty"] for match in affected.search("a", query)["matches"]] == (
        [certainty] if certainty else []
    )


def test_newest_scan_wins_per_host(world):
    world.scan(
        "a.standard.20260101-000000",
        tech("updated.a.test", "Nginx:1.18"),
        tech("removed.a.test", "Nginx:1.18"),
        tech("vanished.a.test", "Nginx:1.18"),
    )
    world.scan("a.standard.20260201-000000", tech("updated.a.test", "Nginx:1.20"), host("removed.a.test"))
    matches = affected.search("a", "nginx 1.18")["matches"]
    assert [match["host"] for match in matches] == ["vanished.a.test"]
    assert matches[0]["why"].endswith("A newer scan did not see this host.")


def test_a_passive_scan_does_not_erase_what_a_web_scan_saw(world):
    world.scan("a.standard.20260101-000000", tech("one.a.test", "Nginx:1.18"))
    world.scan("a.passive.20260201-000000", host("one.a.test"))
    result = affected.search("a", "nginx")
    assert [match["at"] for match in result["matches"]] == ["2026-01-01T00:00:00Z"]
    assert "newest from 2026-02-01" in result["note"]


def test_other_targets_and_unfinished_scans_are_left_out(world):
    world.scan("b.standard.20260101-000000", tech("one.b.test", "Nginx"))
    world.scan("a.standard.20260101-000000", tech("one.a.test", "Nginx"), status="ABORTED")
    result = affected.search("a", "nginx")
    assert result["matches"] == []
    assert result["note"] == "There is no finished scan of 'a' yet, so this is unknown."


def test_cve_from_findings_and_from_the_product(world):
    world.scan(
        "a.standard.20260201-000000",
        tech("wiki.a.test", "Atlassian Confluence:8.5"),
        tech("docs.a.test", "Atlassian Confluence:8.4"),
        tech("www.a.test", "phpMyAdmin"),
    )
    world.issues.append(issue("Confluence admin creation", "CVE-2023-22515"))
    result = affected.search("a", "cve-2023-22515")
    assert found(result) == [
        ("wiki.a.test", "Confluence admin creation", "", "likely"),
        ("docs.a.test", "Atlassian Confluence", "8.4", "possible"),
    ]
    assert result["matches"][0]["issue_id"] == world.issues[0]["id"]
    assert result["products"] == ["Atlassian Confluence Data Center and Server"]
    assert affected.search("a", "2023-22515")["matches"] == result["matches"]


def test_cve_status_and_confidence_are_told(world):
    world.scan("a.standard.20260201-000000", host("wiki.a.test"))
    cve = "CVE-2030-0001"
    world.issues += [
        issue("guess", cve, confidence="LOW"),
        issue("away", cve, status="unseen"),
        issue("agreed", cve, status="accepted"),
        issue("done", cve, status="fixed", fixed_at="2026-01-20T00:00:00Z"),
    ]
    result = affected.search("a", cve)
    assert {(m["name"], m["certainty"], m["why"]) for m in result["matches"]} == {
        ("guess", "possible", "An unconfirmed finding names this CVE."),
        ("away", "likely", "A finding names this CVE. The newest scan did not see it again."),
        ("agreed", "likely", "A finding names this CVE. The risk was accepted."),
    }
    assert "was fixed on 2026-01-20" in result["note"]


@pytest.mark.parametrize(
    "cve, text",
    [
        ("CVE-2024-4577", "not proof that you are safe"),
        ("CVE-2030-9999", "exploited list does not have this CVE"),
        ("CVE-2020-3452", "does not name one product"),
    ],
)
def test_no_match_is_never_called_safe(world, cve, text):
    world.scan("a.standard.20260101-000000", tech("one.a.test", "phpMyAdmin"))
    result = affected.search("a", cve)
    assert result["matches"] == []
    assert text in result["note"] and "not proof" in result["note"]


def test_without_the_public_lists(world, monkeypatch):
    monkeypatch.setattr(intel, "load", intel.Intel)
    world.scan("a.standard.20260101-000000", tech("one.a.test", "PHP"))
    assert "lists are not downloaded" in affected.search("a", "CVE-2024-4577")["note"]


@pytest.mark.parametrize("query", ["", "  ", None, "CVE-20", "cve log4shell", "nginx <1.20", "x" * 300, "!!"])
def test_unclear_questions(world, query):
    with pytest.raises(KitError) as error:
        affected.search("a", query)
    assert "\n" not in str(error.value)
