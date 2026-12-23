"""The demo company must look real to the pipeline, and must not name or reach anyone real."""

import datetime as dt
import ipaddress
import json
import re

import pytest

from kit import KitError, demo, model, scope

MAIN, SUPPLIER, SMALL = "northwind-robotics", "quillfeather-freight", "pocket-heron"
NOW = dt.datetime(2026, 12, 23, 12, 0, tzinfo=dt.timezone.utc)
RESERVED = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    folder = tmp_path_factory.mktemp("demo")
    before = model.SCANS, model.STATE
    demo.create(folder, NOW)
    assert (model.SCANS, model.STATE) == before
    return folder


def register(made, target):
    return json.loads((made / "state" / target / "register.json").read_text())


def issue(made, name, host):
    found = [i for i in register(made, MAIN)["issues"].values() if i["name"] == name and i["host"].startswith(host)]
    assert len(found) == 1
    return found[0]


def test_every_scan_parses_and_is_complete(made):
    for target, scans in ((MAIN, 7), (SUPPLIER, 3), (SMALL, 3)):
        history = model.history(target, made / "scans")
        assert len(history) == scans == len(model.folders(target, made / "scans"))
        for snap in history:
            assert snap.modules and snap.hosts
            for site in snap.sites.values():
                assert not site["screenshot"] or (snap.directory / site["screenshot"]).is_file()
            for host, row in snap.hosts.items():
                assert row["path"][-1]["value"] == host
                assert len(row["path"]) <= 6
                assert all(step["text"] for step in row["path"])


def test_main_company_is_big_enough_and_recent(made):
    newest = model.history(MAIN, made / "scans")[-1]
    assert len(newest.hosts) >= 45 and len(newest.sites) >= 30
    age = NOW - dt.datetime.fromisoformat(newest.at)
    assert dt.timedelta(0) < age < dt.timedelta(days=1)


def test_supplier_was_only_watched_passively(made):
    for snap in model.history(SUPPLIER, made / "scans"):
        assert snap.profile == "passive" and not snap.sites


def test_only_reserved_names_and_addresses(made):
    text = "".join(p.read_text() for p in made.rglob("*") if p.is_file() and p.suffix in (".json", ".yml", ".log"))
    text = re.sub(r'"(product|vendor|name)": ?"[^"]*"', "", text)
    for address in set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)):
        assert any(ipaddress.ip_address(address) in net for net in RESERVED), address
    for host in set(re.findall(r"https?://([\w.-]+)", text)):
        assert host.endswith(".example"), host
    for snap in (s for t in (MAIN, SUPPLIER, SMALL) for s in model.history(t, made / "scans")):
        assert all(host.endswith(".example") for host in snap.hosts)


def test_scope_files_are_valid(made):
    scopes = {name: scope.load(name, made / "targets") for name in (MAIN, SUPPLIER, SMALL)}
    assert not any(s.expired(NOW.date()) for s in scopes.values())
    assert scopes[SUPPLIER].kind == "supplier" and scopes[SUPPLIER].max_intensity == "passive"


def test_the_story_is_told(made):
    staging = issue(made, "Exposed .git config", "staging-shop")
    assert staging["new"] and staging["status"] == "open"
    exploited = issue(made, "Nuclei Vuln - Apache 2.4.49 - Path Traversal and Remote Code Execution", "files")
    assert exploited["status"] == "open" and exploited["last_check"]["result"] == "still-there"
    proven = issue(made, "Nuclei Vuln - Prometheus Metrics - Detect", "telemetry")
    assert proven["status"] == "fixed" and proven["last_check"]["result"] == "gone"
    assert issue(made, "Exposed .git config", "dev")["status"] == "fixed"
    assert issue(made, "Exposed source map", "portal")["returned"] == 1
    assert issue(made, "NTLM Authentication", "mail")["status"] == "accepted"
    assert issue(made, "Vulnerable JavaScript Library", "forms")["status"] == "unseen"


def test_the_small_product_has_nothing_open(made):
    assert {i["status"] for i in register(made, SMALL)["issues"].values()} == {"fixed"}


def test_the_leaked_key_is_masked(made):
    leaked = issue(made, "TruffleHog - PartsPay", "careers")
    assert "ppk…7Q" in leaked["description"]
    assert "not-a-real-key" not in "".join(p.read_text() for p in (made / "state").rglob("*.json"))


def test_known_exploited_bug_is_in_the_local_list(made, monkeypatch):
    from kit import intel

    monkeypatch.setattr(model, "STATE", made / "state")
    assert intel.load().exploited("CVE-2021-41773")["ransomware"]
    assert intel.load().likelihood("CVE-2021-41773") > 0.9


def test_newest_scan_lost_a_source(made):
    from kit import health

    newest = health.report(model.history(MAIN, made / "scans")[-1].directory)
    assert not newest["ok"] and set(newest["failed"]) == {"wayback"}


def test_replaces_its_own_data_but_not_yours(made, tmp_path):
    demo.create(tmp_path, NOW)
    demo.create(tmp_path, NOW)
    (tmp_path / demo.MARK).unlink()
    with pytest.raises(KitError, match="real data"):
        demo.create(tmp_path, NOW)


def test_screenshots_are_small_baseline_jpegs_and_all_used():
    files = {path.stem: path.read_bytes() for path in demo.SHOTS.iterdir()}
    used = set(re.findall(r"shot: ([a-z0-9-]+)", demo.STORY.read_text()))
    assert set(files) == used
    assert sum(map(len, files.values())) < 700_000
    for name, data in files.items():
        assert data[:2] == b"\xff\xd8" and b"\xff\xc0" in data and b"\xff\xc2" not in data[:700], name


@pytest.mark.parametrize("spec,inside", [("1-3,6-", {1, 2, 3, 6, 7}), ("2", {2}), (None, set(range(1, 8)))])
def test_between(spec, inside):
    assert {n for n in range(1, 8) if demo._between(spec, n)} == inside


def test_the_company_family_and_the_cloud_match(made, monkeypatch):
    import kit
    from kit import ranges, view

    monkeypatch.setattr(model, "SCANS", made / "scans")
    monkeypatch.setattr(model, "STATE", made / "state")
    monkeypatch.setattr(kit, "TARGETS", made / "targets")
    ranges._loaded.clear()
    view.forget()
    state = view.build(MAIN, demo=True)
    likely = {d["domain"] for d in state["family"]["domains"] if d["certainty"] == "likely"}
    assert {"larkspur-vision.example", "quietgear.example", "tinkerfox-cloud.example"} <= likely
    listed = {d["domain"] for d in state["family"]["domains"]}
    assert not listed & {"oldmill-drives.example", "pocketheron.example", "tinkerfox.example"}  # sold, or covered
    stray = {a["host"].split(".")[0] for a in state["assets"] if a["cloud"] and a["cloud"]["verdict"] == "missing"}
    assert stray == {"staging-shop", "db-admin", "legacy"}
    assert "old-api.northwind-robotics.example" in {row["name"] for row in state["cloud"]["unseen"]}
