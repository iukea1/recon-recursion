import datetime as dt
import json

import pytest

from kit import model, retire

START = dt.datetime(2026, 1, 1)


@pytest.fixture(autouse=True)
def scans(tmp_path, monkeypatch):
    monkeypatch.setattr(model, "SCANS", tmp_path / "scans")
    monkeypatch.setattr(model, "STATE", tmp_path / "state")
    return tmp_path / "scans"


def site(url, title="", status=200, body="same"):
    return {"url": url, "title": title, "status": status, "hash": body}


def name(host, ips=("192.0.2.1",), tags=("a-record",)):
    return {"host": host, "ips": ips, "tags": tags}


def write(root, day, *items, profile="standard", status="FINISHED"):
    folder = root / f"a.{profile}.{START + dt.timedelta(days=day):%Y%m%d-%H%M%S}"
    folder.mkdir(parents=True)
    events = []
    for item in items:
        if "url" in item:
            url = item["url"]
            host, _, port = url.split("/")[2].partition(":")
            data = {"url": url, "http_title": item["title"], "hash": {"body_mmh3": item["hash"]}}
            port = int(port or (443 if url.startswith("https") else 80))
            tags = [f"status-{item['status']}"]
            events.append({"type": "URL", "data_json": data, "host": host, "port": port, "tags": tags})
        else:
            host = item["host"]
            event = {"type": "DNS_NAME", "data": host, "host": host, "tags": list(item["tags"])}
            events.append(event | {"resolved_hosts": list(item["ips"])})
    events.append({"type": "SCAN", "data_json": {"status": status}})
    (folder / "output.json").write_text("\n".join(json.dumps({"scope_distance": 0, **e}) for e in events) + "\n")
    return folder.name


def kinds():
    return {entry["host"]: entry["kind"] for entry in retire.candidates("a")}


def always(root, days, *items):
    for day in days:
        write(root, day, *items)


@pytest.mark.parametrize(
    "title, status, kind",
    [
        ("Welcome to nginx!", 200, "default-page"),
        ("Welcome to nginx on Debian!", 200, "default-page"),
        ("Test Page for the Nginx HTTP Server on Fedora", 200, "default-page"),
        ("Apache2 Ubuntu Default Page: It works", 200, "default-page"),
        ("Apache HTTP Server Test Page powered by CentOS", 403, "default-page"),
        ("HTTP Server Test Page powered by: Rocky Linux", 200, "default-page"),
        ("IIS Windows Server", 200, "default-page"),
        ("Apache Tomcat/9.0.30", 200, "default-page"),
        ("shop.example.com is for sale", 200, "parked"),
        ("shop.example.com is parked", 200, "parked"),
        ("Domain parked", 200, "parked"),
        ("Account Suspended", 200, "parked"),
        ("Apache Tomcat/9.0.30 - Error report", 404, None),
        ("Houses for sale in Oslo", 200, None),
        ("How to read the nginx default page", 200, None),
        ("Coming soon", 200, None),
        ("Domain name services", 200, None),
        ("", 200, None),
    ],
)
def test_titles(scans, title, status, kind):
    write(scans, 0, site("http://shop.example.com/", title, status))
    assert kinds() == ({"shop.example.com": kind} if kind else {})


def test_an_entry(scans):
    first = write(scans, 0, site("http://shop.example.com:8080/", "It works!"))
    last = write(scans, 9, site("http://shop.example.com:8080/", "It works!"))
    assert retire.candidates("a") == [
        {
            "host": "shop.example.com",
            "url": "http://shop.example.com:8080/",
            "reason": "Only shows the web server welcome page on port 8080.",
            "kind": "default-page",
            "since": "2026-01-01T00:00:00Z",
            "screenshot": "",
            "scan": last,
        }
    ]
    assert first < last


def test_a_server_that_is_just_being_set_up_is_left_alone(scans):
    write(scans, 0, site("http://b.example.com/", "Shop"))
    write(scans, 1, site("http://b.example.com/", "Shop"), site("http://new.example.com/", "Welcome to nginx!"))
    assert kinds() == {}


def test_the_main_site_is_never_suggested(scans):
    hosts = ("example.com", "example.co.uk", "sub.example.net")
    items = [site(f"http://{www}{host}/", "Welcome to nginx!") for host in hosts for www in ("", "www.")]
    write(scans, 0, *items, name("sub.example.net", tags=("a-record", "target")), name("www.example.org", ()))
    assert kinds() == {}


def test_names_from_the_scope_file_are_never_suggested(scans, monkeypatch):
    listed = type("Scope", (), {"targets": ["shop.example.com", "192.0.2.0/24"]})
    monkeypatch.setattr(retire.scope, "load", lambda target: listed)
    write(scans, 0, *[site(f"http://{host}.example.com/", "Welcome to nginx!") for host in ("shop", "b")])
    assert kinds() == {"b.example.com": "default-page"}


def test_a_host_in_use_is_left_alone(scans):
    write(
        scans,
        0,
        site("http://app.example.com/", "Welcome to nginx!"),
        site("https://app.example.com/", "Customer app"),
        site("http://two.example.com/", "Moved", 301),
        site("https://two.example.com/", "Welcome to nginx!"),
        site("http://api.example.com/", "Welcome to nginx!"),  # the service may live below the front page
        site("https://extra.example.com/", "Customer app"),
        site("http://extra.example.com:8080/", "Apache Tomcat/9.0.30"),
    )
    assert kinds() == {"two.example.com": "default-page", "extra.example.com": "default-page"}


def test_broken_needs_time_and_no_recovery(scans):
    url = "http://shop.example.com/"
    write(scans, 0, site(url, "Shop"))
    write(scans, 1, site(url, "", 503))
    write(scans, 2, site(url, "", 502))
    assert kinds() == {}
    write(scans, 3, site(url, "", 503))
    assert kinds() == {}  # three scans, but only two days
    write(scans, 8, site(url, "", 503))
    [entry] = retire.candidates("a")
    assert (entry["kind"], entry["since"]) == ("broken", "2026-01-02T00:00:00Z")
    assert entry["reason"] == "Has shown an error (503) for 7 days."
    write(scans, 9, site(url, "Shop"))
    assert kinds() == {}


def test_a_blocked_scanner_is_not_a_broken_site(scans):
    always(scans, (0, 10, 20), site("http://shop.example.com/", "Just a moment...", 503))
    assert kinds() == {}


def test_stale(scans):
    hosts = ("staging", "old-shop2", "latest", "contest", "shop")
    same = [site(f"https://{host}.example.com/", "Old shop") for host in hosts]
    always(scans, (0, 40, 80), *same)
    assert kinds() == {}
    write(scans, 95, *same)
    assert kinds() == {"old-shop2.example.com": "stale", "staging.example.com": "stale"}
    assert retire.candidates("a")[0]["reason"] == "Looks like a leftover. Nothing changed in 95 days."
    write(scans, 100, site("https://staging.example.com/", "Old shop", body="new"), same[1])
    assert kinds() == {"old-shop2.example.com": "stale"}


def test_stale_ignores_the_domain_itself_and_login_walls(scans):
    always(scans, (0, 50, 100), site("http://shop.test.com/", "Shop"), site("http://dev.example.com/", "Denied", 401))
    assert kinds() == {}


def test_names_with_a_past_year_count_as_old(scans):
    hosts = ("fair2024", "fair-2025", "fair2026", "id920251")
    always(scans, (0, 50, 100), *[site(f"http://{host}.example.com/", "Fair") for host in hosts])
    assert kinds() == {"fair2024.example.com": "stale", "fair-2025.example.com": "stale"}


def test_a_broken_test_service_is_suggested(scans):
    always(scans, (0, 5, 10), *[site(f"http://{host}.example.com/", "", 500) for host in ("api", "test-api")])
    assert kinds() == {"test-api.example.com": "broken"}


def test_dead_names(scans):
    write(
        scans,
        0,
        name("gone.example.com", (), ()),
        name("tagged.example.com", (), ("unresolved",)),
        name("alias.example.com", ("old-app.cloud.example",), ("cname-record",)),
        name("mail.example.com", (), ("mx-record",)),
        name("_dmarc.example.com", (), ("unresolved",)),
        name("flaky.example.com", (), ("a-error",)),
        name("fine.example.com"),
        name("example.com", (), ()),
        site("http://served.example.com/", "App"),
        name("served.example.com", (), ()),
    )
    found = {entry["host"]: entry["reason"] for entry in retire.candidates("a")}
    assert found == {
        "alias.example.com": "Points to old-app.cloud.example, which has no address.",
        "gone.example.com": "This name points nowhere.",
        "tagged.example.com": "This name points nowhere.",
    }


def test_one_failed_lookup_is_not_enough(scans):
    write(scans, 0, name("app.example.com"))
    write(scans, 1, name("app.example.com", (), ()), profile="passive")
    assert kinds() == {}
    write(scans, 2, name("app.example.com", (), ()), profile="passive")
    assert kinds() == {"app.example.com": "dead-dns"}


def test_a_passive_scan_does_not_hide_websites(scans):
    seen = write(scans, 0, site("http://shop.example.com/", "Welcome to nginx!"))
    write(scans, 1, name("shop.example.com"), profile="passive")
    write(scans, 2, site("http://shop.example.com/", "Shop"), status="ABORTED")
    [entry] = retire.candidates("a")
    assert entry["scan"] == seen


def test_one_entry_per_host_with_the_strongest_kind(scans):
    ports = (site("http://old.example.com/", "It works!"), site("https://old.example.com/", "Domain parked"))
    write(scans, 0, *ports)
    assert kinds() == {"old.example.com": "parked"}


def test_daily_scans_are_thinned_out(scans, monkeypatch):
    always(scans, range(120), site("https://staging.example.com/", "Old shop"))
    loaded = []
    load = model.load
    monkeypatch.setattr(model, "load", lambda folder: loaded.append(folder) or load(folder))
    assert kinds() == {"staging.example.com": "stale"}
    assert len(loaded) <= retire.MOST


def test_no_scans():
    assert retire.candidates("a") == []
