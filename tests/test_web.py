"""The local web server: who may use it, what it serves, and the demo's pretend scans."""

import http.client
import json
import socket
import threading
import time

import pytest

import kit
from kit import KitError, limits, model, register, scanner, view, web

SHOT = "gowitness/screenshots/a b.jpeg"
JPEG = b"\xff\xd8\xff\xe0 picture"


def write_scan(root, target, stamp="20260101-000000"):
    folder = root / "scans" / f"{target}.lab.{stamp}"
    (folder / "gowitness/screenshots").mkdir(parents=True)
    (folder / SHOT).write_bytes(JPEG)
    for name in ("evil.html", "evil.svg"):
        (folder / name).write_text("<script>alert(1)</script>")
    where = {"host": "www.corp.test", "port": 443, "scope_distance": 0}
    url = "https://www.corp.test/"
    events = [
        {"type": "SCAN", "data_json": {"status": "STARTING", "preset": {"modules": ["git"]}}},
        {"type": "DNS_NAME", "data": "www.corp.test", "module": "SEED", **where},
        {"type": "OPEN_TCP_PORT", "data": "www.corp.test:443", "module": "portscan", **where},
        {"type": "URL", "data_json": {"url": url, "http_title": "Home"}, "tags": ["status-200"], **where},
        {"type": "WEBSCREENSHOT", "data_json": {"url": url, "path": SHOT}, **where},
        {"type": "FINDING", "data_json": {"name": "=Leak", "severity": "HIGH", "url": url}, "module": "git", **where},
        {"type": "SCAN", "data_json": {"status": "FINISHED"}},
    ]
    (folder / "output.json").write_text("\n".join(map(json.dumps, events)))
    return folder


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(model, "SCANS", tmp_path / "scans")
    monkeypatch.setattr(model, "STATE", tmp_path / "state")
    monkeypatch.setattr(kit, "TARGETS", tmp_path / "targets")
    view._states.clear()
    view._scans.clear()
    (tmp_path / "targets").mkdir()
    for name in ("corp", "other"):
        text = "authorization: {granted_by: Jo, expires: 2099-01-01, max_intensity: full}\ntargets: [corp.test]\n"
        (tmp_path / "targets" / f"{name}.yml").write_text(text)
    write_scan(tmp_path, "corp")
    return tmp_path


class Client:
    def __init__(self, server):
        self.server, self.port = server, server.server_address[1]
        self.cookie = f"{server.cookie}={server.session}"

    def ask(self, method, path, body=None, *, cookie=True, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {name.replace("_", "-"): value for name, value in headers.items() if value is not None}
        if cookie:
            headers.setdefault("Cookie", self.cookie)
        try:
            connection.request(method, path, body, headers)
            reply = connection.getresponse()
            reply.body = reply.read()
            return reply
        finally:
            connection.close()

    def get(self, path, **options):
        return self.ask("GET", path, **options)

    def post(self, path, data=None, **headers):
        headers = {"X_Recon": self.server.key, "Content_Type": "application/json", **headers}
        return self.ask("POST", path, json.dumps(data or {}), **headers)

    def wait(self):
        for _ in range(500):
            job = self.server.jobs.snapshot()
            if job and job["status"] != "running":
                return job
            time.sleep(0.01)
        raise AssertionError("the job never ended")


def start(demo=False):
    server = web.Server(("127.0.0.1", 0), demo=demo, pace=0)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    return server


@pytest.fixture
def client(world):
    server = start()
    yield Client(server)
    server.shutdown()
    server.server_close()


@pytest.fixture
def demo(world):
    server = start(demo=True)
    yield Client(server)
    server.shutdown()
    server.server_close()


def data(reply):
    return json.loads(reply.body)


# Who may ask


def test_the_link_signs_in_once_and_hides_the_token(client):
    path = client.server.link.split(str(client.port))[1]
    reply = client.get(path, cookie=False)
    assert (reply.status, reply.headers["Location"]) == (303, f"/#key={client.server.key}")
    cookie = reply.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert client.get("/", cookie=False, Cookie=cookie.split(";")[0]).status == 200


@pytest.mark.parametrize("cookie", [None, "recon-0=x", "x", "=;=", 'recon="\\'])
def test_nothing_is_served_without_the_cookie(client, cookie):
    paths = ("/", "/app.js", "/api/targets", "/api/events", "/export/corp/issues.csv", "/?token=wrong", "/?token=%C3%A9")
    for path in paths:
        assert client.get(path, cookie=False, Cookie=cookie).status == 401
    reply = client.ask("POST", "/api/stop", "{}", cookie=False, X_Recon=client.server.key, Content_Type="application/json")
    assert reply.status == 401 and not limits.stopped("corp")


def test_the_cookie_alone_changes_nothing(client):
    """Browsers send it to every port of 127.0.0.1, so another local server can learn it."""
    server = client.server
    assert len({server.token, server.session, server.key}) == 3
    assert client.get(f"/?token={server.session}", cookie=False).status == 401
    assert client.get("/", cookie=False, Cookie=f"{server.cookie}={server.token}").status == 401
    for path in ("/", "/app.js", "/api/targets", "/api/state/corp"):
        assert server.key.encode() not in client.get(path).read()
    for wrong in (server.session, server.token, ""):
        assert client.post("/api/stop", X_Recon=wrong).status == 403
    assert str(client.port) in server.cookie


def test_odd_cookies_of_other_programs_do_no_harm(client):
    odd = f'a b="x; {{"json": 1}}; ; =; é=1; {client.cookie}; {client.server.cookie}x=1'
    assert client.get("/api/targets", cookie=False, Cookie=odd.encode("latin-1")).status == 200


def test_connections_are_limited(client, monkeypatch):
    held = [socket.create_connection(("127.0.0.1", client.port), timeout=5) for _ in range(web.MAX_CONNECTIONS)]
    extra = socket.create_connection(("127.0.0.1", client.port), timeout=5)
    assert extra.recv(1) == b""  # closed at once
    for connection in (*held, extra):
        connection.close()
    for _ in range(200):
        try:
            assert client.get("/").status == 200
            return
        except (ConnectionError, http.client.HTTPException):
            time.sleep(0.01)
    raise AssertionError("the places were never given back")


def test_a_request_can_not_drip_in_forever(client, monkeypatch):
    monkeypatch.setattr(web, "DEADLINE", 0.3)
    started = time.monotonic()
    with socket.create_connection(("127.0.0.1", client.port), timeout=5) as connection:
        connection.sendall(b"GET / HTTP/1.1\r\n")
        try:
            while time.monotonic() - started < 4:
                connection.sendall(b"X-Slow: 1\r\n")
                time.sleep(0.05)
        except ConnectionError:
            pass
    assert time.monotonic() - started < 3


@pytest.mark.parametrize("host", ["evil.test", "evil.test:8808", "127.0.0.1.evil.test", "localhost@evil.test", ""])
def test_foreign_host_names_are_refused(client, host):
    assert client.get("/api/targets", Host=host).status == 403
    assert client.get(f"/?token={client.server.token}", Host=host, cookie=False).status == 403
    assert client.post("/api/stop", Host=host).status == 403


def test_local_host_names_work(client):
    for host in ("127.0.0.1", "localhost:9999", "[::1]:8808"):
        assert client.get("/api/targets", Host=host).status == 200


def test_every_reply_carries_the_protective_headers(client):
    for path in ("/", "/api/targets", "/nothing", "/export/corp/report.html", "/export/corp/issues.csv"):
        headers = client.get(path).headers
        policy = headers["Content-Security-Policy"]
        assert "default-src" in policy and "frame-ancestors 'none'" in policy and "script-src" not in policy
        assert headers["X-Content-Type-Options"] == "nosniff" and headers["Referrer-Policy"] == "no-referrer"
        assert "Access-Control-Allow-Origin" not in headers
    assert "unsafe" not in client.get("/").headers["Content-Security-Policy"]
    assert client.get("/api/state/corp").headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize(
    "headers, status",
    [
        ({"X_Recon": None}, 403),
        ({"X_Recon": "1"}, 403),
        ({"X_Recon": "\xe9"}, 403),
        ({"Content_Type": "text/plain"}, 415),
        ({"Content_Type": None}, 415),
        ({"Origin": "https://evil.test"}, 403),
        ({"Origin": "null"}, 403),
    ],
)
def test_posts_from_other_pages_are_refused(client, headers, status):
    assert client.post("/api/stop", **headers).status == status
    assert not limits.stopped("corp")


def test_bad_bodies(client):
    sent = {"X_Recon": client.server.key, "Content_Type": "application/json"}
    assert client.ask("POST", "/api/stop", "{", **sent).status == 400
    assert client.ask("POST", "/api/stop", "[]", **sent).status == 400
    assert client.ask("POST", "/api/stop", None, Content_Length=str(web.MAX_BODY + 1), **sent).status == 413
    assert client.ask("POST", "/api/stop", None, Content_Length="-1", **sent).status == 411
    assert client.ask("GET", "/", "smuggled").status == 400
    assert client.ask("OPTIONS", "/api/stop").status == 501
    assert not limits.stopped("corp")


# What they get


def test_state_and_targets(client):
    listing = data(client.get("/api/targets"))
    assert {t["name"] for t in listing["targets"]} == {"corp", "other"}
    assert [p["name"] for p in listing["profiles"]][:3] == ["passive", "standard", "full"]
    assert listing["job"] is None and listing["demo"] is False
    full = next(p for p in listing["profiles"] if p["name"] == "full")
    assert full["invasive"] and full["description"]
    assert data(client.get("/api/state/corp"))["issues"][0]["name"] == "=Leak"
    for path in ("/api/state/nobody", "/api/state/..%2Fcorp", "/api/nothing", "/export/corp/x.csv"):
        assert client.get(path).status == 404


@pytest.mark.parametrize(
    "path",
    ["/..%2fweb.py", "/../web.py", "/%2e%2e/web.py", "/web.py", "//etc/passwd", "/fonts", "/a%00.js", "/%2Fetc%2Fhosts.html"],
)
def test_static_files_stay_in_their_folder(client, path):
    assert client.get(path).status == 404


def test_only_pictures_come_out_of_scan_folders(client, world):
    scan = "/shot/corp/corp.lab.20260101-000000"
    reply = client.get(data(client.get("/api/state/corp"))["assets"][0]["sites"][0]["screenshot"])
    assert (reply.status, reply.headers["Content-Type"], reply.body) == (200, "image/jpeg", JPEG)
    (world / "secret.png").write_bytes(b"outside")
    (world / "scans/corp.lab.20260101-000000/link.png").symlink_to(world / "secret.png")
    outside = ("link.png", "..%2f..%2fsecret.png", "../../secret.png", "%2Fetc%2Fa.png", "a%00.png")
    for path in ("evil.html", "evil.svg", "output.json", *outside):
        assert client.get(f"{scan}/{path}").status == 404, path
    write_scan(world, "other")
    assert client.get("/shot/corp/other.lab.20260101-000000/gowitness/screenshots/a%20b.jpeg").status == 404
    assert client.get("/shot/corp/../secret.png").status == 404


def test_exports(client):
    reply = client.get("/export/corp/issues.csv")
    assert "attachment" in reply.headers["Content-Disposition"] and b"'=Leak" in reply.body
    assert client.get("/export/corp/assets.csv").status == 200
    assert data(client.get("/export/corp/issues.json"))["target"] == "corp"
    page = client.get("/export/corp/report.html")
    assert page.headers["Content-Type"].startswith("text/html") and b"<script" not in page.body
    assert "default-src 'none'" in page.headers["Content-Security-Policy"]


def test_an_issue_can_be_assigned(client):
    issue = data(client.get("/api/state/corp"))["issues"][0]
    path = f"/api/issue/corp/{issue['id']}"
    reply = data(client.post(path, {"action": "assign", "owner": "Kim"}))
    assert reply["owner"] == "Kim" and reply["score"]["value"]  # the shape used in State
    assert client.post(path, {"action": "accept", "until": "soon", "reason": "x"}).status == 400
    assert client.post(path, {"action": "assign", "owner": {"a": 1}}).status == 400
    assert client.post(path, {"action": "__class__"}).status == 400
    assert client.post("/api/issue/corp/000000000000", {"action": "reopen"}).status == 400


def test_a_suggested_domain_can_be_set_aside_but_never_scanned(client, world):
    scopes = {f: f.read_bytes() for f in (world / "targets").glob("*.yml")}
    reply = data(client.post("/api/domain/corp", {"domain": "brand.com", "ours": False}))
    assert reply["not_ours"] == ["brand.com"]
    assert data(client.get("/api/state/corp"))["family"]["not_ours"] == ["brand.com"]
    assert data(client.post("/api/domain/corp", {"domain": "brand.com", "ours": True}))["not_ours"] == []
    assert scopes and scopes == {f: f.read_bytes() for f in (world / "targets").glob("*.yml")}
    for wrong in ({"domain": "../x", "ours": False}, {"domain": ["a.com"], "ours": False}, {"domain": "brand.com"}):
        assert client.post("/api/domain/corp", wrong).status == 400
    assert client.post("/api/domain/nobody", {"domain": "brand.com", "ours": False}).status == 404


def test_companies_are_entered_changed_and_removed(client):
    def send(**body):
        return client.post("/api/company/corp", body)

    reply = data(send(action="enter", name="Fox <b>", domains="fox.io", since="2025"))
    assert [(c["name"], c["entered"]) for c in reply["companies"]] == [("Fox <b>", True)]
    assert len(data(send(action="import", list="company,domains\nCub,cub.com\n"))["companies"]) == 2
    assert len(data(send(action="remove", name="Cub"))["companies"]) == 1
    assert b"not a domain" in send(action="enter", name="X", domains="???").body
    for wrong in ({"action": "enter", "name": ["x"]}, {"action": "enter"}, {"action": "scan"}, {"action": "remove", "name": "X"}):
        assert send(**wrong).status == 400
    assert client.post("/api/company/nobody", {"action": "enter", "name": "X"}).status == 404


def test_assets_are_confirmed_and_tagged(client):
    def send(**body):
        return client.post("/api/asset/corp", body)

    reply = data(send(hosts=["VPN.corp.test", "other.example"], mine="yes", tags=["Berlin <b>"]))
    assert [(m["state"], m["seed"], m["tags"]) for m in reply.values()] == [
        ("confirmed", False, ["Berlin <b>"]), ("confirmed", True, ["Berlin <b>"])]  # fmt: skip
    assert data(send(hosts=["other.example"], forget=True)) == {}
    assert send(hosts=["other.example"], forget=True).status == 400
    send(hosts=["other.example"], mine="yes")
    client.post("/api/domain/corp", {"domain": "other.example", "ours": False})
    assert data(send(hosts=["other.example"]))["other.example"]["state"] == "rejected"
    for wrong in ({}, {"hosts": "x"}, {"hosts": []}, {"hosts": ["a b"]}, {"hosts": ["a.test"], "mine": "maybe"},
                  {"hosts": ["a.test"], "tags": [1]}, {"hosts": ["a.test"], "mine": True}, {"hosts": ["a.test"], "tags": ["x" * 41]}):  # fmt: skip
        assert send(**wrong).status == 400
    assert client.post("/api/asset/nobody", {"hosts": ["a.test"]}).status == 404


def test_errors_do_not_leak_details(client, monkeypatch):
    def broken(*_):
        raise RuntimeError("/secret/path")

    monkeypatch.setattr(view, "build", broken)
    reply = client.get("/api/state/corp")
    assert reply.status == 500 and b"secret" not in reply.body and b"Traceback" not in reply.body


def test_stop_and_resume(client):
    assert data(client.post("/api/stop", {"target": "corp"})) == {"stopped": True}
    assert limits.stopped("corp") and not limits.stopped("other")
    assert data(client.post("/api/resume", {"target": "corp"})) == {"stopped": False}
    assert data(client.post("/api/stop")) == {"stopped": True}
    assert data(client.post("/api/resume", {"target": "corp"})) == {"stopped": True}  # everything is still stopped
    assert data(client.post("/api/resume")) == {"stopped": False}
    assert client.post("/api/stop", {"target": "nobody"}).status == 404


# Jobs


def test_scans_need_confirmation_when_they_are_loud(client, monkeypatch):
    calls = []
    monkeypatch.setattr(scanner, "run", lambda *a, **options: calls.append((a, options)))
    assert client.post("/api/scan/corp", {"profile": "full"}).status == 400
    assert client.post("/api/scan/corp", {"profile": "full", "confirm": "other"}).status == 400
    assert client.post("/api/scan/corp", {"profile": "../lab"}).status == 400
    assert not calls
    assert client.post("/api/scan/corp", {"profile": "full", "confirm": "corp"}).status == 202
    assert client.wait()["status"] == "done"
    assert calls[0][0] == ("corp", "full") and calls[0][1]["present"] is True
    assert client.post("/api/scan/corp", {"profile": "passive"}).status == 202
    client.wait()
    assert calls[1][1]["present"] is False


def test_a_profile_is_rated_when_the_scan_starts(client, world, monkeypatch):
    calls = []
    monkeypatch.setattr(scanner, "run", lambda *a, **options: calls.append(a))
    presets = world / "presets"
    presets.mkdir()
    quiet, loud = "modules: [crt]\n", "modules: [nuclei]\n"
    (presets / "mine.yml").write_text(quiet)
    monkeypatch.setattr(kit, "PRESETS", presets)
    (shown,) = data(client.get("/api/targets"))["profiles"]
    assert shown["intensity"] == "passive"
    (presets / "mine.yml").write_text(loud)
    assert client.post("/api/scan/corp", {"profile": "mine"}).status == 400
    assert not calls
    (shown,) = data(client.get("/api/targets"))["profiles"]
    assert shown["invasive"]


def test_an_invasive_recheck_needs_confirmation(client, world, monkeypatch):
    calls = []
    monkeypatch.setattr(scanner, "verify", lambda *a, **options: calls.append(options["present"]))
    path = world / "scans/corp.lab.20260101-000000/output.json"
    path.write_text(path.read_text().replace('"module": "git"', '"module": "nuclei"'))
    (issue,) = data(client.get("/api/state/corp"))["issues"]
    assert issue["module"] == "nuclei" and issue["needs_confirm"] is True
    address = f"/api/verify/corp/{issue['id']}"
    assert client.post(address).status == 400 and not calls
    assert client.post(address, {"confirm": "corp"}).status == 202
    client.wait()
    assert calls == [True]


def test_exploit_lists_are_refreshed_in_the_background(client, monkeypatch):
    calls = []
    monkeypatch.setattr(web.intel, "keep_fresh", lambda emit: calls.append(emit("quiet")))
    view.build("corp")
    inbox = client.server.events.join()
    client.server.refresh_lists().join(5)
    assert calls == [None] and not view._states
    assert [inbox.get(timeout=1)[1]["target"] for _ in range(2)] == ["corp", "other"]


def test_the_demo_stays_offline(demo, monkeypatch):
    monkeypatch.setattr(web.intel, "keep_fresh", lambda emit: pytest.fail("the demo must not fetch anything"))
    assert demo.server.refresh_lists() is None


def test_one_job_at_a_time_and_its_progress(client, monkeypatch):
    go = threading.Event()

    def run(target, profile, *, present, emit):
        emit("\x1b[1m[DNS_NAME]\x1b[0m\ta.corp.test\tcrt\t(in-scope)")
        emit("[DNS_NAME]          \ta.corp.test\tcrt\t(in-scope)")
        emit("[OPEN_TCP_PORT]     \ta.corp.test:443\tportscan")
        emit("[URL]               \t[200] https://a.corp.test/ - [Home]\thttp")
        emit("[FINDING]           \tSeverity: [HIGH] Confidence: [HIGH] Leak Secret: [hunter2hunter2]\tgit")
        go.wait(5)
        raise KitError("BBOT stopped early")

    monkeypatch.setattr(scanner, "run", run)
    inbox = client.server.events.join()
    assert client.post("/api/scan/corp", {"profile": "passive"}).status == 202
    assert client.post("/api/scan/other", {"profile": "passive"}).status == 409
    go.set()
    job = client.wait()
    assert (job["status"], job["error"]) == ("failed", "BBOT stopped early")
    assert job["found"] == {"hosts": 1, "ports": 1, "sites": 1, "issues": 1}
    events = []
    while not events or events[-1][0] != "state":
        events.append(inbox.get(timeout=5))
    found = [value for name, value in events if name == "found"]
    assert found[2] == {"type": "URL", "value": "https://a.corp.test/"}
    assert found[3]["value"].startswith("Leak") and "hunter2" not in json.dumps(events)
    assert events[-1] == ("state", {"target": "corp"})


def test_secrets_in_the_output_are_hidden():
    lines = []
    emit = web.masked(lines.append)
    emit("[FINDING]  \tRaw result: [hunter2hunter2] RawV2 result: [hunter2hunter2]\ttrufflehog\t(in-scope)")
    emit("[FINDING]  \tSeverity: [HIGH] Raw result: [-----BEGIN PRIVATE KEY-----")
    emit("MIIhunter2")
    emit("[hunter2")
    emit("-----END-----]\ttrufflehog")
    emit("[FINDING]  \tRaw result: [hunter2\thunter2]\ttrufflehog")
    emit("[FINDING]  \tRaw result: […]")  # masked before, and it goes on
    emit("hunter2")
    emit("[INFO] done\n\x1b[1mResults:\x1b[0m here")
    assert "hunter2" not in "".join(lines) and "MII" not in "".join(lines)
    assert lines[-2:] == ["[INFO] done", "Results: here"] and len(lines) == 6


def test_a_crash_in_a_job_is_reported_without_details(client, monkeypatch):
    monkeypatch.setattr(scanner, "run", lambda *a, **k: 1 / 0)
    client.post("/api/scan/corp", {"profile": "passive"})
    job = client.wait()
    assert job["status"] == "failed" and "division" not in job["error"]


def test_events_are_streamed(client):
    connection = http.client.HTTPConnection("127.0.0.1", client.port, timeout=5)
    connection.request("GET", "/api/events", headers={"Cookie": client.cookie})
    reply = connection.getresponse()
    assert reply.headers["Content-Type"] == "text/event-stream"
    assert reply.fp.readline().startswith(b":")
    reply.fp.readline()
    client.server.events.send("state", {"target": "a\nb"})
    assert reply.fp.readline() == b"event: state\n"
    assert reply.fp.readline() == b'data: {"target": "a\\nb"}\n'
    client.server.events.close()
    assert reply.fp.read() == b"\n"
    connection.close()


def test_a_slow_page_does_not_block_the_others():
    events = web.Events()
    slow = events.join()
    for number in range(slow.maxsize + 5):
        events.send("line", {"text": str(number)})
    assert not events._clients
    items = [slow.get_nowait() for _ in range(slow.qsize())]
    assert items[-1] is None  # tells the connection to end


def test_closing_the_server_ends_the_scan(client, monkeypatch, capsys):
    ended = []

    def run(*_, emit, **__):
        try:
            while True:
                time.sleep(0.01)
        finally:
            ended.append(True)  # where the scanner ends BBOT

    monkeypatch.setattr(scanner, "run", run)
    client.post("/api/scan/corp", {"profile": "passive"})
    client.server.jobs.close()
    assert ended and client.wait()["status"] == "stopped"


# The demo


def test_the_demo_never_scans(demo, monkeypatch):
    def forbidden(*_, **__):
        raise AssertionError("the demo must not scan")

    monkeypatch.setattr(scanner, "run", forbidden)
    monkeypatch.setattr(scanner, "verify", forbidden)
    assert data(demo.get("/api/targets"))["demo"] is True
    assert demo.post("/api/scan/corp", {"profile": "passive"}).status == 202
    job = demo.wait()
    assert job["status"] == "done" and job["found"]["hosts"] == job["found"]["issues"] == 1


def test_the_demo_can_prove_a_fix(demo):
    issue = data(demo.get("/api/state/corp"))["issues"][0]
    assert demo.post("/api/verify/corp/ffffffffffff").status == 404
    assert demo.post(f"/api/verify/corp/{issue['id']}").status == 202
    assert demo.wait()["status"] == "done"
    after = data(demo.get("/api/state/corp"))["issues"][0]
    assert after["status"] == "fixed" and after["last_check"]["result"] == "gone"
    assert register.sync("corp")["issues"][issue["id"]]["status"] == "fixed"


def test_the_demo_can_be_stopped(demo):
    limits.stop("corp")
    demo.post("/api/scan/corp", {"profile": "passive"})
    assert demo.wait()["status"] == "stopped"


def test_the_address_depends_on_where_it_runs(monkeypatch):
    monkeypatch.delenv("RECON_UI_PORT", raising=False)
    monkeypatch.setenv("RECON_ENGINE", "local")
    assert web.address() == ("127.0.0.1", 8808, 8808)
    monkeypatch.setenv("RECON_ENGINE", "docker")
    monkeypatch.setenv("RECON_UI_PORT", "9000")
    assert web.address() == ("0.0.0.0", 8808, 9000)
    monkeypatch.setenv("RECON_UI_PORT", "http")
    with pytest.raises(KitError):
        web.address()


def test_a_port_in_use_is_explained(client):
    with pytest.raises(KitError, match="RECON_UI_PORT"):
        web.serve("127.0.0.1", client.port)


def test_owners_and_tickets(demo, monkeypatch):
    monkeypatch.setattr("urllib.request.build_opener", lambda *_: pytest.fail("the demo sent something"))
    issue = data(demo.get("/api/state/corp"))["issues"][0]
    assert issue["owner"] == "" and issue["ticket"] is None
    assert data(demo.post("/api/owner/corp", {"what": "*.corp.test", "owner": "Web"})) == [{"what": "*.corp.test", "owner": "Web"}]
    made = data(demo.post(f"/api/ticket/corp/{issue['id']}"))
    assert made["key"].startswith("DEMO-") and not made["behind"]
    demo.post(f"/api/issue/corp/{issue['id']}", {"action": "close", "reason": "gone"})
    issue = data(demo.get("/api/state/corp"))["issues"][0]
    assert issue["owner"] == "Web" and issue["ticket"]["behind"]
    assert not data(demo.post(f"/api/ticket/corp/{issue['id']}"))["behind"]
    assert demo.post("/api/owner/corp", {"what": "x", "owner": "Web"}).status == 400
    assert demo.post("/api/ticket/corp/abcdef").status == 404
    assert demo.post(f"/api/ticket/corp/{issue['id']}", X_Recon="wrong").status == 403


def test_a_ticket_needs_a_ticket_system(client, monkeypatch, tmp_path):
    monkeypatch.setattr("kit.tickets._settings_file", lambda: tmp_path / "none.yml")
    issue = data(client.get("/api/state/corp"))["issues"][0]
    reply = client.post(f"/api/ticket/corp/{issue['id']}")
    assert reply.status == 400 and "tickets.example.yml" in data(reply)["error"]


def test_an_answer_arrives_line_by_line(demo, monkeypatch, tmp_path):
    monkeypatch.setattr("kit.analyst._settings_file", lambda: tmp_path / "none.yml")
    reply = demo.post("/api/ask/corp", {"question": "What should I fix first, and why?"})
    about, *pieces, last = map(json.loads, reply.body.decode().splitlines())
    assert reply.status == 200 and about["refs"]["E1"] and "[E1]" in "".join(p["text"] for p in pieces)
    assert last == {"done": True, "doubts": []}
    assert demo.post("/api/ask/corp", {"question": "x" * 501}).status == 400
    assert demo.post("/api/ask/corp", {"question": "x", "earlier": [["a"]]}).status == 400
    assert demo.post("/api/ask/corp", {"question": "x"}, X_Recon="wrong").status == 403


def test_one_question_at_a_time(client, monkeypatch, tmp_path):
    monkeypatch.setattr("kit.analyst._settings_file", lambda: tmp_path / "none.yml")
    reply = client.post("/api/ask/corp", {"question": "x"})
    assert reply.status == 400 and "analyst.example.yml" in data(reply)["error"]
    with client.server.asking:
        assert client.post("/api/ask/corp", {"question": "x"}).status == 409
    assert client.post("/api/ask/corp", {"question": "x"}).status == 400  # free again
