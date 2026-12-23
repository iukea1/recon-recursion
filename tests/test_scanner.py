"""A stand-in for the bbot command writes small results. The gate and its parser are the real ones."""

import datetime as dt
import inspect
import json
import signal
import sys
import tempfile
import threading
import time

import pytest
import yaml

from kit import KitError, assets, checks, diff, gate, intel, limits, model, register, scanner, scope

FAKE = """#!{python}
import json, os, pathlib, signal, sys, time
args = sys.argv
name, out = args[args.index("-n") + 1], pathlib.Path(args[args.index("-o") + 1])
plan = json.loads(pathlib.Path(__file__).with_name("plan.json").read_text())
preset = pathlib.Path(args[args.index("-n") - 1]).read_text()
pathlib.Path(__file__).with_name("seen.json").write_text(json.dumps(
    {{"args": args, "env": dict(os.environ), "stdin": sys.stdin.read(), "preset": preset}}))
folder = out / name
folder.mkdir(parents=True)
if plan.get("stubborn"):
    signal.signal(signal.SIGINT, signal.SIG_IGN)
scan = lambda status: {{"type": "SCAN", "data_json": {{"status": status, "preset": {{"modules": []}}}}}}
with (folder / "output.json").open("w") as f:
    for event in [scan("RUNNING"), *plan.get("events", [])]:
        f.write(json.dumps(event) + "\\n")
    f.flush()
    for line in plan.get("lines", []):
        print(line, flush=True)
    try:
        time.sleep(plan.get("sleep", 0))
    except KeyboardInterrupt:
        print("[WARN] Aborting scan", flush=True)
        if not plan.get("finishes_anyway"):
            sys.exit(0)
    if not plan.get("unfinished"):
        f.write(json.dumps(scan("FINISHED")) + "\\n")
sys.exit(plan.get("code", 0))
"""

URL = "http://dev.example.com:8080/"
SITE = {
    "type": "URL",
    "host": "dev.example.com",
    "port": 8080,
    "module": "http",
    "tags": ["status-200"],
    "data_json": {"url": URL},
}
GIT = {
    "type": "FINDING",
    "host": "dev.example.com",
    "port": 8080,
    "module": "git",
    "data_json": {
        "name": "Exposed .git config",
        "url": f"{URL}app/.git/config",
        "severity": "MEDIUM",
        "description": "x",
    },
}


def answer(status, path=""):
    return {**SITE, "tags": [f"status-{status}"], "data_json": {"url": URL + path}}


def make_scope(**changes):
    values = {
        "name": "acme",
        "granted_by": "Jane",
        "expires": dt.date(2199, 1, 1),
        "targets": ["example.com", "192.0.2.0/24"],
        "max_intensity": "full",
    }
    return scope.Scope(**{**values, **changes})


@pytest.fixture
def bbot(monkeypatch, tmp_path):
    """Call it with what the next BBOT run should do; .seen() tells how it was started."""
    home = tmp_path / "bin"
    home.mkdir()
    script = home / "bbot"
    script.write_text(FAKE.format(python=sys.executable))
    script.chmod(0o755)
    monkeypatch.setattr(scanner, "BBOT", script)
    monkeypatch.setattr(model, "SCANS", tmp_path / "scans")
    monkeypatch.setattr(model, "STATE", tmp_path / "state")
    monkeypatch.setattr(checks, "run", lambda *a, **k: {"findings": [], "failed": {}, "ran": ["email"]})
    monkeypatch.setattr(checks, "_resolver", lambda: pytest.fail("a test must not ask DNS"))
    monkeypatch.setattr(intel, "refresh", lambda: None)  # downloads
    monkeypatch.delenv("RECON_ENGINE", raising=False)
    monkeypatch.delenv("RECON_OWNER", raising=False)

    def plan(allowed=None, **what):
        chosen = allowed or make_scope()
        monkeypatch.setattr(scope, "load", lambda name, *_: chosen)
        (home / "plan.json").write_text(json.dumps(what))

    plan.started = lambda: (home / "seen.json").exists()
    plan.seen = lambda: json.loads((home / "seen.json").read_text())
    plan.forget = lambda: (home / "seen.json").unlink()
    plan()
    return plan


def quiet(_):
    pass


def folders():
    return sorted(p.name for p in model.SCANS.iterdir()) if model.SCANS.is_dir() else []


# Normal scans


def test_a_scan(bbot, monkeypatch):
    bbot(events=[SITE, GIT], lines=["\x1b[31m[INFO]\x1b[0m Setup soft-failed for otx: No API key set", "[URL]  x"])
    monkeypatch.setenv("_BBOT_ANYTHING", "1")
    said = []
    result = scanner.run("acme", "lab", emit=said.append)
    assert result["changes"] is None and result["health"]["skipped"] == {"otx": "No API key set"}
    assert result["dir"] == model.SCANS / result["name"]
    assert (
        "Target:     example.com, 192.0.2.0/24" in said and "[INFO] Setup soft-failed for otx: No API key set" in said
    )
    assert (result["dir"] / "console.log").read_text() == "[INFO] Setup soft-failed for otx: No API key set\n"
    kit = json.loads((result["dir"] / "kit.json").read_text())
    assert {"git", "http", "excavate", "email"} <= set(kit["modules"])
    seen = bbot.seen()
    assert seen["stdin"] == ""  # BBOT must never wait on its own prompt
    assert "--yes" not in seen["args"]  # it would also trust custom module folders
    assert "--no-deps" not in seen["args"]
    assert not [key for key in seen["env"] if key.startswith("_BBOT_")]  # or BBOT writes empty log files
    issues = register.sync("acme")["issues"]
    assert [i["name"] for i in issues.values()] == ["Exposed .git config"]


def test_changes_are_written(bbot, monkeypatch):
    bbot(events=[SITE])
    stamps = iter(["20270101-000000", "20270102-000000"])
    monkeypatch.setattr(scanner, "_name", lambda allowed, profile, prefix="": f"acme.lab.{next(stamps)}")
    scanner.run("acme", "lab", emit=quiet)
    bbot(events=[SITE, GIT])
    said = []
    result = scanner.run("acme", "lab", emit=said.append)
    assert len(result["changes"]["findings"]["new"]) == 1
    assert "New findings" in (result["dir"] / "changes.md").read_text()
    assert any("compared with acme.lab.20270101-000000" in line for line in said)


def test_known_assets_are_starting_points_and_keep_their_history(bbot):
    found = {"type": "DNS_NAME", "host": "dev.example.com", "data": "dev.example.com", "resolved_hosts": ["192.0.2.9"],
             "module": "crt", "uuid": "DNS_NAME:dev", "parent_chain": ["DNS_NAME:dev"]}  # fmt: skip
    bbot(events=[found, SITE])
    scanner.run("acme", "lab", emit=quiet)
    assert "seeds" not in yaml.safe_load(bbot.seen()["preset"])  # nothing was known yet
    allowed = make_scope()
    assets.mark(allowed, ["vpn.example.com", "elsewhere.test"], mine="yes")
    assets.mark(allowed, ["shop.example.com"], mine="no")
    bbot(allowed, events=[{**found, "module": "SEED"}, SITE])
    said = []
    result = scanner.run("acme", "lab", emit=said.append)
    preset = yaml.safe_load(bbot.seen()["preset"])
    assert preset["targets"] == ["example.com", "192.0.2.0/24"]
    assert preset["seeds"] == ["example.com", "192.0.2.0/24", "vpn.example.com", "dev.example.com"]
    assert any("2 known assets" in line for line in said)
    assert [step["module"] for step in model.load(result["dir"]).hosts["dev.example.com"]["path"]] == ["crt"]


def test_docker_never_installs_tools(bbot, monkeypatch):
    monkeypatch.setenv("RECON_ENGINE", "docker")
    scanner.run("acme", "lab", emit=quiet)
    assert "--no-deps" in bbot.seen()["args"]


def test_dry_run_starts_nothing(bbot):
    said = []
    result = scanner.run("acme", "lab", emit=said.append, dry_run=True)
    assert said[-1] == "Dry run: allowed, nothing was scanned."
    assert result["health"] is None and not bbot.started() and not folders()


@pytest.mark.parametrize("option, setting", [("alerts", "webhook_url"), ("server", "headers")])
def test_missing_destinations(bbot, monkeypatch, option, setting):
    from bbot.core import CORE

    monkeypatch.setattr(CORE.files_config, "get_custom_config", dict)
    with pytest.raises(KitError, match=setting):
        scanner.run("acme", "lab", emit=quiet, **{option: True})
    assert not bbot.started()


@pytest.mark.parametrize("profile", ["nope", "../targets/lab", "addons/alerts", ""])
def test_unknown_profile(bbot, profile):
    with pytest.raises(KitError, match="no profile"):
        scanner.run("acme", profile, emit=quiet)


def test_secrets_are_masked(bbot):
    secret = "Raw result: [AKIAABCDEFGHIJKLMNOP]"
    bbot(lines=[f"[FINDING]           \tFound. {secret}\ttrufflehog\t(in-scope)", f"[WARN] {secret}"])
    said = []
    result = scanner.run("acme", "lab", emit=said.append)
    assert "[FINDING]           \tFound. Raw result: [AKI…OP]\ttrufflehog\t(in-scope)" in said
    assert "ABCDEFGHIJKL" not in "\n".join(said) + (result["dir"] / "console.log").read_text()


def configured(monkeypatch, url):
    from bbot.core import CORE

    monkeypatch.setattr(CORE.files_config, "get_custom_config", lambda: {"modules": {"slack": {"webhook_url": url}}})


def test_alerts_come_last_and_not_from_bbot(bbot, monkeypatch):
    from kit import alerts

    configured(monkeypatch, "https://hooks.example/T/s3cret")
    order = []
    monkeypatch.setattr(intel, "keep_fresh", lambda emit: order.append("lists"))
    monkeypatch.setattr(alerts, "send", lambda found, name, url, emit: order.append((len(found["issues"]), name, url)))
    bbot(events=[SITE, GIT])
    result = scanner.run("acme", "lab", emit=quiet, alerts=True)
    assert order == ["lists", (1, result["name"], "https://hooks.example/T/s3cret")]
    assert "slack" not in json.loads((result["dir"] / "kit.json").read_text())["modules"]
    assert not any(a.endswith("alerts.yml") or "s3cret" in a for a in bbot.seen()["args"])
    order.clear()
    scanner.run("acme", "lab", emit=quiet)
    assert order == ["lists"]


def test_alerts_only_go_over_https(bbot, monkeypatch):
    configured(monkeypatch, "http://hooks.example/T/s3cret")
    with pytest.raises(KitError, match="must start with https") as e:
        scanner.run("acme", "lab", emit=quiet, alerts=True)
    assert "s3cret" not in str(e.value) and not bbot.started()


# A person is present only when the caller says so


def test_present_is_off_by_default():
    for function in (scanner.run, scanner.verify):
        assert inspect.signature(function).parameters["present"].default is False


@pytest.mark.parametrize("present", [False, None, 1, "yes"])
def test_full_scans_need_a_confirmed_person(bbot, monkeypatch, present):
    monkeypatch.setattr("sys.stdin", type("In", (), {"isatty": lambda self: True})())  # a terminal alone proves nothing
    for name in ("RECON_PRESENT", "PRESENT", "INTERACTIVE"):
        monkeypatch.setenv(name, "1")
    with pytest.raises(KitError, match="need a person"):
        scanner.run("acme", "full", emit=quiet, present=present, extra=("--yes",))
    assert not bbot.started()


def test_a_confirmed_full_scan_runs(bbot):
    scanner.run("acme", "full", emit=quiet, present=True)
    assert bbot.started()


def test_confirmation_does_not_lift_the_ceiling(bbot):
    bbot(make_scope(max_intensity="standard"))
    with pytest.raises(KitError, match="only allows 'standard'"):
        scanner.run("acme", "full", emit=quiet, present=True)


def test_extra_arguments_pass_the_gate(bbot):
    with pytest.raises(KitError, match="targets differ"):
        scanner.run("acme", "lab", emit=quiet, extra=("-t", "evil.example"))
    assert not bbot.started()


# Scans that end early


def expect_unfinished(name):
    scan_dir = model.SCANS / name
    assert not diff.load(scan_dir).finished and not model.load(scan_dir).finished
    assert not (scan_dir / "kit.json").exists()
    assert model.history("acme") == []


def test_unfinished_scans_do_not_count(bbot):
    for plan in ({"unfinished": True}, {"code": 2}):
        bbot(**plan, lines=["[ERRR] out of disk"])
        with pytest.raises(KitError, match="did not finish.*out of disk"):
            scanner.run("acme", "lab", emit=quiet)
        expect_unfinished(folders()[-1])


@pytest.mark.parametrize("target", ["acme", None])
@pytest.mark.parametrize("finishes_anyway", [False, True])
def test_the_emergency_stop(bbot, target, finishes_anyway):
    bbot(sleep=60, lines=["[INFO] started"], finishes_anyway=finishes_anyway)
    started = time.monotonic()
    with pytest.raises(KitError, match="ended early.*are stopped"):
        scanner.run("acme", "lab", emit=lambda line: line == "[INFO] started" and limits.stop(target))
    assert time.monotonic() - started < 5
    expect_unfinished(folders()[0])
    bbot.forget()
    with pytest.raises(KitError, match="are stopped"):
        scanner.run("acme", "lab", emit=quiet)
    assert not bbot.started()


def test_bbot_is_killed_if_it_ignores_the_stop(bbot, monkeypatch):
    monkeypatch.setattr(scanner, "GRACE", 0.5)
    bbot(sleep=60, lines=["[INFO] started"], stubborn=True)
    started = time.monotonic()
    with pytest.raises(KitError, match="ended early"):
        scanner.run("acme", "lab", emit=lambda line: line == "[INFO] started" and limits.stop("acme"))
    assert time.monotonic() - started < 5
    expect_unfinished(folders()[0])


@pytest.mark.parametrize("change", ["window", "expiry"])
def test_a_scan_ends_when_the_permission_does(bbot, change):
    if change == "window":
        allowed = make_scope(limits=limits.Limits(max_rate=5))
    else:
        allowed = make_scope()
    bbot(allowed, sleep=60, lines=["[INFO] started"])

    def later(line):
        if line == "[INFO] started":
            now = dt.datetime.now(dt.timezone.utc)
            if change == "window":  # a window that closed a minute ago
                minute = now.hour * 60 + now.minute
                allowed.limits = limits.Limits(hours=((minute + 2) % 1440, (minute - 1) % 1440))
            else:
                allowed.expires = now.date() - dt.timedelta(days=1)

    with pytest.raises(KitError, match="ended early.*(may only be scanned|expired)"):
        scanner.run("acme", "lab", emit=later)
    expect_unfinished(folders()[0])


def test_ctrl_c_ends_bbot_in_order(bbot):
    bbot(sleep=60, lines=["[INFO] started"], finishes_anyway=True)

    def interrupt(line):
        if line == "[INFO] started":
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        scanner.run("acme", "lab", emit=interrupt)
    expect_unfinished(folders()[0])


def test_it_works_outside_the_main_thread(bbot):
    """The web UI runs scans in a thread, where Python can't set signal handlers."""
    done = []
    thread = threading.Thread(target=lambda: done.append(scanner.run("acme", "lab", emit=quiet)))
    thread.start()
    thread.join(20)
    assert done and signal.getsignal(signal.SIGINT) is not None


def test_checks_can_be_stopped_too(bbot, monkeypatch):
    seen = []

    def run(allowed, snapshot, active, *, known, may_continue):
        seen.append((list(known), may_continue()))
        limits.stop("acme")
        return {"findings": [], "failed": {"email": may_continue()}, "ran": ["email"]}

    monkeypatch.setattr(checks, "run", run)
    result = scanner.run("acme", "lab", emit=quiet)
    assert seen == [([], None)]
    assert "are stopped" in json.loads((result["dir"] / "kit.json").read_text())["failed"]["email"]


CEILINGS = [("passive", "owned", False), ("lab", "owned", True), ("passive", "supplier", False)]


@pytest.mark.parametrize("profile, kind, active", CEILINGS)
def test_certificates_are_read_only_in_active_scans(bbot, monkeypatch, profile, kind, active):
    asked = []
    answer = {"findings": [], "failed": {}, "ran": []}
    monkeypatch.setattr(checks, "run", lambda s, snap, active, **_: asked.append(active) or answer)
    bbot(make_scope(kind=kind, max_intensity="passive" if kind == "supplier" else "full"))
    scanner.run("acme", profile, emit=quiet)
    assert asked == [active]


# Proof of a fix


@pytest.fixture
def issue(bbot):
    """An exposed .git folder, found by a normal scan."""
    bbot(events=[SITE, GIT])
    scanner.run("acme", "lab", emit=quiet)
    bbot.forget()
    return next(iter(register.sync("acme")["issues"]))


def verify(issue_id, **options):
    return scanner.verify("acme", issue_id, emit=quiet, **options)


def test_a_fix_is_proven(bbot, issue):
    bbot(events=[SITE])
    checked = verify(issue)
    assert (checked["status"], checked["last_check"]["result"]) == ("fixed", "gone")
    scan = checked["last_check"]["scan"]
    assert scan.startswith("acme.verify-lab.") and scan in folders()
    assert len(register.sync("acme")["scans"]) == 1  # it is not a regular scan


def test_a_recheck_touches_one_host(bbot, issue):
    bbot(make_scope(blacklist=["legacy.example.com"], limits=limits.Limits(max_rate=9)), events=[SITE])
    verify(issue)
    preset = yaml.safe_load(bbot.seen()["preset"])
    assert preset["targets"] == ["dev.example.com"]
    assert preset["blacklist"] == ["legacy.example.com"]
    assert preset["config"]["scope"]["strict"] is True
    assert preset["config"]["web"]["http_rate_limit"] == 9
    assert preset["seeds"] == [URL, f"{URL}app/", f"{URL}app/.git/", f"{URL}app/.git/config"]


@pytest.mark.parametrize(
    "plan, result",
    [
        ({"events": [SITE, GIT]}, "still-there"),
        ({"events": [SITE, GIT], "lines": ["[ERRR] git: Setting error state: boom"]}, "still-there"),
        ({"events": []}, "unreachable"),
        # The seed itself, and the port BBOT derives from it, are not an answer.
        (
            {
                "events": [
                    {"type": "OPEN_TCP_PORT", "host": "dev.example.com", "port": 8080, "data": "dev.example.com:8080"}
                ]
            },
            "unreachable",
        ),
        ({"events": [{**SITE, "port": 80, "data_json": {"url": "http://dev.example.com/"}}]}, "unreachable"),
        ({"events": [answer(503)]}, "inconclusive"),
        # A firewall in front of the whole site hides the problem. A lock on the page itself is a fix.
        ({"events": [answer(401)]}, "inconclusive"),
        ({"events": [answer(403)]}, "inconclusive"),
        ({"events": [answer(407)]}, "inconclusive"),
        ({"events": [SITE, answer(403, "app/.git/config")]}, "gone"),
        ({"events": [answer(403, "app/.git/config")]}, "unreachable"),
        ({"events": [SITE, answer(429, "app/")]}, "inconclusive"),
        ({"events": [SITE], "lines": ["[ERRR] git: Setting error state: boom"]}, "inconclusive"),
        ({"events": [SITE], "lines": ["[ERRR] http: Setting error state: boom"]}, "inconclusive"),
        ({"events": [SITE], "lines": ["[INFO] Setup soft-failed for git: no"]}, "inconclusive"),
        ({"events": [SITE], "lines": ["[ERRR] Error in git.handle_event(URL(x)): a.py:1:f(): boom"]}, "inconclusive"),
        ({"events": [SITE], "lines": ["[ERRR] gowitness: Setting error state: boom"]}, "gone"),
        ({"events": [SITE], "unfinished": True}, "inconclusive"),
        ({"events": [SITE], "code": 1}, "inconclusive"),
    ],
)
def test_only_a_healthy_answer_proves_a_fix(bbot, issue, plan, result):
    bbot(**plan)
    checked = verify(issue)
    assert checked["last_check"]["result"] == result
    assert (checked["status"] == "fixed") == (result == "gone")


def test_a_stopped_recheck_proves_nothing(bbot, issue):
    bbot(events=[SITE], sleep=60, lines=["[INFO] started"])
    checked = scanner.verify("acme", issue, emit=lambda line: line == "[INFO] started" and limits.stop("acme"))
    assert checked["last_check"]["result"] == "inconclusive" and checked["status"] == "open"


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"targets": ["other.example"]}, "outside the scope"),
        ({"strict": True}, "outside the scope"),
        ({"blacklist": ["dev.example.com"]}, "blacklist"),
        ({"kind": "supplier", "max_intensity": "passive"}, "supplier"),
        ({"expires": dt.date(2020, 1, 1)}, "expired"),
        ({"max_intensity": "passive"}, "only allows 'passive'"),
    ],
)
def test_refused_rechecks(bbot, issue, changes, message):
    bbot(make_scope(**changes))
    with pytest.raises(KitError, match=message):
        verify(issue)
    assert not bbot.started()
    assert register.sync("acme")["issues"][issue]["last_check"] is None


def test_unknown_issue(bbot):
    with pytest.raises(KitError, match="no issue 'nope'"):
        verify("nope")


def add_issue(bbot, event, profile, **options):
    bbot(events=[event])
    scanner.run("acme", profile, emit=quiet, present=True)
    bbot.forget()
    return next(iter(register.sync("acme")["issues"]))


def test_rechecks_leave_out_what_is_not_needed(bbot):
    issue_id = add_issue(bbot, {**GIT, "module": "badsecrets"}, "full")
    bbot(events=[SITE])
    assert verify(issue_id)["status"] == "fixed"  # nuclei had no part in it, so nobody has to be present
    ran = set(json.loads(next(model.SCANS.glob("acme.verify-*/kit.json")).read_text())["modules"])
    assert {"badsecrets", "http", "excavate"} <= ran
    assert not ran & {"nuclei", "portscan", "dnsbrute", "crt"}


def test_an_invasive_recheck_needs_a_person(bbot):
    issue_id = add_issue(bbot, {**GIT, "module": "nuclei"}, "full")
    with pytest.raises(KitError, match="need a person"):
        verify(issue_id)
    assert not bbot.started()
    bbot(events=[SITE])
    assert verify(issue_id, present=True)["status"] == "fixed"


@pytest.mark.parametrize(
    "origin", ["http://dev.example.com:80", "https://dev.example.com:443", "https://dev.example.com:8443"]
)
@pytest.mark.parametrize("path", ["/", "//a//b", "/a/b?x=1&y=%2F", "/a;b/?q"])
def test_every_web_address_can_be_checked_again(bbot, origin, path):
    data = {**GIT["data_json"], "url": origin + path}
    issue_id = add_issue(bbot, {**GIT, "port": int(origin.rsplit(":")[-1]), "data_json": data}, "lab")
    bbot(events=[{**SITE, "data_json": {"url": origin + "/"}}])
    assert verify(issue_id)["last_check"]["result"] == "gone"


PORT_ISSUE = {
    "type": "FINDING",
    "host": "192.0.2.7",
    "port": 6379,
    "module": "nuclei",
    "data_json": {"name": "Open Redis", "host": "192.0.2.7", "severity": "HIGH", "description": "x"},
}


@pytest.mark.parametrize(
    "event, result",
    [
        ({"type": "PROTOCOL", "host": "192.0.2.7", "port": 6379, "data_json": {"protocol": "REDIS"}}, "gone"),
        ({"type": "PROTOCOL", "host": "192.0.2.7", "port": 22, "data_json": {"protocol": "SSH"}}, "unreachable"),
        ({"type": "OPEN_TCP_PORT", "host": "192.0.2.7", "port": 6379, "data": "192.0.2.7:6379"}, "unreachable"),
        (PORT_ISSUE, "still-there"),
    ],
)
def test_services_that_are_not_websites(bbot, event, result):
    issue_id = add_issue(bbot, PORT_ISSUE, "full")
    bbot(events=[event])
    assert verify(issue_id, present=True)["last_check"]["result"] == result
    assert "192.0.2.7:6379" in bbot.seen()["preset"] and "fingerprintx" in bbot.seen()["preset"]


@pytest.mark.parametrize(
    "url, host, seeds",
    [
        ("https://a.example.com/", "a.example.com", ["https://a.example.com/"]),
        (
            "https://a.example.com/x/y?q=1#z",
            "a.example.com",
            ["https://a.example.com" + p for p in ("/", "/x/", "/x/y?q=1")],
        ),
        ("https://user:pw@a.example.com/", "a.example.com", ["https://a.example.com/"]),
        ("http://a.example.com:80//x//y", "a.example.com", ["http://a.example.com" + p for p in ("/", "/x/", "/x/y")]),
        ("http://a.example.com:443/", "a.example.com", ["http://a.example.com:443/"]),
        ("http://[2001:db8::1]:81/", "2001:db8::1", ["http://[2001:db8::1]:81/"]),
        ("", "h", ["h:22"]),
    ],
)
def test_where_a_recheck_starts(url, host, seeds):
    assert scanner._place({"host": "h", "port": 22, "url": url}) == (host, seeds)


@pytest.mark.parametrize(
    "url",
    ["http://evil.example\\@a.example.com/", "http://a.example.com/ -t x", "http://a.example.com:x/", "http://[a/"],
)
def test_damaged_addresses_are_refused(url):
    with pytest.raises(KitError, match="is damaged"):
        scanner._place({"host": "h", "port": 22, "url": url})


@pytest.mark.parametrize("profile", ["standard", "full"])
def test_every_module_can_be_the_one_that_found_it(profile):
    """Leaving modules out must never break the profile for the one that is needed."""
    host, seeds = "dev.example.com", [URL]
    original = gate.module_flags(gate.resolve(["-p", str(scanner.PRESETS / f"{profile}.yml")]))
    finders = [
        m for m, flags in original.items() if "loud" in flags or "web" in flags or m in ("crt", "dnscaa", "retirejs")
    ]
    for finder in finders:
        left_out = [m for m, flags in original.items() if not scanner._needed(m, flags, finder, set())]
        assert finder not in left_out
        with tempfile.TemporaryDirectory() as tmp:
            args = scanner._arguments(
                tmp, profile, [], {"targets": [host], "seeds": seeds, "exclude_modules": left_out}, "n"
            )
            assert finder in gate.resolve(args).scan_modules


# Proof of a fix for the kit's own checks


@pytest.fixture
def checked(bbot, monkeypatch):
    """checked(finding) -> (issue id, set the next answer of checks.run, calls)"""
    calls, reply = [], {}

    def run(allowed, snapshot, active, **_):
        calls.append((allowed.targets, active, dict(snapshot.sites), dict(snapshot.hosts)))
        return {"findings": [], "failed": {}, "ran": ["email", "lookalike", "certificate"], **reply}

    monkeypatch.setattr(checks, "run", run)

    def prepare(**about):
        found = model.finding("Problem", **about)
        reply.update(findings=[found])
        host = {"type": "DNS_NAME", "host": about["host"], "data": about["host"], "resolved_hosts": ["192.0.2.9"]}
        bbot(events=[host])
        scanner.run("acme", "lab", emit=quiet)
        bbot.forget()
        calls.clear()
        return found, reply, calls

    return prepare


def test_mail_issues_are_checked_without_bbot(bbot, checked):
    found, answer, calls = checked(module="email", host="example.com")
    assert verify(found["id"])["last_check"]["result"] == "still-there"
    answer.update(findings=[], failed={"email": "no DNS answer for example.com"})
    assert verify(found["id"])["last_check"]["result"] == "inconclusive"
    answer.update(failed={}, ran=[])
    assert verify(found["id"])["last_check"]["result"] == "inconclusive"
    answer.update(ran=["email"])
    assert verify(found["id"])["status"] == "fixed"
    assert calls[0][:2] == (["example.com"], False) and not bbot.started()


def resolves_to(monkeypatch, *addresses, fails=False):
    async def lookup(name, kind):
        if fails:
            raise checks.NoAnswer(name)
        return [a for a in addresses if (":" in a) == (kind == "AAAA")]

    monkeypatch.setattr(checks, "_resolver", lambda: lookup)


def test_places_without_a_certificate_are_written_down(bbot, checked):
    _, answer, _ = checked(module="email", host="example.com")
    answer.update(silent=["dev.example.com:443"])
    result = scanner.run("acme", "lab", emit=quiet)
    assert model.load(result["dir"]).silent == {"dev.example.com:443"}


def test_certificates_are_read_again_at_the_present_address(bbot, checked, monkeypatch):
    resolves_to(monkeypatch, "192.0.2.77", "2001:db8::7")  # the scan saw 192.0.2.9
    found, answer, calls = checked(module="certificate", host="dev.example.com", port=8443)
    answer.update(findings=[], silent=["dev.example.com:8443"])
    unproven = verify(found["id"])
    assert (unproven["status"], unproven["last_check"]["result"]) == ("open", "unreachable")
    targets, active, sites, hosts = calls[0]
    assert (targets, active) == (["dev.example.com"], True)
    assert sites == {
        "https://dev.example.com:8443": {"url": "https://dev.example.com:8443", "host": "dev.example.com", "port": 8443}
    }
    assert hosts["dev.example.com"]["ips"] == ["192.0.2.77", "2001:db8::7"]
    calls.clear()
    bbot(make_scope(max_intensity="passive"))
    with pytest.raises(KitError, match="only allows passive"):
        verify(found["id"])
    assert not calls


@pytest.mark.parametrize(
    "addresses, fails, message",
    [
        ([], False, "no longer resolves"),
        ([], True, "no DNS answer"),
        (["192.0.2.9", "203.0.113.5"], False, "now points to 203.0.113.5, which is on the blacklist"),
    ],
)
def test_addresses_that_must_not_be_contacted(bbot, checked, monkeypatch, addresses, fails, message):
    found, _, calls = checked(module="certificate", host="dev.example.com", port=443)
    bbot(make_scope(blacklist=["203.0.113.0/24"]))
    resolves_to(monkeypatch, *addresses, fails=fails)
    with pytest.raises(KitError, match=message):
        verify(found["id"])
    assert not calls


def test_supplier_checks_are_not_repeated(bbot, checked):
    found, answer, calls = checked(module="email", host="example.com")
    bbot(make_scope(kind="supplier", max_intensity="passive"))
    with pytest.raises(KitError, match="supplier"):
        verify(found["id"])
    assert not calls
