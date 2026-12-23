"""The gate against the real BBOT. Nothing here scans."""

import datetime as dt

import pytest
import yaml

from kit import PRESETS, KitError, gate, limits, model, scope

NAME = "x.test.20300101-000000"
MONDAY_NOON = dt.datetime(2029, 1, 1, 12, tzinfo=dt.timezone.utc)


@pytest.fixture(autouse=True)
def state(monkeypatch, tmp_path):
    monkeypatch.setattr(model, "STATE", tmp_path / "state")


def make_scope(**changes):
    values = {
        "name": "x",
        "granted_by": "Jane",
        "expires": dt.date(2030, 1, 1),
        "targets": ["Example.com", "192.0.2.0/24"],
        "blacklist": ["legacy.example.com"],
        "max_intensity": "standard",
    }
    return scope.Scope(**{**values, **changes})


@pytest.fixture
def run(tmp_path):
    def run(scope_, *extra, profile="passive", interactive=False, now=MONDAY_NOON):
        path = tmp_path / "scope.yml"
        path.write_text(yaml.safe_dump(scope_.as_preset()))
        args = ["-p", str(PRESETS / f"{profile}.yml"), str(path), "-n", NAME, *extra]
        return gate.authorize(scope_, gate.resolve(args), NAME, interactive, now)

    return run


def test_allowed_scans(run):
    assert gate.intensity(run(make_scope())) == "passive"
    assert gate.intensity(run(make_scope(), profile="standard")) == "standard"
    assert "nuclei" in run(make_scope(max_intensity="full"), profile="full", interactive=True)


def test_harmless_bbot_options_pass(run):
    run(make_scope(), "-c", "web.http_timeout=5", "-b", "also-excluded.example.com")


def test_expired(run):
    with pytest.raises(KitError, match="expired"):
        run(make_scope(), now=dt.datetime(2030, 1, 2, tzinfo=dt.timezone.utc))


@pytest.mark.parametrize(
    "extra, message",
    [
        (["-t", "evil.example"], "targets differ"),
        (["-tevil.example"], "targets differ"),
        (["--targ", "evil.example"], "targets differ"),  # argparse accepts abbreviations
        (["-s", "evil.example"], "seeds"),
        (["-c", "scope.search_distance=1"], "search_distance"),
        (["-n", "other"], "scan name"),
    ],
)
def test_every_way_to_widen_a_scan_is_refused(run, extra, message):
    with pytest.raises(KitError, match=message):
        run(make_scope(), *extra)


@pytest.mark.parametrize(
    "seed, strict, message",
    [
        ("vpn.example.com", False, None),
        ("192.0.2.7", False, None),
        ("vpn.example.com", True, "outside the scope file"),
        ("evil.example", False, "outside the scope file"),
        ("example.com.evil.example", False, "outside the scope file"),
        ("legacy.example.com", False, "outside the scope file"),  # on the blacklist
        ("AS1234", False, "seeds that are neither"),
        ("https://vpn.example.com/", False, "outside the scope file"),  # only plain hosts
    ],
)
def test_confirmed_assets_may_be_seeds_only_inside_the_scope(tmp_path, seed, strict, message):
    def authorize(seeds, known):
        path = tmp_path / "scope.yml"
        path.write_text(yaml.safe_dump(allowed.as_preset() | {"seeds": seeds}))
        baked = gate.resolve(["-p", str(PRESETS / "passive.yml"), str(path), "-n", NAME])
        return gate.authorize(allowed, baked, NAME, False, MONDAY_NOON, known=known)

    allowed = make_scope(strict=strict)
    if message:
        with pytest.raises(KitError, match=message):
            authorize([*allowed.targets, seed], [seed])
        return
    assert authorize([*allowed.targets, seed], [seed])
    with pytest.raises(KitError, match="neither in the scope file nor confirmed"):
        authorize([*allowed.targets, seed], [])
    with pytest.raises(KitError, match="doesn't start at every target"):
        authorize([seed], [seed])


def test_targets_hidden_in_a_profile(tmp_path):
    (tmp_path / "scope.yml").write_text(yaml.safe_dump(make_scope().as_preset()))
    (tmp_path / "sneaky.yml").write_text("targets: [evil.example]\nmodules: [http]\n")
    baked = gate.resolve(["-p", str(tmp_path / "sneaky.yml"), str(tmp_path / "scope.yml"), "-n", NAME])
    with pytest.raises(KitError, match="targets differ"):
        gate.authorize(make_scope(), baked, NAME, False, MONDAY_NOON)


@pytest.mark.parametrize("module", ["nuclei", "portscan"])
def test_louder_modules_cannot_be_added(run, module):
    with pytest.raises(KitError, match="'full' intensity"):
        run(make_scope(), "-m", module, profile="lab")


def test_quiet_profiles_drop_louder_modules(run):
    """The profile's own filters win over -m, before the gate is even needed."""
    assert "nuclei" not in run(make_scope(), "-m", "nuclei", profile="standard")


def test_strict_scope_cannot_be_turned_off(run):
    run(make_scope(strict=True))
    with pytest.raises(KitError, match="strict_scope"):
        run(make_scope(strict=True), "-c", "scope.strict=false")


def test_intensity_ceiling(run):
    with pytest.raises(KitError, match="only allows 'passive'"):
        run(make_scope(max_intensity="passive"), profile="standard")


def test_invasive_never_runs_unattended(run):
    with pytest.raises(KitError, match="need a person"):
        run(make_scope(max_intensity="full"), profile="full", interactive=False)


def test_bbot_errors_are_readable(run):
    with pytest.raises(KitError, match="BBOT rejected"):
        run(make_scope(), "-p", "web-basic")


def test_stopped_targets_are_refused(run):
    limits.stop("x")
    with pytest.raises(KitError, match="are stopped"):
        run(make_scope())
    limits.resume("x")
    limits.stop()
    with pytest.raises(KitError, match="are stopped"):
        run(make_scope())
    limits.resume()
    run(make_scope())


def test_only_inside_the_allowed_hours(run):
    night = make_scope(limits=limits.Limits(hours=(22 * 60, 6 * 60)))
    with pytest.raises(KitError, match="may only be scanned 22:00-06:00 UTC. Try again after 2029-01-01 22:00"):
        run(night)
    run(night, now=MONDAY_NOON.replace(hour=23))


SLOW = limits.Limits(max_rate=20)


def test_the_rate_reaches_bbot(run):
    everything = make_scope(max_intensity="full", limits=SLOW)
    assert "nuclei" in run(everything, profile="full", interactive=True)
    run(everything, "-c", "web.http_rate_limit=5", profile="full", interactive=True)


@pytest.mark.parametrize(
    "setting",
    [
        "web.http_rate_limit=0",
        "web.http_rate_limit=21",
        "dns.brute_rate_limit=0",
        "modules.nuclei.ratelimit=150",
        "modules.portscan.rate=300",
        "modules.webbrute_shortnames.rate=0",
        "modules.gowitness.threads=0",
    ],
)
def test_a_faster_scan_is_refused(run, setting):
    with pytest.raises(KitError, match=setting.split("=")[0]):
        run(make_scope(max_intensity="full", limits=SLOW), "-c", setting, profile="full", interactive=True)


def test_modules_without_a_speed_limit_are_refused(run):
    with pytest.raises(KitError, match="legba, medusa can't keep to"):
        run(make_scope(max_intensity="full", limits=SLOW), "-m", "legba", "medusa", profile="lab", interactive=True)


def test_suppliers_are_only_watched(run):
    assert run(make_scope(kind="supplier", max_intensity="passive"))
    # Even if someone builds a Scope that the loader would have refused.
    with pytest.raises(KitError, match="is a supplier"):
        run(make_scope(kind="supplier"), profile="standard")


def test_edited_files_are_read_again(tmp_path, monkeypatch):
    """The web UI judges many scans in one process."""
    path = tmp_path / "p.yml"
    path.write_text("modules: [http]")
    assert set(gate.module_flags(gate.resolve(["-p", str(path)]))) == {"http"}
    path.write_text("modules: [nuclei]\nconfig: {scope: {search_distance: 1}}")
    baked = gate.resolve(["-p", str(path)])
    assert "nuclei" in gate.module_flags(baked)
    assert baked.config["scope"]["search_distance"] == 1
    from bbot.core import CORE

    monkeypatch.setattr(CORE.files_config, "get_custom_config", lambda: {"scope": {"search_distance": 2}})
    assert gate.resolve(["-m", "http"]).config["scope"]["search_distance"] == 2


# Rechecks


@pytest.fixture
def recheck(tmp_path):
    def recheck(
        scope_, host, *extra, seeds=None, seeds_given=None, profile="lab", interactive=False, now=MONDAY_NOON, **preset
    ):
        seeds = seeds or [f"http://{host}:8081/"]
        path = tmp_path / "recheck.yml"
        narrowed = {"targets": [host], "seeds": seeds_given or seeds, "config": {"scope": {"strict": True}}}
        path.write_text(yaml.safe_dump(narrowed | {"blacklist": scope_.blacklist} | preset))
        baked = gate.resolve(["-p", str(PRESETS / f"{profile}.yml"), str(path), "-n", NAME, *extra])
        return gate.authorize_recheck(scope_, host, seeds, baked, NAME, interactive, now)

    return recheck


@pytest.mark.parametrize("host", ["example.com", "dev.example.com", "192.0.2.7"])
def test_one_host_inside_the_scope_can_be_checked_again(recheck, host):
    assert "git" in recheck(make_scope(), host)


def test_a_narrowed_scan_is_not_a_normal_scan(run, tmp_path):
    """The normal way in keeps asking for exactly the targets in the file."""
    narrowed = make_scope(targets=["dev.example.com"])
    path = tmp_path / "narrow.yml"
    path.write_text(yaml.safe_dump(narrowed.as_preset()))
    baked = gate.resolve(["-p", str(PRESETS / "lab.yml"), str(path), "-n", NAME])
    with pytest.raises(KitError, match="targets differ"):
        gate.authorize(make_scope(), baked, NAME, False, MONDAY_NOON)


@pytest.mark.parametrize(
    "changes, host, message",
    [
        ({}, "evil.example", "outside the scope"),
        ({}, "notexample.com", "outside the scope"),
        ({}, "198.51.100.1", "outside the scope"),
        ({"strict": True}, "dev.example.com", "outside the scope"),
        ({}, "legacy.example.com", "blacklist"),
        ({}, "old.legacy.example.com", "blacklist"),
        ({"blacklist": ["192.0.2.0/28"]}, "192.0.2.7", "blacklist"),
        ({"kind": "supplier", "max_intensity": "passive"}, "example.com", "is a supplier"),
        ({"expires": dt.date(2028, 1, 1)}, "example.com", "expired"),
        ({"limits": limits.Limits(hours=(0, 60))}, "example.com", "may only be scanned"),
        ({"max_intensity": "passive"}, "example.com", "only allows 'passive'"),
        ({"limits": SLOW}, "example.com", "rate_limit is unlimited"),
    ],
)
def test_rechecks_that_are_refused(recheck, changes, host, message):
    with pytest.raises(KitError, match=message):
        recheck(make_scope(**changes), host)


@pytest.mark.parametrize("host", ["", "192.0.2.0/24", "example.com/path", "example.com -t evil.example", "-t"])
def test_a_recheck_needs_one_plain_host(host):
    with pytest.raises(KitError, match="no single host"):
        gate.may_recheck(make_scope(), host, MONDAY_NOON)


def test_a_stopped_target_is_not_checked_again(recheck):
    limits.stop("x")
    with pytest.raises(KitError, match="are stopped"):
        recheck(make_scope(), "example.com")


def test_passive_scopes_allow_no_connections():
    quiet = make_scope(max_intensity="passive")
    gate.may_recheck(quiet, "example.com", MONDAY_NOON)
    with pytest.raises(KitError, match="only allows passive"):
        gate.may_recheck(quiet, "example.com", MONDAY_NOON, active=True)


@pytest.mark.parametrize(
    "extra, preset, message",
    [
        (["-t", "www.example.com"], {}, "other targets"),
        (["-s", "http://www.example.com/"], {}, "seeds outside"),
        (["-s", "http://dev.example.com/other"], {}, "seeds outside"),
        ([], {"config": {"scope": {"strict": False}}}, "strict scope"),
        ([], {"blacklist": []}, "drops blacklist"),
        (["-c", "scope.search_distance=1"], {}, "search_distance"),
        (["-n", "other"], {}, "scan name"),
        (["-m", "nuclei"], {}, "'full' intensity"),
    ],
)
def test_a_recheck_cannot_be_widened(recheck, extra, preset, message):
    with pytest.raises(KitError, match=message):
        recheck(make_scope(), "dev.example.com", *extra, **preset)


def test_an_invasive_recheck_needs_a_person(recheck):
    s = make_scope(max_intensity="full")
    with pytest.raises(KitError, match="need a person"):
        recheck(s, "example.com", profile="full")
    assert "nuclei" in recheck(s, "example.com", profile="full", interactive=True)


SEEDS = ["https://dev.example.com:443/", "http://dev.example.com:80//a//b?q=1", "dev.example.com:22"]


@pytest.mark.parametrize("asked", SEEDS)
def test_recheck_seeds_are_compared_as_bbot_writes_them(recheck, asked):
    assert recheck(make_scope(), "dev.example.com", seeds=[asked])


@pytest.mark.parametrize(
    "seeds",
    [
        ["https://dev.example.com/", "https://evil.example/"],
        ["https://dev.example.com:8443/"],
        ["http://dev.example.com/"],
        ["https://dev.example.com/", "https://dev.example.com/more"],
        ["https://sub.dev.example.com/"],
    ],
)
def test_rechecks_with_other_seeds_are_refused(recheck, seeds):
    with pytest.raises(KitError, match="seeds outside"):
        recheck(make_scope(), "dev.example.com", seeds=["https://dev.example.com/"], seeds_given=seeds)


def test_a_seed_on_another_host_is_refused_even_when_asked_for(recheck):
    with pytest.raises(KitError, match="seeds outside"):
        recheck(make_scope(), "dev.example.com", seeds=["https://evil.example/"])


def test_recheck_refuses_an_address_on_the_blacklist():
    scope = make_scope(targets=["example.com"], blacklist=["203.0.113.0/24"])
    gate.may_recheck(scope, "dev.example.com", active=True, addresses=["192.0.2.1"])
    with pytest.raises(KitError, match="203.0.113.5, which is on the blacklist"):
        gate.may_recheck(scope, "dev.example.com", active=True, addresses=["192.0.2.1", "203.0.113.5"])
