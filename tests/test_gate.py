"""The gate against the real BBOT. Nothing here scans."""

import datetime as dt

import pytest
import yaml

from kit import PRESETS, KitError, gate, scope

NAME = "x.test.20300101-000000"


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
    def run(scope_, *extra, profile="passive", interactive=False, today=dt.date(2029, 1, 1)):
        path = tmp_path / "scope.yml"
        path.write_text(yaml.safe_dump(scope_.as_preset()))
        args = ["-p", str(PRESETS / f"{profile}.yml"), str(path), "-n", NAME, *extra]
        return gate.authorize(scope_, gate.resolve(args), NAME, interactive, today)

    return run


def test_allowed_scans(run):
    assert gate.intensity(run(make_scope())) == "passive"
    assert gate.intensity(run(make_scope(), profile="standard")) == "standard"
    assert "nuclei" in run(make_scope(max_intensity="full"), profile="full", interactive=True)


def test_harmless_bbot_options_pass(run):
    run(make_scope(), "-c", "web.http_timeout=5", "-b", "also-excluded.example.com")


def test_expired(run):
    with pytest.raises(KitError, match="expired"):
        run(make_scope(), today=dt.date(2030, 1, 2))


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


def test_targets_hidden_in_a_profile(tmp_path):
    (tmp_path / "scope.yml").write_text(yaml.safe_dump(make_scope().as_preset()))
    (tmp_path / "sneaky.yml").write_text("targets: [evil.example]\nmodules: [http]\n")
    baked = gate.resolve(["-p", str(tmp_path / "sneaky.yml"), str(tmp_path / "scope.yml"), "-n", NAME])
    with pytest.raises(KitError, match="targets differ"):
        gate.authorize(make_scope(), baked, NAME, False, dt.date(2029, 1, 1))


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
