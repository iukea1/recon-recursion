import copy
import datetime as dt

import pytest

from kit import KitError, scope

GOOD = {
    "authorization": {"granted_by": "Jane", "expires": dt.date(2030, 1, 1), "max_intensity": "full"},
    "targets": ["Example.com", "192.0.2.0/24", "2001:db8::/48", "198.51.100.7"],
    "blacklist": ["legacy.example.com"],
}


def parse(change=lambda d: None):
    data = copy.deepcopy(GOOD)
    change(data)
    return scope.parse("x", data, "targets/x.yml")


def test_good_file():
    s = parse()
    assert s.max_intensity == "full"
    assert s.as_preset() == {
        "targets": GOOD["targets"],
        "blacklist": GOOD["blacklist"],
        "config": {"scope": {"strict": False}},
    }


def test_intensity_defaults_to_standard():
    assert parse(lambda d: d["authorization"].pop("max_intensity")).max_intensity == "standard"


def test_expiry_day_itself_is_allowed():
    s = parse()
    assert not s.expired(dt.date(2030, 1, 1))
    assert s.expired(dt.date(2030, 1, 2))


@pytest.mark.parametrize(
    "change, message",
    [
        (lambda d: d.pop("authorization"), "missing 'authorization'"),
        (lambda d: d["authorization"].update(granted_by=" "), "granted_by"),
        (lambda d: d["authorization"].pop("expires"), "expires"),
        (lambda d: d["authorization"].update(expires="soon"), "expires"),
        (lambda d: d["authorization"].update(max_intensity="loud"), "max_intensity"),
        (lambda d: d["authorization"].update(expirs=1), "unknown key 'expirs'"),
        (lambda d: d.update(blacklst=[]), "unknown key 'blacklst'"),
        (lambda d: d.update(targets=[]), "'targets' is empty"),
        (lambda d: d.update(targets="example.com"), "list of strings"),
        (lambda d: d.update(targets=["com"]), "not a domain name"),
        (lambda d: d.update(targets=["*.example.com"]), "not a domain name"),
        (lambda d: d.update(targets=["https://example.com/"]), "not a domain name"),
        (lambda d: d.update(targets=["10.0.0.0/8"]), "wider than /16"),
        (lambda d: d.update(targets=["0.0.0.0/0"]), "wider than /16"),
        (lambda d: d.update(blacklist="legacy.example.com"), "list of strings"),
        (lambda d: d.update(strict_scope="yes"), "strict_scope"),
    ],
)
def test_bad_files_are_refused(change, message):
    with pytest.raises(KitError, match=message.replace("*", r"\*")):
        parse(change)


@pytest.mark.parametrize("name", ["../secrets", "a/b", "", "Has.Dot", "-t"])
def test_names_cannot_escape_the_folder(name):
    with pytest.raises(KitError, match="invalid target name"):
        scope.load(name)


def test_broken_yaml_and_missing_file(tmp_path):
    (tmp_path / "bad.yml").write_text("targets: [")
    with pytest.raises(KitError, match="not valid YAML"):
        scope.load("bad", tmp_path)
    with pytest.raises(KitError, match="no scope file"):
        scope.load("absent", tmp_path)


def test_shipped_example_cannot_be_scanned():
    assert scope.load("example").expired()
