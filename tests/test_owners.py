"""Rules for who closes what."""

import pytest

from kit import KitError, model, owners


@pytest.fixture(autouse=True)
def state(monkeypatch, tmp_path):
    monkeypatch.setattr(model, "STATE", tmp_path)


def test_the_most_precise_rule_wins():
    rules = {"*.corp.test": "IT", "*.shop.corp.test": "Shop", "pay.shop.corp.test": "Payments", "tag:Berlin": "Berlin"}
    for host, tags, owner in (
        ("pay.shop.corp.test", ["berlin"], "Payments"),
        ("a.shop.corp.test", [], "Shop"),
        ("shop.corp.test", [], "IT"),
        ("corp.test", ["berlin"], "Berlin"),
        ("evilcorp.test", [], ""),
    ):
        assert owners.find(rules, host, tags)[0] == owner


def test_a_person_wins_over_every_rule():
    owners.save("a", " WWW.corp.test. ", "  Web\n team ")
    issues = [{"host": "www.corp.test", "owner": "Jo"}, {"host": "www.corp.test", "owner": ""}, {"host": "x.test", "owner": ""}]
    assert owners.assign("a", issues, []) == [{"what": "www.corp.test", "owner": "Web team"}]
    assert [(i["owner"], i["owner_rule"]) for i in issues] == [("Jo", ""), ("Web team", "www.corp.test"), ("", "")]


def test_rules_can_be_removed():
    owners.save("a", "tag:Berlin", "Berlin")
    owners.save("a", "tag:Berlin", "")
    assert owners.load("a") == {}
    with pytest.raises(KitError, match="no owner"):
        owners.save("a", "tag:Berlin", "")


@pytest.mark.parametrize("what", ["", "*", "*.", "corp", "tag:", "a b.test", "*.*.corp.test", "https://corp.test/"])
def test_what_is_not_a_host_is_refused(what):
    with pytest.raises(KitError, match="not a host"):
        owners.save("a", what, "IT")
