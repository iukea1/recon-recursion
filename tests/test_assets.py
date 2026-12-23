"""Which assets are ours. Uses the real scope rules of BBOT; nothing is contacted."""

import datetime as dt

import pytest

from kit import KitError, assets, model, scope

NOW = dt.datetime(2029, 1, 1, tzinfo=dt.timezone.utc)


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setattr(model, "STATE", tmp_path)


def allowed(**changes):
    about = {"name": "t", "granted_by": "Jo", "expires": NOW.date(), "targets": ["acme.com", "192.0.2.0/24"],
             "blacklist": ["old.acme.com"]}  # fmt: skip
    return scope.Scope(**{**about, **changes})


def row(host, **about):
    return {"host": host, "ips": ["192.0.2.1"], "ports": [], "sites": [], "last_seen": "2028-12-30T00:00:00Z", **about}


def judge(*rows, issues=(), domains=(), **scope_):
    return {a["host"]: a["mine"] for a in assets.judge(allowed(**scope_), list(rows), issues, domains, NOW)}


@pytest.mark.parametrize(
    "about, score, state",
    [
        ({}, 80, "verified"),
        ({"cloud": {"verdict": "yours"}}, 100, "verified"),
        ({"cloud": {"verdict": "missing"}}, 60, "unsure"),
        ({"cloud": {"verdict": "dangling"}}, 30, "unsure"),
        ({"cloud": {"verdict": "unknown"}}, 80, "verified"),
        ({"ips": []}, 60, "unsure"),
        ({"last_seen": "2028-06-01T00:00:00Z"}, 60, "unsure"),
        ({"last_seen": None}, 60, "unsure"),
    ],
)
def test_confidence(about, score, state):
    mine = judge(row("www.acme.com", **about))["www.acme.com"]
    assert (mine["score"], mine["state"], mine["seed"]) == (score, state, state == "verified")
    assert mine["why"]


def test_a_takeover_needs_a_person():
    issue = {"host": "promo.acme.com", "name": "Dangling CNAME, probable subdomain takeover"}
    assert judge(row("promo.acme.com"), issues=[issue])["promo.acme.com"]["state"] == "unsure"


def test_people_overrule_the_score():
    assets.mark(allowed(), ["www.acme.com"], mine="no")
    assets.mark(allowed(), ["dead.acme.com"], mine="yes", tags=["Berlin"])
    found = judge(row("www.acme.com"), row("dead.acme.com", ips=[]))
    assert (found["www.acme.com"]["state"], found["www.acme.com"]["seed"]) == ("rejected", False)
    assert (found["dead.acme.com"]["state"], found["dead.acme.com"]["seed"]) == ("confirmed", True)
    assets.mark(allowed(), ["www.acme.com"], mine="")
    assert judge(row("www.acme.com"))["www.acme.com"]["state"] == "verified"


def test_only_assets_in_the_scope_file_become_seeds():
    assets.mark(allowed(), ["other.com", "x.old.acme.com", "192.0.2.9", "vpn.acme.com"], mine="yes")
    rows = assets.judge(allowed(), [row("www.acme.com")], [], [], NOW)
    assert assets.seeds(rows) == ["192.0.2.9", "vpn.acme.com", "www.acme.com"]
    where = {r["host"]: r["mine"]["scope"] for r in rows}
    assert (where["other.com"], where["x.old.acme.com"]) == ("outside", "excluded")
    strict = assets.judge(allowed(strict=True), [], [], [], NOW)
    assert assets.seeds(strict) == ["192.0.2.9"]


def test_domains_of_our_companies_are_tracked_with_their_evidence():
    assets.mark(allowed(), ["shop.fox.com", "cub.com", "den.com"], tags=["New"])
    domains = [{"domain": "fox.com", "certainty": "likely", "why": ["Website of Fox", "On the same certificate"]},
               {"domain": "cub.com", "certainty": "possible", "why": ["Hint", "Hint 2"]}]  # fmt: skip
    found = judge(domains=domains)
    assert {h: (m["score"], m["state"], m["seed"]) for h, m in found.items()} == {
        "shop.fox.com": (85, "verified", False), "cub.com": (40, "unsure", False), "den.com": (0, "unsure", False)}  # fmt: skip


def test_suppliers_are_never_ours():
    supplier = allowed(kind="supplier", max_intensity="passive")
    with pytest.raises(KitError, match="supplier"):
        assets.mark(supplier, ["www.acme.com"], mine="yes")
    assets.mark(supplier, ["www.acme.com"], tags=["Payroll"])
    mine = assets.judge(supplier, [row("www.acme.com")], [], [], NOW)[0]["mine"]
    assert (mine["state"], mine["seed"], mine["tags"]) == ("unsure", False, ["Payroll"])


def test_tags():
    assets.mark(allowed(), ["A.acme.com."], tags=["Berlin", " berlin ", "two\x07 words", ""])
    assets.mark(allowed(), ["a.acme.com"], add=["Payments"], drop=["BERLIN"])
    assert assets.load("t")["a.acme.com"]["tags"] == ["two words", "Payments"]
    for bad in (["x" * 41], [str(n) for n in range(11)]):
        with pytest.raises(KitError):
            assets.mark(allowed(), ["a.acme.com"], tags=bad)
    assets.forget("t", ["a.acme.com"])
    assert assets.load("t") == {}


@pytest.mark.parametrize("host", ["", "acme", "https://acme.com/", "a b.com", "10.0.0.0/8", "*.acme.com", "../x.com"])
def test_only_plain_hosts(host):
    with pytest.raises(KitError):
        assets.mark(allowed(), ["ok.acme.com", host], mine="yes")
    assert assets.load("t") == {}


def test_a_damaged_file_is_not_overwritten():
    assets.mark(allowed(), ["a.acme.com"], mine="yes")
    assets._file("t").write_text("{")
    with pytest.raises(KitError, match="backup"):
        assets.mark(allowed(), ["b.acme.com"], mine="yes")
    assert assets._file("t").read_text() == "{"
