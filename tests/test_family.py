"""Company families from a made-up copy of the public list. Nothing leaves this machine."""

import gzip
from types import SimpleNamespace

import pytest

from kit import KitError, family, intel, model

COMPANIES = [
    (1, "Acme Inc.", "https://www.acme.com/"),
    (2, "Bolt GmbH", "https://bolt.co.uk/"),
    (3, "Sold Ltd", "https://sold.com/"),
    (4, "Deep", "https://deep.io/en/"),
    (5, "Page Only", "https://portal.net/companies/page-only"),
    (6, "Stranger", "https://bought.com/"),
    (7, "Zag", "https://bought.com/"),
    (8, "ACME", "https://acme.test/"),
]
LINKS = [(1, 2, "2020-01-01", ""), (1, 3, "2010-01-01", "2021-05-01"), (2, 4, "", ""), (4, 1, "", ""), (1, 5, "", ""),
         (1, 7, "", ""), (3, 6, "", "")]  # fmt: skip


@pytest.fixture(autouse=True)
def graph(tmp_path, monkeypatch):
    monkeypatch.setattr(model, "STATE", tmp_path)
    rows = [(n, name, family._key(name), site, "") for n, name, site in COMPANIES]
    intel._replace(family.FILE, family.write, (LINKS, rows))


def allowed(targets=("acme.com",), blacklist=()):
    return SimpleNamespace(name="t", targets=list(targets), blacklist=list(blacklist))


def domains(**options):
    return {d["domain"]: d["certainty"] for d in family.build(allowed(**options))["domains"]}


def test_the_whole_family_is_found_once_and_sold_companies_end_it():
    rows = family.update("t", "Q1")["companies"]
    assert [(r["name"], r["depth"]) for r in rows] == [
        ("Acme Inc.", 0), ("Bolt GmbH", 1), ("Deep", 2), ("Page Only", 1), ("Zag", 1), ("Sold Ltd", 1)]  # fmt: skip
    built = {c["name"]: c for c in family.build(allowed())["companies"]}
    assert built["Sold Ltd"]["status"] == "sold" and built["Deep"]["parent"] == "Bolt GmbH"


def test_only_a_company_s_own_website_is_likely():
    family.update("t", "Q1")
    assert domains() == {"bolt.co.uk": "likely", "deep.io": "likely", "portal.net": "possible", "bought.com": "possible"}


def test_covered_refused_and_rejected_domains_are_not_suggested():
    family.update("t", "Q1")
    family.decide("t", "deep.io", False)
    assert set(domains(targets=["acme.com", "shop.bolt.co.uk"], blacklist=["portal.net"])) == {"bought.com"}
    family.update("t")  # remembers the company and the decision
    assert "deep.io" not in domains()
    family.decide("t", "deep.io", True)
    assert "deep.io" in domains()
    other = allowed(targets=["deep.io"])
    assert "deep.io" not in {d["domain"] for d in family.build(allowed(), others=[other])["domains"]}


def test_a_name_must_mean_one_company():
    with pytest.raises(KitError, match="Q1 .*Q8|Q8 .*Q1"):
        family.update("t", "Acme, Ltd.")
    assert family.update("t", "acme inc.")["id"] == "Q1"  # exactly this spelling
    with pytest.raises(KitError, match="no company called"):
        family.update("t", "Nobody")
    with pytest.raises(KitError, match="which company"):
        family.update("other")


@pytest.mark.parametrize("org, extra, expected", [
    ("Bolt", [], "likely"),
    ("", [], "possible"),
    ("Some Agency", [], "possible"),
    ("Bolt", [f"customer{n}.com" for n in range(10)], None),  # a hosting provider's certificate
])  # fmt: skip
def test_certificates(org, extra, expected):
    family.update("t", "Q1")
    cert = {"host": "www.acme.com", "org": org, "domains": ["acme.com", "acme-shop.net", *extra]}
    found = {d["domain"]: d["certainty"] for d in family.build(allowed(), [cert])["domains"]}
    assert found.get("acme-shop.net") == expected
    unrelated = {**cert, "domains": ["other.com", "acme-shop.net"]}
    assert "acme-shop.net" not in {d["domain"] for d in family.build(allowed(), [unrelated])["domains"]}


def test_companies_can_be_entered_without_the_public_list():
    family._graph().unlink()
    family.enter("t", [{"name": "Fox Ltd", "domains": "https://www.fox.co.uk/about, fox.io", "since": "2025"},
                       {"name": "Cub", "domains": "cub.com", "owner": "fox"}, {"name": "Gone", "domains": "gone.com", "until": "2020-02"}])  # fmt: skip
    built = family.build(allowed())
    assert [(c["name"], c["depth"], c["status"]) for c in built["companies"]] == [
        ("Fox Ltd", 0, "owned"), ("Cub", 1, "owned"), ("Gone", 0, "sold")]  # fmt: skip
    assert {d["domain"]: d["certainty"] for d in built["domains"]} == dict.fromkeys(["fox.co.uk", "fox.io", "cub.com"], "yours")


def test_what_you_enter_wins_and_survives_an_update():
    family.update("t", "Q1")
    family.enter("t", [{"name": "Sold Ltd", "domains": "sold.com"}, {"name": "bolt", "until": "2024-01-01"}, {"name": "New"}])
    family.update("t")
    status = {c["name"]: (c["status"], c["parent"]) for c in family.build(allowed())["companies"]}
    assert status["Sold Ltd"][0] == "owned" and status["Bolt GmbH"][0] == "sold" and status["New"] == ("owned", "Acme Inc.")
    assert status["Deep"][0] == "sold"  # went with its owner
    family.remove("t", "Bolt")
    assert {c["name"]: c["status"] for c in family.build(allowed())["companies"]}["Deep"] == "owned"
    with pytest.raises(KitError, match="not entered"):
        family.remove("t", "Bolt")


def test_a_company_can_be_renamed_and_a_domain_taken_back():
    family.decide("t", "fox.io", False)
    family.enter("t", [{"name": "Fxo"}])
    family.enter("t", [{"name": "Fox", "domains": "fox.io"}], was="Fxo")
    built = family.build(allowed())
    assert [c["name"] for c in built["companies"]] == ["Fox"] and built["domains"][0]["domain"] == "fox.io"


def test_owners_in_a_circle_are_still_shown():
    family.enter("t", [{"name": "A1", "owner": "B1"}, {"name": "B1", "owner": "A1"}])
    assert {c["name"] for c in family.build(allowed())["companies"]} == {"A1", "B1"}


@pytest.mark.parametrize("row, message", [
    ({"name": " "}, "name"),
    ({"name": "X", "domains": "localhost"}, "not a domain"),
    ({"name": "X", "domains": "co.uk"}, "not a domain"),
    ({"name": "X", "since": "4/1/2025"}, "2025-04-01"),
    ({"name": "X", "since": "2025-02-30"}, "2025-04-01"),
    ({"name": "X", "since": "2025", "until": "2024"}, "before"),
    ({"name": "X", "owner": "X Inc."}, "itself"),
])  # fmt: skip
def test_a_wrong_entry_saves_nothing(row, message):
    with pytest.raises(KitError, match=message):
        family.enter("t", [{"name": "Fine"}, row])
    assert family.load("t") == {}


def test_a_spreadsheet_list():
    text = "\ufeffCompany;Website;Acquired;Notes;Parent\r\nFox;fox.io fox.com;2025-04-01;secret;\r\n;;;;\r\nCub;;;;Fox\r\n"
    assert family.enter("t", family.read_list(text)) == 2
    saved = family.load("t")["entered"]
    assert saved[0]["domains"] == ["fox.io", "fox.com"] and saved[1]["owner"] == "Fox" and "secret" not in str(saved)
    for bad in ("", "a,b\n1,2"):
        with pytest.raises(KitError):
            family.read_list(bad)


def test_the_download_is_the_whole_list(monkeypatch):
    asked = []
    entity = "http://www.wikidata.org/entity/"
    links = f"a,via,o,start,end\r\n{entity}Q1,P355,{entity}Q2,2020-01-01T00:00:00Z,\r\n{entity}Q2,P749,{entity}Q3,,http://www.wikidata.org/.well-known/genid/x\r\n"
    names = f"c,name,mul,sites,dissolved\r\n{entity}Q1,One,,https://one.com/,\r\n{entity}Q3,,Three,,2001-01-01T00:00:00Z\r\n"

    def download(request):
        asked.append(request.full_url)
        return gzip.compress((links if len(asked) == 1 else names).encode())

    monkeypatch.setattr(intel, "_download", download)
    family.refresh(force=True)
    assert not any("Acme" in url or "acme" in url for url in asked)
    assert [r["name"] for r in family.update("t", "One")["companies"]] == ["One"]  # Q2 has no name
    assert family._parse_links([{"a": f"{entity}Q2", "via": "P749", "o": f"{entity}Q3", "start": "", "end": "x"}]) == [
        (3, 2, "", "unknown")
    ]


def test_a_failed_download_keeps_the_old_copy(monkeypatch):
    def broken(_):
        raise OSError("offline")

    monkeypatch.setattr(intel, "_download", broken)
    family.refresh(force=True)
    assert family.update("t", "Q1")
    family._graph().unlink()
    with pytest.raises(KitError, match="offline"):
        family.refresh()
