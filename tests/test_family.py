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
