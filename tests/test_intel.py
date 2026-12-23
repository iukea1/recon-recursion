import gzip
import io
import json
import threading

import pytest

from kit import KitError, intel, model


def kev_row(cve, vendor, product, ransomware="Unknown", added="2024-01-01"):
    return {
        "cveID": cve,
        "vendorProject": vendor,
        "product": product,
        "vulnerabilityName": f"{product} bug",
        "dateAdded": added,
        "knownRansomwareCampaignUse": ransomware,
    }


KEV = json.dumps(
    {
        "vulnerabilities": [
            kev_row("CVE-2023-22515", "Atlassian", "Confluence Data Center and Server", "Known", "2023-10-05"),
            kev_row("CVE-2022-26134", "Atlassian", "Confluence Server/Data Center"),
            kev_row("CVE-2021-41773", "Apache", "HTTP Server"),
            kev_row("CVE-2025-24813", "Apache", "Tomcat"),
            kev_row("CVE-2024-4577", "PHP Group", "PHP"),
            kev_row("CVE-2016-5734", "phpMyAdmin", "phpMyAdmin"),
            kev_row("CVE-2018-7600", "Drupal", "Core"),
            kev_row("CVE-2021-22205", "GitLab", "Community and Enterprise Editions"),
            kev_row("CVE-2017-7269", "Microsoft", "Internet Information Services (IIS)"),
            kev_row("CVE-2020-3452", "Cisco", "Multiple Products"),
            kev_row("not a cve", "Bad", "Row"),
        ]
    }
).encode()
EPSS = gzip.compress(
    b"#model_version:v2026.06.15,score_date:2026-12-22T12:00:22Z\n"
    b"cve,epss,percentile\nCVE-2023-22515,0.94321,0.99999\nCVE-1999-0001,0.04753,0.92\nCVE-2024-1234567,0.5,0.9\n"
)


@pytest.fixture
def web(tmp_path, monkeypatch):
    """Fake downloads. Change the dict to change what the next download returns."""
    monkeypatch.setattr(model, "STATE", tmp_path)
    pages = {intel.KEV_URL: KEV, intel.EPSS_URL: EPSS}

    def download(url):
        if isinstance(pages[url], Exception):
            raise pages[url]
        return pages[url]

    monkeypatch.setattr(intel, "_download", download)
    return pages


def test_nothing_downloaded(tmp_path, monkeypatch):
    monkeypatch.setattr(model, "STATE", tmp_path / "absent")
    lists = intel.load()
    assert lists.exploited("CVE-2023-22515") is None
    assert lists.likelihood("CVE-2023-22515") is None
    assert lists.products("confluence") == []
    assert lists.updated is None and lists.empty


def test_refresh_then_look_up(web, tmp_path):
    intel.refresh()
    lists = intel.load()
    assert lists.exploited("cve-2023-22515") == {
        "cve": "CVE-2023-22515",
        "vendor": "Atlassian",
        "product": "Confluence Data Center and Server",
        "name": "Confluence Data Center and Server bug",
        "ransomware": True,
        "added": "2023-10-05",
    }
    assert lists.exploited("CVE-2022-26134")["ransomware"] is False
    assert lists.exploited("CVE-1999-0001") is None
    assert lists.likelihood("CVE-1999-0001") == 0.04753
    assert lists.likelihood("CVE-2024-1234567") == 0.5
    assert lists.likelihood("CVE-2000-9999") is None
    assert lists.likelihood("nonsense") is None
    assert lists.updated.endswith("Z")
    assert sorted(p.name for p in (tmp_path / "_intel").iterdir()) == ["epss.sqlite", "kev.json"]


def test_load_reads_once_and_notices_a_refresh(web):
    intel.refresh()
    first = intel.load()
    assert intel.load() is first
    web[intel.EPSS_URL] = gzip.compress(b"cve,epss,percentile\nCVE-1999-0001,0.9,0.92\n")
    intel.refresh()
    assert intel.load().likelihood("CVE-1999-0001") == 0.9


@pytest.mark.parametrize(
    "broken",
    [OSError("offline"), b"<html>sorry</html>", b'{"vulnerabilities": []}', b"[]", b'{"vulnerabilities": [1]}'],
)
def test_a_failed_download_keeps_the_old_copy(web, broken):
    intel.refresh()
    web[intel.KEV_URL] = broken
    with pytest.raises(KitError, match="CISA exploited list.*older copy stays") as error:
        intel.refresh()
    assert "\n" not in str(error.value) and "EPSS" not in str(error.value)
    assert intel.load().exploited("CVE-2023-22515")


@pytest.mark.parametrize(
    "broken", [EPSS[:40], b"plain text", gzip.compress(b"a,b\n1,2\n"), gzip.compress(b"cve,epss\nCVE-1999-0001,7\n")]
)
def test_a_bad_epss_file_still_updates_the_other_list(web, broken):
    web[intel.EPSS_URL] = broken
    with pytest.raises(KitError, match="EPSS list"):
        intel.refresh()
    assert intel.load().exploited("CVE-2023-22515")
    assert intel.load().likelihood("CVE-2023-22515") is None


def test_damaged_files_count_as_missing(web, tmp_path):
    intel.refresh()
    (tmp_path / "_intel" / "kev.json").write_text("[1, 2")
    (tmp_path / "_intel" / "epss.sqlite").write_text("not a database")
    lists = intel.load()
    assert lists.exploited("CVE-2023-22515") is None and lists.likelihood("CVE-2023-22515") is None


def test_lookups_from_several_threads(web):
    intel.refresh()
    lists, results = intel.load(), []
    threads = [threading.Thread(target=lambda: results.append(lists.likelihood("CVE-1999-0001"))) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results == [0.04753] * 8


@pytest.mark.parametrize(
    "text, cves",
    [
        ("Confluence", {"CVE-2023-22515", "CVE-2022-26134"}),
        ("Atlassian Confluence", {"CVE-2023-22515", "CVE-2022-26134"}),
        ("Apache HTTP Server", {"CVE-2021-41773"}),
        ("apache", {"CVE-2021-41773"}),
        ("Apache Tomcat", {"CVE-2025-24813"}),
        ("PHP", {"CVE-2024-4577"}),
        ("phpMyAdmin", {"CVE-2016-5734"}),
        ("Drupal", {"CVE-2018-7600"}),
        ("GitLab", {"CVE-2021-22205"}),
        ("microsoft_iis", {"CVE-2017-7269"}),
        *[(text, set()) for text in ("core", "server", "products", "cisco", "go", "", "nginx")],
    ],
)
def test_products(web, text, cves):
    intel.refresh()
    assert {entry["cve"] for entry in intel.load().products(text)} == cves


class Response(io.BytesIO):
    def __init__(self, body, url="https://lists.example/a"):
        super().__init__(body)
        self.url = url

    def geturl(self):
        return self.url


def test_downloads_are_bounded_and_send_only_the_url(monkeypatch):
    asked = []

    def opened(response):
        monkeypatch.setattr(intel.urllib.request, "urlopen", lambda url, timeout: asked.append(url) or response)

    opened(Response(b"x" * 100))
    assert intel._download("https://lists.example/a") == b"x" * 100
    assert asked == ["https://lists.example/a"]

    monkeypatch.setattr(intel, "MAX_DOWNLOAD", 50)
    opened(Response(b"x" * 100))
    with pytest.raises(ValueError, match="larger"):
        intel._download("https://lists.example/a")
    opened(Response(b"x", url="http://lists.example/a"))
    with pytest.raises(ValueError, match="https"):
        intel._download("https://lists.example/a")
    monkeypatch.setattr(intel, "TOTAL", -1)
    opened(Response(b"x"))
    with pytest.raises(ValueError, match="too long"):
        intel._download("https://lists.example/a")


def test_a_zip_bomb_is_refused(monkeypatch):
    monkeypatch.setattr(intel, "MAX_UNPACKED", 1000)
    with pytest.raises(ValueError, match="larger"):
        intel._parse_epss(gzip.compress(b"0" * 5000))


def test_keep_fresh_downloads_once_a_day_and_never_fails(tmp_path, monkeypatch):
    calls, said = [], []
    monkeypatch.setattr(intel.model, "STATE", tmp_path)

    def refresh():
        calls.append(1)
        if len(calls) == 1:
            raise intel.KitError("no network")
        (tmp_path / "_intel").mkdir(exist_ok=True)
        for name in (intel.KEV_FILE, intel.EPSS_FILE):
            (tmp_path / "_intel" / name).touch()

    monkeypatch.setattr(intel, "refresh", refresh)
    for _ in range(3):
        intel.keep_fresh(said.append)
    assert len(calls) == 2 and said == ["Exploit lists: no network"]
