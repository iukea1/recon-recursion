from itertools import product

import pytest

from kit import model, score


class Lists:
    """Stands in for intel.Intel."""

    KNOWN = {"CVE-2023-22515": True, "CVE-2021-41773": False, "CVE-2017-9248": False}
    CHANCE = {"CVE-2023-22515": 0.94, "CVE-2024-0001": 0.6, "CVE-2024-0002": 0.02}

    def exploited(self, cve):
        return {"cve": cve, "ransomware": self.KNOWN[cve]} if cve in self.KNOWN else None

    def likelihood(self, cve):
        return self.CHANCE.get(cve)


def issue(name, severity, confidence="HIGH", *, module="nuclei", host="www.example.com", returned=0, **extra):
    found = model.finding(name, module=module, severity=severity, confidence=confidence, host=host, **extra)
    return {**found, "returned": returned, "status": "open"}


def rate(*args, **kwargs):
    return score.rate(issue(*args, **kwargs), Lists())


def points(result):
    return {reason["label"]: reason["points"] for reason in result["reasons"]}


MANY = [f"CVE-2020-{n}" for n in range(1000, 1200)]

# Most urgent first. The order is the test.
TABLE = [
    issue("Confluence admin creation (CVE-2023-22515)", "CRITICAL", "CONFIRMED", host="wiki.example.com", returned=1),
    issue("TruffleHog - AWS", "CRITICAL", "CONFIRMED", module="trufflehog", url="https://www.example.com/app.js"),
    issue("Apache path traversal (CVE-2021-41773)", "HIGH", host="old.example.com"),
    issue("Telerik key (CVE-2017-9248)", "LOW", "MEDIUM", module="telerik"),
    issue("Remote code execution (CVE-2024-0001)", "CRITICAL"),
    issue("BadDNS dangling CNAME", "HIGH", module="baddns", description="Dangling CNAME, probable subdomain takeover"),
    issue("Redis without password", "HIGH", host="db.example.com", port=6379),
    issue("Exposed .git config", "MEDIUM", module="git", url="https://staging.example.com/.git/config", returned=1),
    issue("SQL injection", "HIGH", url="https://www.example.com/search"),
    issue("Reflected XSS", "MEDIUM", url="https://www.example.com/search"),
    issue("Possible SQL injection", "HIGH", "LOW", module="lightfuzz"),
    issue("Old jQuery (CVE-2024-0002)", "LOW", module="retirejs"),
    issue("Shodan - Possible Vulnerabilities", "INFO", "LOW", module="shodan_idb", cves=["CVE-2023-22515", *MANY]),
    issue("Login page", "INFO", url="https://www.example.com/login"),
    issue("Shodan - Possible Vulnerabilities", "INFO", "LOW", module="shodan_idb", cves=MANY),
]


def test_a_realistic_list_is_in_a_sensible_order():
    values = [score.rate(row, Lists())["value"] for row in TABLE]
    listed = "\n".join(f"{value:3} {row['name']}" for value, row in zip(values, TABLE))
    assert all(a > b for a, b in zip(values, values[1:])), listed


EVERY = [
    issue(
        "Exposed password (x)", severity, confidence, module=module, host=host, port=port, returned=returned, cves=cves
    )
    for severity, confidence, module, host, port, returned, cves in product(
        model.SEVERITIES,
        ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CONFIRMED"),
        ("nuclei", "trufflehog"),
        ("example.com", "admin.example.com"),
        (None, 5432),
        (0, 2),
        ([], ["CVE-2024-0001"], ["CVE-2021-41773"], ["CVE-2023-22515"]),
    )
]


def test_the_points_always_add_up():
    for row in EVERY:
        result = score.rate(row, Lists())
        assert result["value"] == sum(reason["points"] for reason in result["reasons"])
        assert 0 <= result["value"] <= 100 and isinstance(result["value"], int)
        assert all(1 <= len(reason["label"].split()) <= 4 and reason["points"] for reason in result["reasons"])


def test_bands_hold_for_every_combination():
    def values(keep):
        return [
            score.rate(row, Lists())["value"] for row in EVERY if keep(row, bool(set(row["cves"]) & set(Lists.KNOWN)))
        ]

    exploited = values(lambda r, known: known and r["confidence"] != "LOW" and r["severity"] != "INFO")
    medium = values(lambda r, known: not known and r["severity"] == "MEDIUM")
    assert min(exploited) >= score.EXPLOITED_FROM > max(medium)
    assert max(values(lambda r, known: r["severity"] == "INFO")) <= score.INFO_LIMIT
    assert max(values(lambda r, known: r["confidence"] == "LOW")) < min(exploited)


def test_reasons_for_an_exploited_bug():
    result = rate("Confluence (CVE-2023-22515)", "CRITICAL", "MEDIUM")
    assert result["value"] == 100
    assert points(result) == {"Critical severity": 70, "Known exploited": 25, "Used by ransomware": 5}


def test_many_guesses_count_as_one():
    one = rate("Shodan", "INFO", "LOW", cves=MANY[:1])
    assert rate("Shodan", "INFO", "LOW", cves=MANY) == one


def test_an_unconfirmed_issue_says_what_it_lost():
    assert points(rate("SQL injection", "HIGH", "LOW")) == {"High severity": 52, "Not confirmed": -21}


@pytest.mark.parametrize(
    "host, url, label",
    [
        ("vpn.example.com", "", "Login page exposed"),
        ("www.example.com", "https://www.example.com/wp-login.php", "Login page exposed"),
        ("www.example.com", "https://www.example.com/wp-admin/", "Admin page exposed"),
        ("dev2.example.com", "", "Test system exposed"),
        ("latest.example.com", "https://latest.example.com/contest?next=/admin", None),
        ("test.com", "http://test.com/", None),
        ("www.example.com", "http://[broken/admin", None),
    ],
)
def test_where_it_is(host, url, label):
    where = {"Login page exposed", "Admin page exposed", "Test system exposed"}
    assert where & points(rate("x", "LOW", host=host, url=url)).keys() == ({label} if label else set())


@pytest.mark.parametrize(
    "name, extra, label",
    [
        ("Exposed .env file", {}, "Leaked secret"),
        ("Valid credentials found", {}, "Leaked secret"),
        ("AWS key", {"module": "trufflehog"}, "Leaked secret"),
        ("x", {"module": "baddns", "description": "probable subdomain takeover"}, "Domain takeover possible"),
        ("XSS", {"description": "can lead to account takeover"}, None),
        ("Service", {"port": 27017}, "Open database port"),
        ("Missing CSRF token", {"port": 443}, None),
        ("No password policy", {}, None),
    ],
)
def test_what_it_is(name, extra, label):
    what = {"Leaked secret", "Domain takeover possible", "Open database port"}
    assert what & points(rate(name, "HIGH", **extra)).keys() == ({label} if label else set())


def test_coming_back_counts():
    assert points(rate("x", "LOW", returned=3))["Came back after fix"] == 5
