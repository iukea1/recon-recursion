"""Which CVEs are attacked in practice: a local copy of two public lists.

`refresh` downloads both lists whole. A lookup only reads the local copy, so nobody outside
learns which CVEs or products we have. Without a copy every answer is "not known".
"""

import csv
import gzip
import io
import json
import os
import re
import sqlite3
import tempfile
import time
import urllib.request
from contextlib import closing
from datetime import datetime, timezone
from functools import cached_property

from . import KitError, hand_over, model

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
KEV_FILE, EPSS_FILE = "kev.json", "epss.sqlite"
MAX_AGE = 24 * 3600  # both lists change once a day
MAX_DOWNLOAD = 40 * 2**20
MAX_UNPACKED = 200 * 2**20
SILENCE, TOTAL = 20, 120  # seconds without data, seconds for one list

# Words at the end of a product name that do not tell products apart: "Exchange Server" is "Exchange".
SUFFIXES = set("server servers software data center appliance appliances edition editions suite platform".split())
SUFFIXES |= set("application enterprise community core kernel and ce ee".split())
# Names made only of these say nothing without the vendor: "Webmail", "HTTP Server".
GENERIC = SUFFIXES | set(
    """http https web webmail mail email media mobile file files portal gateway manager management service
    services framework client agent product products multiple os js net api cloud network security app
    applications remote desktop backup firewall firewalls router routers plugin sql console controller device
    devices nas gpu vpn access cms commerce config forms docs project reader runtime workspace workstation
    frontend controllers cameras cli ui udp ipv6 compact partner publisher replication viewer sense sentry
    tools""".split()
)
# One product, several names. A bare "Apache" is the web server.
ALIASES = [
    ["apache", "apache http server", "apache httpd", "http server", "httpd"],
    ["iis", "internet information services", "internet information server"],
    ["exchange", "exchange server", "outlook web app", "outlook web access", "outlook on the web", "owa"],
    [
        "netscaler",
        "netscaler adc",
        "netscaler gateway",
        "application delivery controller",
        "citrix adc",
        "citrix gateway",
    ],
    ["connect secure", "pulse connect secure", "ivanti connect secure", "pulse secure"],
    ["zimbra", "zimbra collaboration", "zimbra collaboration suite", "zimbra collaborate suite"],
    ["fortios", "fortigate"],
    ["pan os", "globalprotect"],
    ["big ip", "bigip"],
    ["roundcube", "roundcube webmail"],
    ["log4j", "log4j2"],
    ["magento", "adobe commerce"],
    ["node js", "nodejs"],
    ["next js", "nextjs"],
    ["postgresql", "postgres"],
    ["kubernetes", "k8s"],
    ["sql server", "microsoft sql server", "mssql"],
]
ALIASES = [{tuple(name.split()) for name in group} for group in ALIASES]


def words(text):
    """("next", "js") for "Next.js". Names are compared word by word, so "php" is not in "phpMyAdmin"."""
    return tuple(re.findall(r"[^\W_]+", str(text or "").casefold()))


def is_generic(name):
    return all(word in GENERIC for word in name)


def variants(name):
    """All spellings (tuples of words) that mean the same product as `name` (also a tuple)."""
    found = {name}
    short = name
    while short and short[-1] in SUFFIXES:
        short = short[:-1]
    if short and not is_generic(short):
        found.add(short)
    for group in ALIASES:
        if found & group:
            found |= group
    return found - {()}


def product_names(vendor, product):
    """Spellings of one entry of the exploited list, such as "Confluence Data Center and Server"."""
    vendor = words(vendor)
    if "multiple" in words(product):
        return set()  # "Multiple Products" names no product
    product = re.sub(r"\b(command line|user) interface\b", "", product, flags=re.I)  # a part of the product
    short_forms = re.findall(r"\(([^()]*)\)", product)
    names = set()
    for part in [*re.split(r",|/|&|\band\b|\bor\b", re.sub(r"\([^()]*\)", " ", product)), *short_forms]:
        part = words(part)
        if part and all(word in SUFFIXES for word in part):  # "Core" of WordPress, "Server"
            part = () if names else vendor
        if not part:
            continue
        if part[: len(vendor)] != vendor:
            names |= variants(vendor + part)
        if not is_generic(part) and len("".join(part)) > 2:
            names |= variants(part)
    return names


def _key(cve):
    _, year, number = cve.split("-")
    return int(year) * 10**7 + int(number)


class Intel:
    def __init__(self, kev=None, epss=None):
        """kev: content of kev.json. epss: path of the sqlite file. Both optional."""
        kev = kev if isinstance(kev, dict) else {}
        self._kev = kev.get("exploited") or {}
        self._epss = epss
        self._known = {}
        times = [kev.get("at"), self._query("SELECT value FROM info WHERE name = 'at'")]
        self.updated = min(filter(None, times), default=None)

    def _query(self, sql, *values):
        """First value of the first row, or None. A file per call keeps this safe across threads."""
        if not self._epss:
            return None
        try:
            with closing(sqlite3.connect(f"{self._epss.as_uri()}?mode=ro&immutable=1", uri=True)) as db:
                row = db.execute(sql, values).fetchone()
        except sqlite3.Error:
            return None
        return row[0] if row else None

    def exploited(self, cve):
        """The entry of CISA's exploited list, or None."""
        return self._kev.get(str(cve).upper())

    def likelihood(self, cve):
        """Chance (0 to 1) that someone attacks this bug in the next 30 days, or None."""
        cve = str(cve).upper()
        if not model.CVE.fullmatch(cve):
            return None
        if cve not in self._known:
            self._known[cve] = self._query("SELECT score FROM epss WHERE cve = ?", _key(cve))
        return self._known[cve]

    @cached_property
    def _by_name(self):
        found = {}
        for entry in self._kev.values():
            for name in product_names(entry["vendor"], entry["product"]):
                found.setdefault(name, []).append(entry)
        return found

    def products(self, text):
        """Exploited bugs in the product called `text`, newest first."""
        found = {entry["cve"]: entry for name in variants(words(text)) for entry in self._by_name.get(name, ())}
        return sorted(found.values(), key=lambda entry: (entry["added"], entry["cve"]), reverse=True)

    @property
    def empty(self):
        return not self._kev


def _folder():
    return model.STATE / "_intel"


def _stamp(path):
    try:
        stat = path.stat()
    except OSError:
        return None
    return stat.st_mtime_ns, stat.st_size, stat.st_ino


_loaded = (None, None)


def load():
    """The local copy. Read once, then again only after a refresh, so calling this is cheap."""
    global _loaded
    kev, epss = _folder().resolve() / KEV_FILE, _folder().resolve() / EPSS_FILE
    key = (kev, _stamp(kev), _stamp(epss))
    before, intel = _loaded
    if before != key:
        try:
            data = json.loads(kev.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = None
        intel = Intel(data, epss if key[2] else None)
        _loaded = (key, intel)
    return intel


def _download(url):
    end = time.monotonic() + TOTAL
    body = bytearray()
    with urllib.request.urlopen(url, timeout=SILENCE) as response:
        if not response.geturl().startswith("https://"):
            raise ValueError("it was moved to an address without https")
        while chunk := response.read(2**16):
            body += chunk
            if len(body) > MAX_DOWNLOAD:
                raise ValueError("it is larger than expected")
            if time.monotonic() > end:
                raise ValueError("the download took too long")
    return bytes(body)


def _parse_kev(body):
    found = {}
    for row in json.loads(body)["vulnerabilities"]:
        cve = str(row["cveID"]).upper()
        if model.CVE.fullmatch(cve):
            found[cve] = {
                "cve": cve,
                "vendor": str(row["vendorProject"]).strip()[:200],
                "product": str(row["product"]).strip()[:200],
                "name": str(row.get("vulnerabilityName") or "").strip()[:300],
                "ransomware": str(row.get("knownRansomwareCampaignUse")).lower() == "known",
                "added": str(row.get("dateAdded") or "")[:10],
            }
    if not found:
        raise ValueError("it is empty")
    return found


def _parse_epss(body):
    """[(key, score)] from the CSV: a comment line, then cve,epss,percentile."""
    with gzip.GzipFile(fileobj=io.BytesIO(body)) as packed:
        text = packed.read(MAX_UNPACKED + 1)
    if len(text) > MAX_UNPACKED:
        raise ValueError("it is larger than expected")
    lines = (line for line in io.StringIO(text.decode()) if not line.startswith("#"))
    rows = csv.DictReader(lines)
    if not {"cve", "epss"} <= set(rows.fieldnames or ()):
        raise ValueError("its format changed")
    found = [(_key(r["cve"]), float(r["epss"])) for r in rows if r["epss"] and model.CVE.fullmatch(r["cve"])]
    if not found or not all(0 <= score <= 1 for _, score in found):
        raise ValueError("its format changed")
    return found


def _write_kev(path, found):
    path.write_text(json.dumps({"at": _now(), "exploited": found}, separators=(",", ":")), encoding="utf-8")


def _write_epss(path, found):
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE info (name TEXT PRIMARY KEY, value TEXT)")
        db.execute("INSERT INTO info VALUES ('at', ?)", [_now()])
        db.execute("CREATE TABLE epss (cve INTEGER PRIMARY KEY, score REAL)")
        db.executemany("INSERT OR REPLACE INTO epss VALUES (?, ?)", found)


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _replace(name, write, found):
    """Write next to the old copy, then swap, so readers never see half a file."""
    folder = _folder()
    folder.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".new-", dir=folder) as scratch:
        path = model.Path(scratch) / name
        hand_over(path.parent)  # so that it can be deleted if this gets killed
        write(path, found)
        os.replace(path, folder / name)
    hand_over(folder / name)


def refresh():
    """Download both lists. A list that fails keeps its old copy, and the other one is still updated."""
    problems = []
    for label, url, parse, name, write in (
        ("CISA exploited list", KEV_URL, _parse_kev, KEV_FILE, _write_kev),
        ("EPSS list", EPSS_URL, _parse_epss, EPSS_FILE, _write_epss),
    ):
        try:
            found = parse(_download(url))
        except (OSError, EOFError, ValueError, KeyError, TypeError, AttributeError, csv.Error) as error:
            problems.append(f"{label} ({' '.join(str(error).split())[:120] or type(error).__name__})")
            continue
        _replace(name, write, found)
    if problems:
        raise KitError(
            f"could not update the {' and the '.join(problems)}; any older copy stays in use, try again later"
        )


def keep_fresh(emit=print):
    """Refresh the lists if they are more than a day old. A failure is a message, never the end of a scan."""
    files = [_folder() / name for name in (KEV_FILE, EPSS_FILE)]
    if all(f.is_file() and time.time() - f.stat().st_mtime < MAX_AGE for f in files):
        return
    try:
        refresh()
    except KitError as e:
        emit(f"Exploit lists: {e}")
