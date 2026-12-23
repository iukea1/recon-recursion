"""Which companies belong to yours, and which domains may belong to them.

The ownership graph is Wikidata's, downloaded whole, so nobody learns which company we look at.
Domains come from those companies' websites and from certificates that past scans read.

Everything here is a suggestion. Owning a company is no permission to scan it: nothing is added
to a scope file or scanned from here, and one suggestion never leads to the next.
"""

import csv
import gzip
import io
import json
import os
import re
import sqlite3
import time
import urllib.parse
import urllib.request
from collections import deque
from contextlib import closing
from urllib.parse import urlsplit

from . import KitError, hand_over, intel, model

SERVICE = "https://query-next.wikidata.org/sparql?"
FILE = "companies.sqlite"
MAX_AGE = 7 * 24 * 3600
MAX_UNPACKED = 200 * 2**20
MAX_COMPANIES, MAX_DEPTH = 2000, 8
MAX_ON_CERTIFICATE = 10  # a certificate with more domains is a hosting provider's

# has part (P355) and is part of (P749), with the dates of the link
LINKS = """
PREFIX p: <http://www.wikidata.org/prop/> PREFIX ps: <http://www.wikidata.org/prop/statement/>
PREFIX pq: <http://www.wikidata.org/prop/qualifier/> PREFIX wikibase: <http://wikiba.se/ontology#>
SELECT ?a ?via ?o ?start ?end WHERE {
  { ?a p:P355 ?s . ?s ps:P355 ?o . BIND("P355" AS ?via) } UNION { ?a p:P749 ?s . ?s ps:P749 ?o . BIND("P749" AS ?via) }
  ?s wikibase:rank ?rank . FILTER(?rank != wikibase:DeprecatedRank)
  OPTIONAL { ?s pq:P580 ?start } OPTIONAL { ?s pq:P582 ?end } }"""
# their names, websites (P856) and when they were dissolved (P576)
COMPANIES = """
PREFIX wdt: <http://www.wikidata.org/prop/direct/> PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
SELECT ?c (SAMPLE(?en) AS ?name) (SAMPLE(?mu) AS ?mul) (GROUP_CONCAT(DISTINCT STR(?s); separator=" ") AS ?sites)
  (SAMPLE(?d) AS ?dissolved) WHERE {
  { SELECT DISTINCT ?c WHERE { { ?c wdt:P749 ?y } UNION { ?c wdt:P355 ?z } UNION { ?w wdt:P355 ?c } UNION { ?w wdt:P749 ?c } } }
  OPTIONAL { ?c wdt:P856 ?s } OPTIONAL { ?c wdt:P576 ?d }
  OPTIONAL { ?c rdfs:label ?en FILTER(LANG(?en) = "en") } OPTIONAL { ?c rdfs:label ?mu FILTER(LANG(?mu) = "mul") }
} GROUP BY ?c"""

LEGAL = set(
    "inc incorporated corp corporation co company ltd limited llc llp lp plc gmbh ag se sa sas sarl srl spa bv nv ab as"
    " asa oy oyj aps kg kgaa pty pte kk holding holdings group the".split()
)
# Many companies have pages here, so such a domain is nobody's own.
HOSTED = set(
    "archive.org github.io github.com gitlab.io wordpress.com blogspot.com wixsite.com weebly.com squarespace.com"
    " myshopify.com facebook.com linkedin.com instagram.com twitter.com x.com youtube.com amazonaws.com cloudfront.net"
    " azurewebsites.net herokuapp.com netlify.app vercel.app pages.dev web.app".split()
)


# The graph


def _ask(query):
    request = urllib.request.Request(
        SERVICE + urllib.parse.urlencode({"query": query}),
        headers={"Accept": "text/csv", "Accept-Encoding": "gzip", "User-Agent": "attack-surface-kit/1.0"},
    )
    body = intel._download(request)
    if body[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(body)) as packed:
            body = packed.read(MAX_UNPACKED + 1)
        if len(body) > MAX_UNPACKED:
            raise ValueError("it is larger than expected")
    return csv.DictReader(io.StringIO(body.decode()))


def _id(url):
    match = re.fullmatch(r"http://www\.wikidata\.org/entity/Q(\d{1,15})", url or "")
    return int(match[1]) if match else None


def _date(text):
    return text[:10] if re.match(r"\d{4}-\d\d-\d\d", text or "") else ""


def _parse_links(rows):
    found = []
    for row in rows:
        one, other = _id(row["a"]), _id(row["o"])
        if one and other and one != other:
            pair = (one, other) if row["via"] == "P355" else (other, one)
            # An end without a readable date still is an end.
            found.append((*pair, _date(row["start"]), _date(row["end"]) or ("unknown" if row["end"] else "")))
    if not found:
        raise ValueError("it is empty")
    return found


def _parse_companies(rows):
    found = []
    for row in rows:
        number, name = _id(row["c"]), (row["name"] or row["mul"] or "").strip()[:200]
        if number and name:
            found.append((number, name, _key(name), row["sites"][:1000], _date(row["dissolved"])))
    if not found:
        raise ValueError("it is empty")
    return found


def _key(name):
    """The words of a name without legal forms: "Tinkerfox, Inc." is "tinkerfox"."""
    words = intel.words(name)
    return " ".join([w for w in words if w not in LEGAL] or words)


def write(path, found):
    links, companies = found
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE link (parent INTEGER, child INTEGER, start TEXT, end TEXT)")
        db.execute("CREATE TABLE company (id INTEGER PRIMARY KEY, name TEXT, key TEXT, sites TEXT, dissolved TEXT)")
        db.executemany("INSERT INTO link VALUES (?, ?, ?, ?)", links)
        db.executemany("INSERT OR REPLACE INTO company VALUES (?, ?, ?, ?, ?)", companies)
        db.execute("CREATE TABLE site (domain TEXT, company INTEGER)")
        pairs = {(d["domain"], c[0]) for c in companies for d in _sites(c[3]) if d["own"]}
        db.executemany("INSERT INTO site VALUES (?, ?)", sorted(pairs))
        for table, column in (("link", "parent"), ("company", "key"), ("site", "domain")):
            db.execute(f"CREATE INDEX {table}_{column} ON {table} ({column})")


def _graph():
    return model.STATE / "_intel" / FILE


def refresh(force=False):
    path = _graph()
    if not force and path.is_file() and time.time() - path.stat().st_mtime < MAX_AGE:
        return
    try:
        found = _parse_links(_ask(LINKS)), _parse_companies(_ask(COMPANIES))
    except (OSError, EOFError, ValueError, KeyError, TypeError, AttributeError, csv.Error) as error:
        if path.is_file():
            return  # last week's copy is still good
        why = " ".join(str(error).split())[:120] or type(error).__name__
        raise KitError(f"could not download the list of companies ({why}). Try again later") from None
    intel._replace(FILE, write, found)


def _find(db, text):
    """The one company meant by a name or an id such as Q95. KitError with the choices otherwise."""
    if re.fullmatch(r"[Qq]\d{1,15}", text):
        rows = db.execute("SELECT id, name, sites FROM company WHERE id = ?", [int(text[1:])]).fetchall()
    else:
        rows = db.execute(
            "SELECT id, name, sites FROM company WHERE key = ? ORDER BY"
            " (SELECT count(*) FROM link WHERE parent = company.id) DESC LIMIT 9",
            [_key(text)],
        ).fetchall()
        exact = [row for row in rows if row[1].casefold() == text.casefold()]
        rows = exact if len(exact) == 1 else rows
    if not rows:
        raise KitError(f"no company called '{model.mask(text)[:80]}' in Wikidata's list. Try its full name or its Q number")
    if len(rows) > 1:
        choices = ", ".join(f"Q{r[0]} ({' '.join(r[2].split()[:1]) or 'no website'})" for r in rows)
        raise KitError(f"several companies have this name. Use the Q number of yours: {choices}")
    return rows[0][:2]


def _walk(db, root):
    """Everything below the company. Whoever is owned through any current link counts as owned."""
    found = {root: {"parent": "", "depth": 0, "since": "", "until": ""}}
    sold = []
    queue = deque([root])
    while queue and len(found) < MAX_COMPANIES:
        parent = queue.popleft()
        depth = found[parent]["depth"] + 1
        rows = db.execute(
            "SELECT child, max(start), max(end) FROM link JOIN company ON company.id = child"
            " WHERE parent = ? GROUP BY child ORDER BY name, child", [parent],
        )  # fmt: skip
        for child, since, until in rows:
            row = {"parent": f"Q{parent}", "depth": depth, "since": since, "until": until}
            if until:
                sold.append((child, row))
            elif child not in found and depth <= MAX_DEPTH:
                found[child] = row
                queue.append(child)
    for child, row in sold:
        found.setdefault(child, row)
    return found


# Domains


def registered(host):
    """"example.co.uk" for "www.example.co.uk", or "" for something nobody can register."""
    from .checks import _suffix_list

    host = str(host or "").lower().strip(".").removeprefix("*.")
    if not re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+", host) or host.replace(".", "").isdigit():
        return ""
    parts = _suffix_list()(host)
    if parts.suffix:
        return f"{parts.domain}.{parts.suffix}" if parts.domain else ""
    return ".".join(host.split(".")[-2:])  # an ending the list doesn't know, such as .example


def _sites(text):
    """[{domain, own}] of a company's websites. `own`: the address is the domain itself, not a page or a part of it."""
    found = {}
    for url in text.split():
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
        except ValueError:
            continue
        domain = registered(host)
        if domain and domain not in HOSTED:
            plain = re.fullmatch(r"/?([a-z]{2}([-_][a-z]{2})?/?)?", parts.path, re.I) and not parts.query
            own = bool(plain) and host in (domain, f"www.{domain}")
            found[domain] = found.get(domain, False) or own
    return [{"domain": domain, "own": own} for domain, own in found.items()]


# What we keep per target


def _file(target):
    return model.STATE / target / "family.json"


def load(target):
    try:
        return json.loads(_file(target).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save(target, data):
    path = _file(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".new")
    temporary.write_text(json.dumps(data), encoding="utf-8")
    os.replace(temporary, path)
    hand_over(path)


def update(target, company=None):
    """Look up everything the company owns, and remember which company it is."""
    known = load(target)
    company = company or known.get("id")
    if not company:
        raise KitError(f'which company is it? Name it once: ./bbot.sh family {target} "Company Name"')
    with closing(sqlite3.connect(f"{_graph().resolve().as_uri()}?mode=ro", uri=True)) as db:
        root, name = _find(db, company.strip())
        family = _walk(db, root)
        rows = []
        for number, about in family.items():
            label, sites, dissolved = db.execute(
                "SELECT name, sites, dissolved FROM company WHERE id = ?", [number]
            ).fetchone()
            domains = _sites(sites)
            for site in domains:
                others = [n for (n,) in db.execute("SELECT company FROM site WHERE domain = ?", [site["domain"]])]
                # A sold company's website can lead to its buyer.
                site["shared"] = number != root and any(n not in family for n in others)
            rows.append({"id": f"Q{number}", "name": label, **about, "dissolved": dissolved, "domains": domains})
    data = {"id": f"Q{root}", "name": name, "at": intel._now(), "companies": _in_order(rows)}
    _save(target, {**data, "not_ours": known.get("not_ours", [])})
    return data


def _in_order(rows):
    """Each company below its owner, and sold ones last."""
    below = {}
    for row in rows:
        below.setdefault(row["parent"] if row["depth"] else None, []).append(row)
    done, stack = [], list(below.get(None, []))
    seen = set()
    while stack:
        row = stack.pop()
        if row["id"] in seen:
            continue
        seen.add(row["id"])
        done.append(row)
        stack += [r for r in reversed(below.get(row["id"], [])) if r["depth"] == row["depth"] + 1]
    return done + [row for row in rows if row["id"] not in seen]


def decide(target, domain, ours):
    """Remember that a suggested domain is not ours, or take that back."""
    data = load(target)
    rejected = set(data.get("not_ours", []))
    if not ours and registered(domain) != domain:
        raise KitError("that is not a domain")
    (rejected.discard if ours else rejected.add)(domain)
    _save(target, {**data, "not_ours": sorted(rejected)})


# What the page shows


def _covered(allowed, domain):
    return any(t == domain or t.endswith(f".{domain}") for t in map(str.lower, allowed.targets))


def _refused(allowed, domain):
    return any(domain == b or domain.endswith(f".{b}") for b in map(str.lower, map(str, allowed.blacklist)))


def build(allowed, certificates=(), others=()):
    """{id, name, at, companies, domains, not_ours}. `others`: the other scope files, which may cover a domain."""
    from .checks import SHARED_DNS

    data = load(allowed.name)
    known, reasons = {}, {}

    def suggest(domain, strong, text, company=""):
        found = reasons.setdefault(domain, {"strong": False, "company": company, "why": []})
        found["strong"] |= strong
        found["company"] = found["company"] or company
        if text not in found["why"]:
            found["why"].append(text)

    companies, names = [], {row["id"]: model.mask(row["name"]) for row in data.get("companies", [])}
    for row in data.get("companies", []):
        status = "sold" if row["until"] else "dissolved" if row["dissolved"] else "owned"
        name = model.mask(row["name"])
        if status != "sold":
            known[_key(row["name"])] = name
            for site in row["domains"]:
                text = f"Website of {name}"
                if site["shared"]:
                    text += ", and of a company outside the family"
                elif not site["own"]:
                    text += " is a part of this domain"
                suggest(site["domain"], site["own"] and not site["shared"], text, name)
        companies.append(
            {
                "id": row["id"], "name": name, "parent": names.get(row["parent"], ""), "depth": row["depth"],
                "since": row["since"], "until": row["until"], "status": status,
                "domains": [{"domain": s["domain"], "state": _state(allowed, others, s["domain"])} for s in row["domains"]],
            }  # fmt: skip
        )
    for cert in certificates:
        if len(cert["domains"]) > MAX_ON_CERTIFICATE or not any(_covered(allowed, d) for d in cert["domains"]):
            continue
        owner = known.get(_key(cert["org"])) if cert["org"] else None
        for domain in cert["domains"]:
            text = f"On the same certificate as {model.mask(cert['host'])}"
            suggest(domain, bool(owner), f"{text}, issued to {owner}" if owner else text, owner or "")
    rejected = set(data.get("not_ours", []))
    domains = []
    for domain, found in reasons.items():
        if domain in HOSTED or domain in SHARED_DNS or domain in rejected or _refused(allowed, domain):
            continue
        if _state(allowed, others, domain) != "open":
            continue
        domains.append({"domain": domain, "certainty": "likely" if found["strong"] else "possible",
                        "company": found["company"], "why": found["why"][:5]})  # fmt: skip
    return {
        "id": data.get("id"), "name": model.mask(data.get("name") or ""), "at": data.get("at"), "companies": companies,
        "domains": sorted(domains, key=lambda d: (d["certainty"] != "likely", d["domain"])), "not_ours": sorted(rejected),
    }  # fmt: skip


def _state(allowed, others, domain):
    """scanned: in a scope file. off-limits: on its blacklist. Otherwise open."""
    if _refused(allowed, domain):
        return "off-limits"
    return "scanned" if any(_covered(scope, domain) for scope in (allowed, *others)) else "open"
