"""Everything the UI, the report and the exports show about one target, as plain dicts.

This module only reads and arranges. It never starts anything, and the same State feeds
the browser, the printable report and the CSV files, so they can't disagree.
"""

import datetime as dt
import functools
import threading
from urllib.parse import quote, urlsplit

import kit

from . import KitError, cloud, family, intel, kinds, limits, model, owners, playbook, register, retire, rules, scope, score
from . import analyst, tickets, visual
from . import assets as owned

UNRESOLVED = ("open", "unseen")  # "unseen" was not seen lately, but nothing shows that it was fixed
MAX_NODES = 250
MAX_ISSUES_PER_HOST = 6

KEPT = ("register.json", "family.json", "cloud.json", "assets.json", "owners.json", "tickets.json")

_lock = threading.RLock()
_states = {}  # target -> (signature, State without the parts that depend on the clock)
_scans = {}  # scan folder -> (signature, summary, Snapshot or None)

# How BBOT's modules found something, in words. Anything else shows the module's own name.
SOURCES = {
    "certificate logs": "crt crt_db certspotter myssl censys_dns",
    "public name lists": "otx anubisdb bufferoverrun subdomainradar fullhunt trickest c99 leakix builtwith otilabs "
    "virustotal securitytrails rapiddns subdomaincenter dnsdumpster bevigil hackertarget chaos hunterio",
    "internet scan data": "shodan_dns shodan_idb ipneighbor",
    "web archive": "wayback urlscan",
    "public code": "github_codesearch github_org postman postman_download trufflehog",
    "DNS": "A AAAA CNAME MX NS SOA TXT SRV PTR host speculate dnsresolve dnsbimi dnscaa dnstlsrpt baddns",
    "name guessing": "dnsbrute dnsbrute_mutations dnscommonsrv",
    "zone transfer": "baddns_zone",
    "Microsoft tenant": "azure_tenant",
    "port scan": "portscan",
    "similar name": "lookalike",
    "confirmed by you": "confirmed",
}
SOURCES = {module: words for words, modules in SOURCES.items() for module in modules.split()}
ON_PAGE = {"excavate": "link", "sslcert": "certificate", "http": "redirect", "robots": "robots.txt"}


def _now():
    return dt.datetime.now(dt.timezone.utc)


def iso(moment):
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if moment else None


def shot(target, scan, file):
    """The address the web server serves a screenshot at."""
    return f"/shot/{quote(target)}/{quote(scan)}/{quote(file)}" if file else ""


def names():
    """Targets with a scope file. The example is a template, not a target."""
    return sorted(p.stem for p in kit.TARGETS.glob("*.yml") if p.stem != "example" and scope.NAME.fullmatch(p.stem))


def targets(demo=False):
    rows = []
    for name in names():
        try:
            rows.append(build(name, demo)["target"])
        except KitError as e:  # one broken scope file must not hide the other targets
            rows.append({**_info(None, name, demo), "error": str(e)})
    return sorted(rows, key=lambda row: (-row["top_score"], row["name"]))


def build(target, demo=False):
    """The State of one target. Quick when nothing changed on disk since the last call."""
    allowed = scope.load(target, kit.TARGETS)
    with _lock:
        body = _cached(allowed)
    unresolved = [i for i in body["issues"] if i["status"] in UNRESOLVED]
    info = _info(allowed, target, demo)
    info["open"] = len(unresolved)
    info["tickets"] = "Demo" if demo else tickets.ready()
    info["analyst"] = analyst.ready() or ("Demo" if demo else None)
    info["new"] = sum(i["new"] for i in unresolved)
    info["top_score"] = max((i["score"]["value"] for i in unresolved), default=0)
    info["seeds"] = len(owned.seeds(body["assets"]))
    info["last_scan"] = body["scans"][0]["at"] if body["scans"] else None
    return {"target": info, "generated": iso(_now()), **body, "demo": demo}


def _info(allowed, name, demo):
    """TargetInfo, with the counts still at zero."""
    window = allowed.limits if allowed else None
    kind = allowed.kind if allowed else "owned"
    return {
        "name": name,
        "kind": "demo" if demo and kind == "owned" else kind,
        "description": allowed.description if allowed else "",
        "targets": allowed.targets if allowed else [],
        "granted_by": allowed.granted_by if allowed else "",
        "expires": allowed.expires.isoformat() if allowed else None,
        "expired": allowed.expired() if allowed else True,
        "max_intensity": allowed.max_intensity if allowed else "passive",
        "limits": window
        and {
            "summary": window.summary,
            "open": window.is_open(_now()),
            "next_change": iso(window.next_change(_now())),
            "max_rate": window.max_rate,
        },
        "stopped": limits.stopped(name),
        "open": 0,
        "new": 0,
        "top_score": 0,
        "seeds": 0,
        "tickets": None,
        "analyst": None,
        "last_scan": None,
    }


def _stamp(path):
    try:
        info = path.stat()
    except OSError:
        return None
    return info.st_mtime_ns, info.st_size


def _scan_signature(folder):
    return tuple(_stamp(folder / name) for name in ("output.json", model.EXTRA))


def _signature(target):
    """Changes whenever something `_build` reads has changed."""
    files = [kit.TARGETS / f"{target}.yml", *(model.STATE / target / name for name in KEPT)]
    files += sorted(kit.TARGETS.glob("*.yml"))  # another scope file may cover a suggested domain
    files += sorted((model.STATE / "_intel").glob("*"))
    return (
        _now().date(),  # acceptances run out at midnight
        tuple((str(f), _stamp(f)) for f in files),
        rules.signature(),
        tuple((str(f), _scan_signature(f)) for f in model.folders(target)),
    )


def forget():
    """Build every State anew at the next call."""
    with _lock:
        _states.clear()


def _cached(allowed):
    target = allowed.name
    for _ in range(3):  # someone may write while we read
        before = _signature(target)
        if _states.get(target, (None,))[0] == before:
            break
        issues = register.sync(target)
        after = _signature(target)
        _states[target] = (after, _build(allowed, issues))
        if after == before:
            break
    return _states[target][1]


def _history(target, unreadable=()):
    """(summaries of all finished scans, Snapshots still needed), both newest first.

    Only the newest scan of each profile, and the one before the very newest, stay in memory.
    """
    summaries, whole, kept = [], [], {}
    for folder in reversed(model.folders(target)):
        if folder.name in unreadable:
            continue
        profile = model.SCAN_DIR.fullmatch(folder.name)["profile"]
        wanted = 2 if not summaries or profile == summaries[0]["profile"] else 1
        needed = kept.get(profile, 0) < wanted
        signature = _scan_signature(folder)
        known, summary, snap = _scans.get(folder, (None, None, None))
        if known != signature or (needed and summary["finished"] and not snap):
            snap = model.load(folder)
            summary = {"profile": profile, "at": snap.at, "finished": snap.finished, "hosts": _hosts(snap)}
        _scans[folder] = (signature, summary, snap if needed and summary["finished"] else None)
        if summary["finished"]:
            summaries.append(summary)
            if needed:
                whole.append(snap)
                kept[profile] = kept.get(profile, 0) + 1
    return summaries, whole


def _hosts(snap):
    others = [*snap.ports.values(), *snap.sites.values(), *snap.findings]
    return frozenset(snap.hosts) | {row["host"] for row in others if row["host"]}


def _build(allowed, issues):
    target = allowed.name
    known = intel.load()
    summaries, snaps = _history(target, issues.get("unreadable", ()))
    rated = sorted(
        (_rated(issue, known, allowed.targets) for issue in issues["issues"].values()),
        key=lambda i: (-i["score"]["value"], i["name"], i["place"]),
    )
    newest = {}
    for snap in snaps:
        newest.setdefault(snap.profile, snap)
    assets = _assets(allowed, summaries, list(newest.values()), rated)
    matched = cloud.compare(target, assets, allowed.targets, summaries[0]["at"] if summaries else None)
    for asset in assets:
        asset["cloud"] = matched["hosts"].get(asset["host"]) if matched else None
    related = family.build(allowed, [c for snap in newest.values() for c in snap.certificates], _others(target))
    discovered = tree(allowed, assets, rated)
    unresolved = [i for i in rated if i["status"] in UNRESOLVED]
    assets = owned.judge(allowed, assets, unresolved, related["domains"])
    answers = {a["host"]: a["mine"]["state"] for a in assets if a["mine"]["tracked"]}
    related["domains"] = [d for d in related["domains"] if answers.get(d["domain"]) != "rejected"]
    for domain in related["domains"]:
        if answers.get(domain["domain"]) == "confirmed":
            domain.update(certainty="yours", why=["You confirmed it", *domain["why"]])
    who = owners.assign(target, rated, assets)
    paths = kinds.paths(unresolved, assets, allowed.targets)
    opened = tickets.load(target)
    for issue in rated:
        issue["paths"] = [path["id"] for path in paths if issue["id"] in (path["start"], *path["others"])]
        issue["ticket"] = tickets.about(opened.get(issue["id"]), issue)
    scans = sorted(issues["scans"], key=lambda s: s["at"], reverse=True)
    health = scans[0]["health"] if scans else {"ok": True, "failed": {}, "skipped": {}, "blind": []}
    if damaged := len(issues.get("unreadable", ())):
        health = {**health, "blind": [*health["blind"], f"{damaged} scan folder(s) could not be read"]}
    return {
        "intel_updated": known.updated,
        "issues": rated,
        "assets": assets,
        "map": discovered,
        "cloud": matched and {key: value for key, value in matched.items() if key != "hosts"},
        "family": related,
        "paths": paths,
        "owners": who,
        "controls": kinds.controls(rated),
        "health": health,
        "trend": register.trend(issues),
        "time_to_fix": register.time_to_fix(issues),
        "changes": _changes(snaps, scans, rated),
        "scans": scans,
        "retire": [{**row, "src": shot(target, row["scan"], row["screenshot"])} for row in retire.candidates(target)],
        "visual": [_with_shots(target, row) for row in visual.compare(target)],
    }


def _others(target):
    found = []
    for name in names():
        try:
            if name != target:
                found.append(scope.load(name, kit.TARGETS))
        except KitError:
            pass  # shown at that target
    return found


@functools.lru_cache(maxsize=None)
def _invasive():
    """The modules that only run when a person confirms it."""
    from bbot.scanner import Preset

    modules = Preset().module_loader.preloaded()
    return frozenset(name for name, about in modules.items() if "invasive" in about.get("flags", []))


def needs_confirm(issue):
    """A recheck runs the module that found the issue, and those that led to it."""
    return not _invasive().isdisjoint({issue["module"], *(step["module"] for step in issue["path"])})


def _rated(issue, known, domains):
    likely = [value for cve in issue["cves"] if (value := known.likelihood(cve)) is not None]
    return {
        **issue,
        "path": labelled(issue["path"], domains),
        "score": score.rate(issue, known),
        "exploited": any(known.exploited(cve) for cve in issue["cves"]),
        "likelihood": max(likely, default=None),
        "playbook": playbook.guide(issue),
        "needs_confirm": needs_confirm(issue),
    }


def _with_shots(target, row):
    def with_src(side):
        return {**side, "src": shot(target, side["scan"], side["file"])}

    return {**row, "before": with_src(row["before"]), "after": with_src(row["after"])}


def _changes(snaps, scans, issues):
    """New and gone since the scan before, for the same profile."""
    empty = {"hosts": [], "ports": [], "findings": []}
    pair = [s for s in snaps if s.profile == snaps[0].profile][:2]
    if len(pair) < 2:
        return {"since": None, "new": empty, "gone": dict(empty)}
    health = {row["name"]: row["health"] for row in scans}
    titles = {issue["id"]: issue["playbook"]["title"] for issue in issues}

    def only_in(one, other):
        """What one scan saw and the other did not, although it looked."""
        state = health.get(other.name, {"failed": {}, "skipped": {}})
        looked = (set(other.modules) | register.ALWAYS_ON) - set(state["failed"]) - set(state["skipped"])
        known = {f["id"] for f in other.findings}
        missing = [
            f
            for f in one.findings
            if f["id"] not in known
            and f["module"] in looked
            and not (f["module"] == "certificate" and f["place"] in other.silent)
        ]
        missing.sort(key=lambda f: (-model.SEVERITIES.index(f["severity"]), f["host"], f["id"]))
        return {
            "hosts": sorted(set(one.hosts) - set(other.hosts)),
            "ports": sorted(set(one.ports) - set(other.ports)),
            "findings": [
                {"id": f["id"], "title": titles.get(f["id"], f["name"]), "host": f["host"], "severity": f["severity"]}
                for f in missing
            ],
        }

    new, old = pair
    return {"since": old.at, "new": only_in(new, old), "gone": only_in(old, new)}


def _assets(allowed, summaries, snaps, issues):
    """One row per host. Profiles see different things, so the newest scan of each one counts."""
    target, rows = allowed.name, {}

    def row(host, path):
        if host not in rows:
            rows[host] = {"host": host, "ips": set(), "ports": set(), "sites": {}, "tech": {}, "path": path}
        return rows[host]

    for snap in snaps:  # newest first, so newer details win
        for host, seen in snap.hosts.items():
            row(host, seen["path"])["ips"].update(seen["ips"])
        for seen in snap.ports.values():
            row(seen["host"], seen["path"])["ports"].add(seen["port"])
        for origin, site in snap.sites.items():
            found = row(site["host"], site["path"])
            found["ports"].add(site["port"])
            shown = {key: site[key] for key in ("url", "title", "status")}
            old = found["sites"].setdefault(origin, {**shown, "screenshot": ""})
            old["screenshot"] = old["screenshot"] or shot(target, snap.name, site["screenshot"])
        for tech in snap.tech:
            if tech["host"]:
                row(tech["host"], [])["tech"].setdefault((tech["name"], tech["version"]))

    first, last = {}, {}
    for summary in summaries:  # newest first
        for host in summary["hosts"]:
            first[host] = summary["at"]
            last.setdefault(host, summary["at"])
    several = len(summaries) > 1
    unresolved = {}
    for issue in issues:
        if issue["status"] in UNRESOLVED:
            unresolved.setdefault(issue["host"], []).append(issue["score"]["value"])
    done = []
    for host, found in rows.items():
        if not host:
            continue
        done.append(
            {
                "host": host,
                "ips": sorted(found["ips"]),
                "ports": sorted(p for p in found["ports"] if p),
                "sites": list(found["sites"].values()),
                "tech": [{"name": name, "version": version} for name, version in sorted(found["tech"])],
                "first_seen": first.get(host),
                "last_seen": last.get(host),
                "new": several and first.get(host) == summaries[0]["at"],
                "open_issues": len(unresolved.get(host, [])),
                "top_score": max(unresolved.get(host, []), default=0),
                "path": labelled(found["path"], allowed.targets),
            }
        )
    return sorted(done, key=lambda a: (-a["top_score"], -a["open_issues"], a["host"]))


# How things were found

# Whole phrases for the sources above, for the steps of one path.
LISTED = {
    "certificate logs": "Listed in certificate logs",
    "public name lists": "Listed in public name lists",
    "internet scan data": "Seen in internet scan data",
    "web archive": "Seen in the web archive",
    "public code": "Named in public code",
    "DNS": "Named in the DNS record",
    "name guessing": "Found by guessing names",
    "zone transfer": "Listed in a zone transfer",
    "Microsoft tenant": "Listed in the Microsoft tenant",
    "similar name": "Registered with a similar name",
    "confirmed by you": "Added by you",
}
MENTIONED = {
    "link": "Linked on",
    "certificate": "Named in the certificate of",
    "redirect": "Redirected from",
    "robots.txt": "Listed in robots.txt of",
}
REACHED = {
    "URL": "Website opened",
    "URL_UNVERIFIED": "Link found on the page",
    "URL_HINT": "Address guessed",
    "HTTP_RESPONSE": "Page read",
    "IP_ADDRESS": "Address looked up",
    "TECHNOLOGY": "Software recognized",
    "PROTOCOL": "Service recognized",
    "FINDING": "Problem found",
    "WEBSCREENSHOT": "Screenshot taken",
    "STORAGE_BUCKET": "Cloud storage found",
    "CODE_REPOSITORY": "Code repository found",
    "FILESYSTEM": "File downloaded",
    "WEB_PARAMETER": "Input field found",
}


def _short(host, domains):
    """"www" instead of "www.example.com", when example.com is a target."""
    for domain in sorted(domains, key=len, reverse=True):
        if host.endswith(f".{domain}"):
            return host[: -len(domain) - 1]
    return host


def labelled(path, domains):
    """The path with a `label` on every step: a few plain words for how it was reached."""
    steps, before = [], ""  # the host the scan was at
    for step in path:
        host = _step_host(step)
        steps.append({**step, "label": _label(step, _short(before, domains) if before != host else "")})
        before = host or before
    return steps


def _label(step, before):
    kind, module = step["type"], step["module"]
    if module == "SEED":
        return "Listed in the scope file"
    if kind == "OPEN_TCP_PORT":
        port = step["value"].rpartition(":")[2]
        return f"Answers on port {port}" if port else "Answers on a port"
    if kind == "DNS_NAME":
        if module in ON_PAGE:
            return f"{MENTIONED[ON_PAGE[module]]} {before or 'its own page'}"
        return LISTED.get(SOURCES.get(module), f"Found by {module}" if module else "Name found")
    return REACHED.get(kind, kind.replace("_", " ").capitalize() + " found")


# The map


def _step_host(step):
    value = step["value"]
    if "://" in value:
        return urlsplit(value).hostname or ""
    if step["type"] == "OPEN_TCP_PORT":
        return value.rpartition(":")[0]
    return value


def found_through(host, path, known):
    """(host it was found through or None, short words for how)."""
    before = [h for h in map(_step_host, path[:-1]) if h in known and h != host]
    parent = before[-1] if before else None
    # The host itself can appear several times in its own path; how it first appeared counts.
    first = next((s for s in path if _step_host(s) == host), path[-1] if path else None)
    if not first or first["module"] == "SEED":
        return parent, "starting point"
    module = first["module"]
    if module in ON_PAGE:
        return parent, ON_PAGE[module] + (f" on {parent}" if parent else "")
    return parent, SOURCES.get(module, module.replace("_", " ") or "DNS")


def _parents(rows):
    """{host: (parent or None, via)}, guaranteed to be free of loops."""
    known = {row["host"] for row in rows}
    links = {row["host"]: found_through(row["host"], row["path"], known) for row in rows}
    for host in links:
        seen, at = {host}, links[host][0]
        while at:
            if at in seen:  # two scans can disagree about who led to whom
                links[host] = (None, links[host][1])
                break
            seen.add(at)
            at = links[at][0]
    return links


def tree(allowed, assets, issues):
    """The discovery tree, with at most about MAX_NODES nodes.

    Hosts with problems come first, then the hosts that led to most others. `more` counts
    the hosts that are left out.
    """
    problems = {}
    for issue in issues:
        if issue["status"] in UNRESOLVED:
            problems.setdefault(issue["host"] or allowed.targets[0], []).append(issue)
    rows = {a["host"]: a for a in assets}
    for host, found in problems.items():  # the scan that saw this host may be gone, or it is a lookalike domain
        blank = {"host": host, "path": found[0]["path"], "sites": [], "new": found[0]["new"]}
        rows.setdefault(host, {**blank, "top_score": found[0]["score"]["value"]})
    links = _parents(rows.values())
    children = {}
    for parent, _ in links.values():
        children[parent] = children.get(parent, 0) + 1

    root = {"id": "root", "kind": "root", "label": allowed.name, "parent": None, "via": "scope file"}
    nodes = {"root": {**root, "score": 0, "new": False, "issue_id": None, "host": None}}

    def add(kind, key, label, parent, via, score, new, host, issue_id=None):
        nodes[f"{kind}:{key}"] = {
            "id": f"{kind}:{key}",
            "kind": kind,
            "label": label,
            "parent": parent,
            "via": via,
            "score": score,
            "new": new,
            "issue_id": issue_id,
            "host": host,
        }

    def add_host(host):
        """Add a host after everything between it and the root, so parents come first in the list."""
        missing = []
        while host and f"host:{host}" not in nodes:
            missing.append(host)
            host = links[host][0]
        for host in reversed(missing):
            (parent, via), row = links[host], rows[host]
            add("host", host, host, f"host:{parent}" if parent else "root", via, row["top_score"], row["new"], host)

    def add_site(site, row):
        origin = model.origin(site["url"])
        if f"site:{origin}" not in nodes:
            label, parent = site["title"] or origin, f"host:{row['host']}"
            add("site", origin, label, parent, "web server", 0, row["new"], row["host"])
        return f"site:{origin}"

    order = sorted(rows.values(), key=lambda a: (-a["top_score"], -children.get(a["host"], 0), a["host"]))
    for row in order:
        if len(nodes) >= MAX_NODES:
            break
        add_host(row["host"])
        sites = {model.origin(site["url"]): site for site in row["sites"]}
        for issue in problems.get(row["host"], [])[:MAX_ISSUES_PER_HOST]:
            site = sites.get(model.origin(issue["url"])) if issue["url"] else None
            parent = add_site(site, row) if site else f"host:{row['host']}"
            add("issue", issue["id"], issue["name"], parent, issue["module"], issue["score"]["value"],
                issue["new"], row["host"], issue["id"])  # fmt: skip
    for row in order:  # sites without problems only fill the room that is left
        for site in row["sites"]:
            if f"host:{row['host']}" in nodes and len(nodes) < MAX_NODES:
                add_site(site, row)
    shown = sum(node["kind"] == "host" for node in nodes.values())
    return {"nodes": list(nodes.values()), "more": len(rows) - shown}
