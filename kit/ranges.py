"""Which addresses belong to a cloud provider: a local copy of the providers' own public lists.

Whole lists are downloaded, so nobody learns which addresses we ask about. Azure has no fixed
address for its list; it can be imported from its own command line instead (see kit/cloud.py).
"""

import bisect
import ipaddress
import itertools
import json
import time

from . import KitError, intel, model

AWS = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GOOGLE = "https://www.gstatic.com/ipranges/cloud.json"
CLOUDFLARE = "https://api.cloudflare.com/client/v4/ips"
MAX_AGE = 7 * 24 * 3600


def _aws(data):
    rows = [(p["ip_prefix"], p) for p in data["prefixes"]] + [(p["ipv6_prefix"], p) for p in data["ipv6_prefixes"]]
    # Only EC2 addresses are handed to one customer. The others stand in front of many.
    return [(net, p["region"], p["service"] not in ("AMAZON", "EC2")) for net, p in rows if p["service"] != "AMAZON"]


def _google(data):
    return [(p.get("ipv4Prefix") or p["ipv6Prefix"], p.get("scope", ""), False) for p in data["prefixes"]]


def _cloudflare(data):
    return [(net, "", True) for net in data["result"]["ipv4_cidrs"] + data["result"]["ipv6_cidrs"]]


def azure(data):
    """Service tags, as `az network list-service-tags` prints them."""
    rows = []
    for tag in data["values"]:
        about, name = tag["properties"], tag["name"].partition(".")[0]
        shared = name != "AzureCloud"
        if shared and not about.get("systemService"):
            continue
        rows += [(net, about.get("region") or "", shared) for net in about["addressPrefixes"]]
    return rows


def _file(provider):
    return model.STATE / "_intel" / f"ranges-{provider}.json"


def save(provider, rows):
    """Keep [(first, last, region, shared)], sorted, for each IP version."""
    groups = {}
    for net, region, shared in rows:
        net = ipaddress.ip_network(net, strict=False)
        groups.setdefault((net.version, region, shared), []).append(net)
    found = {"4": [], "6": []}
    for (version, region, shared), nets in groups.items():
        for net in ipaddress.collapse_addresses(nets):
            found[str(version)].append([int(net[0]), int(net[-1]), region, shared])
    if not any(found.values()):
        raise ValueError("it is empty")
    intel._replace(_file(provider).name, lambda path, _: path.write_text(json.dumps(found)), None)
    _loaded.clear()


def refresh(force=False):
    """Download the lists that are missing or older than a week."""
    problems = []
    for provider, url, read in (("aws", AWS, _aws), ("google", GOOGLE, _google), ("cloudflare", CLOUDFLARE, _cloudflare)):
        path = _file(provider)
        if not force and path.is_file() and time.time() - path.stat().st_mtime < MAX_AGE:
            continue
        try:
            save(provider, read(json.loads(intel._download(url))))
        except (OSError, ValueError, KeyError, TypeError) as error:
            problems.append(f"{provider} ({type(error).__name__})")
    if problems:
        raise KitError(f"could not update the address lists of {', '.join(problems)}. Try again later")


def keep_fresh(emit=print):
    try:
        refresh()
    except KitError as e:
        emit(f"Cloud address lists: {e}")


def missing():
    """Providers without a list. Their addresses can't be recognized."""
    return [p for p in ("aws", "google", "azure", "cloudflare") if not _file(p).is_file()]


_loaded = {}


def _tables(provider):
    path = _file(provider)
    key = (path, intel._stamp(path))
    if _loaded.get(provider, (None,))[0] != key:
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            data = {}
        tables = {}
        for v, rows in data.items():
            for shared in (True, False):  # each of them sorted by where it starts
                part = sorted(row for row in rows if row[3] == shared)
                reach = list(itertools.accumulate((row[1] for row in part), max))  # the furthest end so far
                tables[v, shared] = ([row[0] for row in part], part, reach)
        _loaded[provider] = (key, tables)
    return _loaded[provider][1]


def owner(ip):
    """{provider, region, shared} of the provider's published range that holds the address, or None."""
    address = ipaddress.ip_address(ip)
    number, version = int(address), str(address.version)
    for provider in ("cloudflare", "aws", "google", "azure"):
        tables = _tables(provider)
        for shared in (True, False):  # a shared service inside a normal range counts as shared
            starts, rows, reach = tables.get((version, shared), ((), (), ()))
            at = bisect.bisect_right(starts, number) - 1
            while at >= 0 and reach[at] >= number:  # ranges of different regions can nest
                if number <= rows[at][1]:
                    return {"provider": provider, "region": rows[at][2], "shared": shared}
                at -= 1
    return None
