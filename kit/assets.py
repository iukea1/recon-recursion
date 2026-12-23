"""Which assets are ours: what people said, how sure the kit is, and where the next scan starts.

A person can tag, confirm or reject an asset. For the rest, every sign adds or takes points,
and from AUTO points on an asset counts as verified. Confirmed and verified assets are extra
starting points (BBOT calls them seeds) for normal scans.

Being ours is no permission. Only assets inside the scope file become seeds, and the gate checks
that again on its own. Others are tracked, and wait until somebody adds them to a scope file.
"""

import datetime as dt
import ipaddress
import json
import os
import threading

from . import KitError, hand_over, model
from .scope import HOST
from .score import TAKEOVER

AUTO = 80  # points from which nobody has to confirm
RECENT = dt.timedelta(days=60)
MAX_TRACKED, MAX_SEEDS, MAX_TAGS = 5000, 5000, 10
ORIGINS = "origins.json"  # in a scan folder: how its seeds were found in earlier scans
LOOK_BACK = 10  # scans to search for that
FAMILY = {"yours": 90, "likely": 70, "possible": 40}
_writing = threading.Lock()


def _file(target):
    return model.STATE / target / "assets.json"


def load(target):
    """{host: {mine: "yes", "no" or "", tags, at}}, only for assets that somebody touched."""
    try:
        return json.loads(_file(target).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        raise KitError(f"can't read {_file(target)}. Restore it from a backup, or delete it to start over") from None


def _host(text):
    host = str(text or "").strip().strip(".").lower()
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        if HOST.fullmatch(host) and len(host) <= 253:
            return host
    raise KitError(f"'{model.mask(host)[:80]}' is not a host name or IP address")


def _tags(names):
    found = {}
    for name in names:
        name = " ".join("".join(c if c.isprintable() else " " for c in str(name)).split())
        if len(name) > 40:
            raise KitError("a tag can have at most 40 characters")
        if name:
            found.setdefault(name.lower(), name)
    if len(found) > MAX_TAGS:
        raise KitError(f"an asset can have at most {MAX_TAGS} tags")
    return list(found.values())


def mark(allowed, hosts, *, mine=None, tags=None, add=(), drop=()):
    """Track these assets. `mine`: "yes", "no" or "" (undecided); None leaves it as it is. All or nothing."""
    if mine not in (None, "", "yes", "no"):
        raise KitError("say yes, no or nothing")
    if mine == "yes" and allowed.kind == "supplier":
        raise KitError(f"'{allowed.name}' is a supplier, so its assets can't be yours")
    hosts = list(dict.fromkeys(map(_host, hosts)))
    if not hosts:
        raise KitError("name at least one asset")
    dropped = {str(name).strip().lower() for name in drop}
    with _writing:
        data = load(allowed.name)
        for host in hosts:
            row = data.get(host, {"mine": "", "tags": []})
            kept = [t for t in (row["tags"] if tags is None else tags) if str(t).strip().lower() not in dropped]
            now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            data[host] = {"mine": row["mine"] if mine is None else mine, "tags": _tags([*kept, *add]), "at": now}
        if len(data) > MAX_TRACKED:
            raise KitError(f"at most {MAX_TRACKED} assets can be tracked")
        _save(allowed.name, data)
    return hosts


def forget(target, hosts):
    """Drop the tags and the answer. The next scan decides again whether the asset exists."""
    with _writing:
        data = load(target)
        for host in map(_host, hosts):
            if data.pop(host, None) is None:
                raise KitError(f"{host} is not tracked")
        _save(target, data)


def _save(target, data):
    path = _file(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".new")
    temporary.write_text(json.dumps(data), encoding="utf-8")
    os.replace(temporary, path)
    hand_over(path)


# How sure


def _signs(asset, covered, related, takeovers, now):
    """[(points, text)] for and against an asset being ours."""
    if not covered:
        if not related:
            return []
        more = [(15, text) for text in related["why"][1:2] if related["certainty"] == "likely"]
        return [(FAMILY[related["certainty"]], related["why"][0]), *more]
    signs = [(60, f"In your scope file, as part of {covered}")]
    seen = asset["last_seen"]
    if seen and dt.datetime.fromisoformat(seen.replace("Z", "+00:00")) >= now - RECENT:
        if asset["ips"] or asset["ports"] or asset["sites"]:
            signs.append((20, "It answered in a recent scan"))
    else:
        signs.append((0, "No recent scan has seen it"))
    verdict = (asset.get("cloud") or {}).get("verdict")
    if verdict == "yours":
        signs.append((20, "Its address is in your cloud account"))
    elif verdict == "missing":
        signs.append((-20, "Its address is not in your cloud account"))
    if verdict == "dangling" or asset["host"] in takeovers:
        signs.append((-50, "Somebody else may control what it points to"))
    return signs


def judge(allowed, rows, issues, domains, now=None):
    """Give every asset its `mine`, and add those that are tracked but in no scan. Returns the new list."""
    from . import family
    from .checks import _bbot_target

    now = now or dt.datetime.now(dt.timezone.utc)
    marks, border = load(allowed.name), _bbot_target(allowed)
    related = {d["domain"]: d for d in domains}
    takeovers = {i["host"] for i in issues if TAKEOVER.search(f"{i['name']} {i.get('description') or ''}")}
    known = {row["host"] for row in rows}
    step = {"type": "DNS_NAME", "module": "confirmed", "text": "", "label": "Added by you"}
    blank = {"ips": [], "ports": [], "sites": [], "tech": [], "first_seen": None, "last_seen": None, "new": False,
             "open_issues": 0, "top_score": 0, "cloud": None}  # fmt: skip
    rows = rows + [{"host": h, **blank, "path": [{**step, "value": h}]} for h in sorted(set(marks) - known)]
    for row in rows:
        host, said = row["host"], marks.get(row["host"], {})
        refused = border.blacklisted(host)
        entry = border.target.get(host)
        covered = str(entry.input) if entry is not None and not refused else ""
        signs = _signs(row, covered, related.get(family.registered(host) or host), takeovers, now)
        score = max(0, min(100, sum(points for points, _ in signs)))
        answer = said.get("mine")
        if answer:
            state = "confirmed" if answer == "yes" else "rejected"
        else:
            state = "verified" if score >= AUTO and allowed.kind != "supplier" else "unsure"
        row["mine"] = {
            "state": state,
            "score": score,
            "why": [model.mask(text) for _, text in signs],
            "tags": said.get("tags", []),
            "tracked": bool(said),
            "scope": "excluded" if refused else "inside" if covered else "outside",
            "seed": bool(covered) and state in ("confirmed", "verified") and allowed.kind != "supplier",
        }
    return rows


# Where the next scan starts


def seeds(rows):
    """Hosts of the confirmed and verified assets inside the scope file. People's answers come first."""
    ready = [row for row in rows if row["mine"]["seed"]]
    ready.sort(key=lambda row: (row["mine"]["state"] != "confirmed", row["host"]))
    return [row["host"] for row in ready[:MAX_SEEDS]]


def origins(target, hosts):
    """{host: how it was found before it became a seed}. BBOT itself only says "seeded"."""
    missing, found = set(hosts), {}
    for folder in reversed(model.folders(target)[-LOOK_BACK:]):
        if not missing:
            break
        seen = model.load(folder).hosts
        for host in missing & seen.keys():
            if seen[host]["path"]:
                found[host] = seen[host]["path"]
        missing -= found.keys()
    step = {"type": "DNS_NAME", "module": "confirmed", "text": ""}
    return found | {host: [{**step, "value": host}] for host in missing}
