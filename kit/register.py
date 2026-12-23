"""The permanent record of every issue ever found for a target.

A scan that does not show an issue proves little: the profile may not look for it, the
module may have crashed, the server may have been down. So each scan gives one of these
answers about each known issue:

    seen     it is there
    fixed    the same place was probed again by the module that found it, and it was gone
    unseen   the scan looked for it, but could not reach the place or the module failed
    None     the scan does not look for this kind of thing; nothing changes

The last answer is kept in `evidence`, its time in `judged_at`, and older answers never
overrule newer ones. `status` is `evidence`, unless a person accepted the risk for now.
"""

import bisect
import collections
import contextlib
import datetime as dt
import fcntl
import json
import os
import re
import shutil
import statistics
from urllib.parse import urlsplit

from . import KitError, hand_over, model, rules

FINDING = ("name", "module", "severity", "confidence", "host", "port", "url", "place", "description", "cves", "path")
UNRESOLVED = ("open", "unseen")
ALWAYS_ON = {"dnsresolve", "excavate", "speculate"}  # BBOT runs these in every scan and does not list them
LOCKED = (401, 403, 407)
MAX_HISTORY = 100
ROUTINE = ("seen", "unseen", "checked")  # dropped first when a history gets too long
RESULTS = ("gone", "still-there", "unreachable", "inconclusive")

_ignored = {}  # scan folder -> (signature, readable): unfinished or damaged, so not read again until it changes


def _now():
    return dt.datetime.now(dt.timezone.utc)


def _iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


# Storage


def _file(target):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", str(target)):
        raise KitError(f"'{target}' is not a target name. Use the name of a file in targets/, without .yml")
    return model.STATE / target / "register.json"


@contextlib.contextmanager
def _opened(target):
    """Yield the register under a lock, and save it if it changed."""
    path = _file(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        register, intact = _load(path, target)
        before = _dump(register)
        yield register
        after = _dump(register)
        if after != before or not intact:
            _save(path, after, intact)
    hand_over(path, path.with_suffix(".lock"), path.with_suffix(".json.bak"))


def _dump(register):
    return json.dumps(register, indent=1, ensure_ascii=False)


def _load(path, target):
    """(register, whether register.json itself was intact)"""
    if not path.exists():
        return {"target": target, "issues": {}, "scans": []}, True
    backup = path.with_suffix(".json.bak")
    for source in (path, backup):
        with contextlib.suppress(FileNotFoundError, ValueError):
            register = json.loads(source.read_text(encoding="utf-8"))
            if isinstance(register, dict) and {"issues", "scans"} <= register.keys():
                if source == backup:
                    shutil.copyfile(path, path.with_suffix(".damaged"))
                return register, source == path
    raise KitError(
        f"{path} is damaged. Restore a backup, or delete it to rebuild from the scans, without decisions and notes"
    )


def _save(path, text, intact):
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8", errors="replace") as out:
        out.write(text)
        out.flush()
        os.fsync(out.fileno())
    if intact and path.exists():
        shutil.copyfile(path, path.with_suffix(".json.bak"))
    os.replace(temporary, path)


# What one scan says


def _needs(finding, snap):
    """The modules that led to the place. A scan without them can't be expected to get there."""
    steps = {step.get("module") for step in finding["path"]}
    return sorted((steps & set(snap.modules)) - {finding["module"]})


def turned_away(status, url):
    """Does this answer hide the rest of the site? A server that is down shows nothing about its pages, and
    neither does a firewall in front of it. A lock on any page but the front page can be the fix itself."""
    status = status or 0
    return status == 429 or status >= 500 or (status in LOCKED and urlsplit(url).path in ("", "/"))


def _probed(issue, snap):
    """Did this scan reach the place where the issue was?"""
    host, port = issue["host"].lower(), issue["port"]
    if issue["url"]:
        try:
            site = snap.sites.get(model.origin(issue["url"]))
        except ValueError:
            return False
        if not site or turned_away(site["status"], site["url"]):
            return False
        # Without an answer from the front page, a locked page says something about itself only.
        return site["status"] not in LOCKED or site["url"].split("?")[0] == issue["place"]
    if issue["module"] == "certificate" and issue["place"] in snap.silent:
        return False
    places = [*snap.ports.values(), *snap.sites.values()]
    if issue["module"] == "certificate" and port != 443:  # the check skips other ports unless they answered to HTTPS
        places = [site for site in snap.sites.values() if site["url"].startswith("https://")]
    if port:
        return any(p["host"].lower() == host and p["port"] == port for p in places)
    return host in {h.lower() for h in snap.hosts} | {p["host"].lower() for p in places}


def _verdict(issue, snap, health):
    """Answer for an issue that is missing from the scan: "fixed", "unseen" or None."""
    ran = (set(snap.modules) | ALWAYS_ON) - set(health["skipped"])
    if issue["module"] not in ran:
        return None
    finders = {issue["module"]}
    if "rule" in issue:
        finders |= set(issue["needs"])  # a rule sees only what these modules brought
        if snap.rules.get(issue["module"]) != issue["rule"]:
            return "unseen"  # the rule changed, not necessarily the place
    if _probed(issue, snap):
        return "fixed" if finders <= ran and not finders & set(health["failed"]) else "unseen"
    return "unseen" if set(issue["needs"]) <= ran else None


# Changing one issue


def _log(issue, at, event, detail=""):
    """Add to the history, in order of time. Scans can arrive late."""
    history = issue["history"]
    place = len(history)
    while place and history[place - 1]["at"] > at:
        place -= 1
    history.insert(place, {"at": at, "event": event, "detail": detail})
    while len(history) > MAX_HISTORY:
        del history[next((i for i, e in enumerate(history) if e["event"] in ROUTINE), 1)]


def _settle(issue):
    issue["status"] = "accepted" if issue["accepted_until"] else issue["evidence"]


def _end_acceptance(issue):
    issue.update(accepted_until=None, reason="")


def _is_there(issue, at, detail):
    """New proof that the issue exists. Returns whether that was news."""
    before = issue["evidence"]
    if before == "fixed":
        issue["returned"] += 1
        issue["fixed_at"] = None
        if not issue["accepted_until"]:
            issue["reason"] = ""
        _log(issue, at, "returned", detail)
    elif before == "unseen":
        _log(issue, at, "seen", detail)
    issue.update(evidence="open", judged_at=at)
    return before != "open"


def _is_gone(issue, at, detail):
    if issue["evidence"] != "fixed":
        issue.update(evidence="fixed", fixed_at=at)
        _log(issue, at, "fixed", detail)
    issue["judged_at"] = at


def _new_issue(finding, snap):
    issue = {
        **finding,
        "profile": snap.profile,
        "first_seen": snap.at,
        "last_seen": snap.at,
        "first_scan": snap.name,
        "last_scan": snap.name,
        "status": "open",
        "returned": 0,
        "new": False,
        "fixed_at": None,
        "accepted_until": None,
        "reason": "",
        "owner": "",
        "notes": [],
        "history": [],
        "last_check": None,
        "evidence": "open",
        "judged_at": snap.at,
        "needs": _needs(finding, snap),
    }
    _log(issue, snap.at, "found", f"{snap.profile} scan")
    return issue


def _sighting(issue, finding, snap):
    """The scan shows a known issue."""
    if snap.at < issue["first_seen"]:
        issue.update(first_seen=snap.at, first_scan=snap.name)
        found = next((e for e in issue["history"] if e["event"] == "found"), None)
        if found:
            issue["history"].remove(found)
        _log(issue, snap.at, "found", f"{snap.profile} scan")
    if snap.at >= issue["last_seen"]:
        if finding["severity"] != issue["severity"]:
            _log(issue, snap.at, "seen", f"Severity changed from {issue['severity']} to {finding['severity']}")
            worse = model.SEVERITIES.index(finding["severity"]) > model.SEVERITIES.index(issue["severity"])
            accepted = max((e["at"] for e in issue["history"] if e["event"] == "accepted"), default="")
            if worse and issue["accepted_until"] and snap.at > accepted:
                _end_acceptance(issue)  # a person accepted the smaller risk, not this one
                _log(issue, snap.at, "reopened", "It became more severe")
        issue.update({key: finding[key] for key in (*FINDING, "rule") if key in finding})
        issue.update(last_seen=snap.at, last_scan=snap.name, profile=snap.profile, needs=_needs(finding, snap))
    if snap.at >= issue["judged_at"]:
        _is_there(issue, snap.at, f"{snap.profile} scan")
    elif issue["fixed_at"] and issue["fixed_at"] < snap.at:
        # A late scan: it was back for a while between the first proof of the fix and the latest one.
        issue["returned"] += 1
        issue["fixed_at"] = issue["judged_at"]
        _log(issue, snap.at, "returned", f"{snap.profile} scan")
        _log(issue, issue["judged_at"], "fixed", "Gone again")


def _absence(issue, snap, health):
    """The scan does not show a known issue."""
    if snap.at < issue["judged_at"]:
        return
    verdict = _verdict(issue, snap, health)
    if verdict == "fixed":
        _is_gone(issue, snap.at, f"Gone in the {snap.profile} scan")
    elif verdict == "unseen" and issue["evidence"] != "fixed":
        if issue["evidence"] == "open":
            why = f"{issue['module']} failed" if issue["module"] in health["failed"] else "Place not reached"
            _log(issue, snap.at, "unseen", f"{why} in the {snap.profile} scan")
        issue.update(evidence="unseen", judged_at=snap.at)


def _expire(register, today):
    """End acceptances whose last day is before `today`."""
    for issue in register["issues"].values():
        until = issue["accepted_until"]
        if until and until < today:
            _end_acceptance(issue)
            if issue["evidence"] != "fixed":
                ended = dt.date.fromisoformat(until) + dt.timedelta(days=1)
                _log(issue, f"{ended}T00:00:00Z", "reopened", f"Acceptance ended on {until}")
            _settle(issue)


# Reading scans


def _signature(folder):
    found = []
    for name in ("output.json", model.EXTRA):
        with contextlib.suppress(OSError):
            info = (folder / name).stat()
            found.append((name, info.st_mtime_ns, info.st_size))
    return found


def _read(folder):
    """The Snapshot of a finished scan, or None."""
    signature = _signature(folder)
    if _ignored.get(folder, (None,))[0] == signature:
        return None
    try:
        snap = model.load(folder)
    except (KitError, OSError, ValueError, LookupError, TypeError):
        _ignored[folder] = (signature, False)
        return None
    if snap.finished:
        _ignored.pop(folder, None)
        return snap
    _ignored[folder] = (signature, True)
    return None


def _waiting(folders, rows):
    """The oldest folder with news, and all newer ones.

    A late scan can bring issues that newer scans have an answer for, so those are asked again.
    That is safe: a scan that was applied before changes nothing.
    """
    for i, folder in enumerate(folders):
        row = rows.get(folder.name)
        # The kit's own checks end after BBOT does. Someone may have looked in between.
        if row and (row["kit"] or not (folder / model.EXTRA).is_file()):
            continue
        if _read(folder):
            return folders[i:]
    return []


def _ingest(register, folder):
    from . import health

    complete = (folder / model.EXTRA).is_file()
    snap = _read(folder)
    if not snap:
        return
    report = health.report(folder)
    issues, present = register["issues"], {f["id"]: f for f in snap.findings}
    _expire(register, snap.at[:10])
    for key, finding in present.items():
        if key in issues:
            _sighting(issues[key], finding, snap)
        else:
            issues[key] = _new_issue(finding, snap)
    for key, issue in issues.items():
        if key not in present:
            _absence(issue, snap, report)
        _settle(issue)

    others = [row for row in register["scans"] if row["name"] != snap.name]
    if any(row["at"] > snap.at for row in others):
        still_open = sum(_was_open(issue, snap.at) for issue in issues.values())
    else:
        still_open = sum(issue["status"] in UNRESOLVED for issue in issues.values())
    row = {
        "name": snap.name,
        "profile": snap.profile,
        "at": snap.at,
        "health": report,
        "hosts": len(snap.hosts),
        "ports": len(snap.ports),
        "sites": len(snap.sites),
        "issues_open": still_open,
        "new": 0,
        "fixed": 0,
        "kit": complete,
    }
    register["scans"] = sorted([*others, row], key=lambda r: (r["at"], r["name"]))


def _was_open(issue, at):
    """Was the issue unresolved at that time, according to its history?"""
    there = accepted = False
    for entry in issue["history"]:
        if entry["at"] > at:
            break
        if entry["event"] in ("found", "returned", "reopened"):
            there = True
        if entry["event"] == "fixed":
            there = False
        if entry["event"] in ("accepted", "reopened"):
            accepted = entry["event"] == "accepted"
    return there and not accepted


def _count(register, folder):
    """Fill in how many issues came and went with each scan from this one on."""
    rows, issues = register["scans"], register["issues"].values()
    first = collections.Counter(issue["first_scan"] for issue in issues)
    fixes = sorted(e["at"] for issue in issues for e in issue["history"] if e["event"] == "fixed")
    for before, row in zip([None, *rows], rows):
        if _stamp(row["name"]) >= _stamp(folder.name):
            row["new"] = first[row["name"]] if before else 0
            row["fixed"] = bisect.bisect(fixes, row["at"]) - (bisect.bisect(fixes, before["at"]) if before else 0)


def _stamp(name):
    return model.SCAN_DIR.fullmatch(name)["stamp"]


def sync(target, scans=None):
    """Bring the register up to date with the finished scans on disk, and return it."""
    folders = model.folders(target, scans)
    with _opened(target) as register:
        waiting = _waiting(folders, {row["name"]: row for row in register["scans"]})
        for folder in waiting:
            _ingest(register, folder)
        rows = register["scans"]
        if waiting:
            _count(register, waiting[0])
        _expire(register, _now().date().isoformat())
        newest = rows[-1]["name"] if len(rows) > 1 else None  # after the first scan ever, nothing is "new"
        for issue in register["issues"].values():
            issue["new"] = issue["first_scan"] == newest
    unreadable = [f.name for f in folders if not _ignored.get(f, (None, True))[1]]
    asked = {key: issue for key, issue in register["issues"].items() if not rules.retired(issue)}
    return {**register, "issues": asked, "unreadable": unreadable}


# Decisions by people


def _find(register, issue_id):
    issue, target = register["issues"].get(issue_id), register["target"]
    if not issue:
        raise KitError(f"no issue '{issue_id}' for '{target}'. List them with: ./bbot.sh issues {target}")
    return issue


def _line(value, limit=300):
    return "".join(filter(str.isprintable, " ".join(str(value or "").split())))[:limit]


def _accept(issue, now, /, until=None, reason=None, **_):
    try:
        last_day = dt.date.fromisoformat(str(until))
    except ValueError:
        raise KitError("give the last day of the acceptance as YYYY-MM-DD") from None
    if last_day < now.date():
        raise KitError(f"{last_day} is in the past. Choose a later day")
    if not _line(reason):
        raise KitError("say in a few words why this risk is acceptable")
    if issue["evidence"] == "fixed":
        raise KitError("this issue is already fixed, so there is nothing to accept")
    issue.update(accepted_until=last_day.isoformat(), reason=_line(reason))
    _log(issue, _iso(now), "accepted", f"Until {last_day}: {issue['reason']}")


def _reopen(issue, now, /, **_):
    if issue["status"] in UNRESOLVED:
        return
    _end_acceptance(issue)
    issue.update(evidence="open", fixed_at=None, judged_at=_iso(now))
    _log(issue, _iso(now), "reopened", "By hand")


def _assign(issue, now, /, owner=None, **_):
    owner = _line(owner, 100)
    if owner != issue["owner"]:
        issue["owner"] = owner
        _log(issue, _iso(now), "assigned", owner or "Nobody")


def _note(issue, now, /, text=None, **_):
    text = str(text or "").strip()[:4000]
    if not text:
        raise KitError("the note is empty. Write something first")
    issue["notes"].append({"at": _iso(now), "text": text})
    _log(issue, _iso(now), "note", _line(text, 80))


def _close(issue, now, /, reason=None, **_):
    if not _line(reason):
        raise KitError("say in a few words why this is closed, for example 'server shut down'")
    if issue["evidence"] == "fixed" and not issue["accepted_until"]:
        return
    _end_acceptance(issue)
    _is_gone(issue, _iso(now), f"Closed by hand: {_line(reason)}")
    issue["reason"] = _line(reason)


ACTIONS = {"accept": _accept, "reopen": _reopen, "assign": _assign, "note": _note, "close": _close}


def act(target, issue_id, action, **fields):
    """Record a person's decision. Returns the changed issue."""
    if action not in ACTIONS:
        raise KitError(f"no action '{action}'. Choose one of: {', '.join(ACTIONS)}")
    with _opened(target) as register:
        _expire(register, _now().date().isoformat())
        issue = _find(register, issue_id)
        ACTIONS[action](issue, _now(), **fields)
        _settle(issue)
    return issue


def record_check(target, issue_id, result, detail, scan):
    """Record the outcome of a proof-of-fix scan. Returns the changed issue."""
    if result not in RESULTS:
        raise ValueError(f"unknown result {result!r}")
    at, detail = _iso(_now()), _line(model.mask(detail))
    with _opened(target) as register:
        _expire(register, at[:10])
        issue = _find(register, issue_id)
        issue["last_check"] = {"at": at, "result": result, "detail": detail, "scan": scan}
        news = False
        if result == "gone":
            news = issue["evidence"] != "fixed"
            if issue["accepted_until"]:
                _end_acceptance(issue)
            _is_gone(issue, at, f"Proven by a check: {detail}")
        elif result == "still-there":
            news = _is_there(issue, at, f"Proven by a check: {detail}")
            issue["last_seen"] = at
        if not news:
            _log(issue, at, "checked", f"{result}: {detail}")
        _settle(issue)
    return issue


# Numbers over time


def trend(register):
    """One point per scan, oldest first. `fixed` counts since the scan before."""
    return [{"at": r["at"], "open": r["issues_open"], "new": r["new"], "fixed": r["fixed"]} for r in register["scans"]]


def time_to_fix(register):
    """Median days from an issue's appearance (or return) to its fix, or None."""
    days = []
    for issue in register["issues"].values():
        if issue["fixed_at"]:
            returns = [e["at"] for e in issue["history"] if e["event"] == "returned"]
            start = dt.datetime.fromisoformat(returns[-1] if returns else issue["first_seen"])
            spent = dt.datetime.fromisoformat(issue["fixed_at"]) - start
            days.append(max(spent.total_seconds(), 0) / 86400)
    return round(statistics.median(days), 1) if days else None
