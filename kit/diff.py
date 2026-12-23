"""Compare two finished scans of the same target and profile."""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import KitError

VERIFY = "verify-"  # profile prefix of proof-of-fix scans, which look at one place only
KINDS = ("hosts", "ports", "findings")
SCAN_DIR = re.compile(r"(?P<target>[a-z0-9][a-z0-9-]*)\.(?P<profile>[A-Za-z0-9_-]+)\.(?P<stamp>\d{8}-\d{6})")


@dataclass
class Results:
    finished: bool = False
    hosts: set = field(default_factory=set)
    ports: set = field(default_factory=set)
    findings: set = field(default_factory=set)


def _finding(event):
    data = event.get("data_json") or event.get("data") or {}
    if not isinstance(data, dict):
        return str(data)
    where = data.get("url") or data.get("host") or event.get("host") or "?"
    what = data.get("name") or data.get("description") or "finding"
    return f"[{data.get('severity', 'UNKNOWN')}] {what} ({where})"


def in_scope(event):
    """Neighbours don't count, except our own public bucket, which always lives on the cloud's domain."""
    bucket = event.get("type") == "FINDING" and str(event.get("module") or "").startswith("bucket_")
    return bucket or event.get("scope_distance", 0) == 0


def load(scan_dir):
    """Read a scan's output.json (one JSON event per line)."""
    path = Path(scan_dir) / "output.json"
    if not path.is_file():
        raise KitError(f"no output.json in {scan_dir}")
    results = Results()
    with path.open() as lines:
        for number, line in enumerate(lines, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except ValueError:
                # a killed scan can leave a half-written last line; it is then not `finished`
                results.finished = False
                break
            kind = event.get("type")
            if kind == "SCAN":
                status = (event.get("data_json") or event.get("data") or {}).get("status")
                results.finished = status == "FINISHED"
            elif not in_scope(event):
                continue
            elif kind == "DNS_NAME":
                results.hosts.add(event["data"])
            elif kind == "OPEN_TCP_PORT":
                results.ports.add(event["data"])
            elif kind == "FINDING":
                results.findings.add(_finding(event))
    return results


def compare(old, new):
    """{kind: {"new": [...], "gone": [...]}} for hosts, ports and findings."""
    return {
        kind: {
            "new": sorted(getattr(new, kind) - getattr(old, kind)),
            "gone": sorted(getattr(old, kind) - getattr(new, kind)),
        }
        for kind in KINDS
    }


def is_empty(changes):
    return not any(side for kind in changes.values() for side in kind.values())


def history(scans, target, profile=None):
    """Finished regular scans of a target, oldest first, as [(dir, Results)]."""
    found = []
    for path in Path(scans).iterdir() if Path(scans).is_dir() else ():
        match = SCAN_DIR.fullmatch(path.name)
        if not match or match["target"] != target or (profile and match["profile"] != profile):
            continue
        if match["profile"].startswith(VERIFY):
            continue
        if (path / "output.json").is_file():
            results = load(path)
            if results.finished:
                found.append((path, results))
    return sorted(found, key=lambda item: SCAN_DIR.fullmatch(item[0].name)["stamp"])


def latest_pair(scans, target, profile=None):
    """The two most recent finished scans that used the same profile."""
    runs = history(scans, target, profile)
    if not runs:
        raise KitError(f"no finished scans of '{target}' yet")
    newest = runs[-1]
    wanted = SCAN_DIR.fullmatch(newest[0].name)["profile"]
    earlier = [r for r in runs[:-1] if SCAN_DIR.fullmatch(r[0].name)["profile"] == wanted]
    if not earlier:
        raise KitError(f"only one finished '{wanted}' scan of '{target}' so far; nothing to compare with")
    return earlier[-1], newest


def to_markdown(changes, old_name, new_name):
    lines = [f"# Changes in {new_name}", "", f"Compared with `{old_name}`.", ""]
    if is_empty(changes):
        lines.append("No new or vanished hosts, ports or findings.")
    for kind in KINDS:
        for side, label in (("new", "New"), ("gone", "Gone")):
            entries = changes[kind][side]
            if entries:
                lines += [f"## {label} {kind} ({len(entries)})", "", *[f"- `{e}`" for e in entries], ""]
    return "\n".join(lines).rstrip() + "\n"


def to_text(changes, old_name, new_name):
    lines = [f"{new_name} compared with {old_name}"]
    if is_empty(changes):
        lines.append("  no new or vanished hosts, ports or findings")
    for kind in KINDS:
        lines += [f"  + {kind[:-1]:8}{e}" for e in changes[kind]["new"]]
        lines += [f"  - {kind[:-1]:8}{e}" for e in changes[kind]["gone"]]
    return "\n".join(lines)
