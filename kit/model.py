"""Turn one scan folder into a Snapshot: the clean data every other module works with.

BBOT writes one event per line. This is the only module that knows that format, apart
from `diff`. Everything in a Snapshot is untrusted text from other people's servers, and
secrets are masked here so that no caller can leak them.
"""

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from . import KitError
from .diff import SCAN_DIR, in_scope

SCANS = Path(os.environ.get("RECON_SCANS", "~/.bbot/scans")).expanduser()
STATE = Path(os.environ.get("RECON_STATE", "~/.recon")).expanduser()
EXTRA = "kit.json"  # written by the kit: {"modules": [all that ran], "findings": [...], "failed": {check: reason},
# "silent": ["host:port" without a readable certificate], "rules": {module: version},
# "certificates": [{host, org, domains}]}
VERIFY = "verify-"  # profile prefix of proof-of-fix scans; they never count as regular scans
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
# Everything after such a label is hidden, up to the end: a secret may contain brackets, spaces and line breaks.
RAW_SECRET = re.compile(r"\b(Raw(?:V2)? result|Secret|Extracted Data)\s*:\s*\[(.*)", re.I | re.S)
VERSION = re.compile(r"[\"']?v?\d+(?:\.\d+){1,3}[\"']?", re.I)  # what nuclei extracts most, and what helps
FOUND_SECRET = re.compile(r"(\bsecret \([A-Z_]+\): ).*", re.S)  # the last words of a discovery path


@dataclass
class Snapshot:
    name: str
    target: str
    profile: str
    stamp: str  # YYYYMMDD-HHMMSS, UTC
    directory: Path
    finished: bool = False
    modules: list = field(default_factory=list)
    hosts: dict = field(default_factory=dict)  # name -> {host, ips, tags, path}
    ports: dict = field(default_factory=dict)  # "host:port" -> {host, port, path}
    sites: dict = field(default_factory=dict)  # origin -> {url, host, port, title, status, body_hash, screenshot, path}
    tech: list = field(default_factory=list)  # [{name, version, cpe, host, port, url}]
    tech_paths: dict = field(default_factory=dict)  # (origin, name, version) -> path
    findings: list = field(default_factory=list)  # see `finding`
    rules: dict = field(default_factory=dict)  # "rule-<id>" -> which version of the rule was checked
    certificates: list = field(default_factory=list)  # [{host, org, domains}]
    silent: frozenset = frozenset()  # "host:port" where the certificate check got no certificate to read

    @property
    def at(self):
        """ISO 8601 UTC time taken from the folder name."""
        s = self.stamp
        return f"{s[:4]}-{s[4:6]}-{s[6:8]}T{s[9:11]}:{s[11:13]}:{s[13:15]}Z"


def origin(url):
    """scheme://host:port, always with the port."""
    parts = urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        port = None
    return f"{parts.scheme}://{parts.hostname or ''}:{port or (443 if parts.scheme == 'https' else 80)}"


def mask(text):
    """Hide secret values that trufflehog, badsecrets and nuclei put in descriptions and terminal lines."""

    def hide(match):
        value = match[2].split("]")[0].strip()
        if match[1].lower() == "extracted data" and VERSION.fullmatch(value):
            return f"{match[1]}: [{value}]"
        # A hint, so that people can recognize which key it is. Short values give too much away.
        return f"{match[1]}: [{f'{value[:3]}…{value[-2:]}' if len(value) >= 16 else '…'}]"

    return FOUND_SECRET.sub(r"\1…", RAW_SECRET.sub(hide, str(text or ""))).strip()


def finding(name, *, module, severity="INFO", confidence="MEDIUM", host="", port=None, url="", description="", cves=(), path=()):
    """One finding. `id` is stable across scans: same problem, same place, same id."""
    description = mask(description)
    severity = str(severity).upper()
    if module == "retirejs":  # reports INFO for everything and writes the real one in the text
        severity = next(iter(re.findall(r"Severity: (\w+)", description)), severity).upper()
    # A query string changes from scan to scan; the page is the place.
    place = url.split("?")[0].split("#")[0] if url else f"{host}:{port}" if port else host
    # One page can leak several secrets, so there the (masked) text is part of the identity.
    extra = description if module in ("trufflehog", "badsecrets") else ""
    key = "\n".join((module, name.strip().lower(), place.lower(), extra))
    found = {match.upper() for match in CVE.findall(f"{name} {description}")} | {str(c).upper() for c in cves or ()}
    return {
        "id": hashlib.sha256(key.encode()).hexdigest()[:12],
        "name": name.strip() or "Finding",
        "module": module,
        "severity": severity if severity in SEVERITIES else "INFO",
        "confidence": str(confidence).upper(),
        "host": host,
        "port": port,
        "url": url,
        "place": place,
        "description": description,
        "cves": sorted(found),
        "path": list(path),
    }


def _data(event):
    data = event.get("data_json") or event.get("data") or {}
    return data if isinstance(data, dict) else {"value": str(data)}


def _value(event):
    data = _data(event)
    return str(data.get("url") or data.get("name") or data.get("technology") or data.get("value") or event.get("host") or "")


def _path(event, by_uuid, origins=()):
    """How it was found: [{type, value, module, text}], from the scan's starting point to the event.

    BBOT's path begins at a seed. For a confirmed asset, `origins` knows how it was found before that.
    """
    steps = []
    texts = event.get("discovery_path") or []
    for i, uuid in enumerate(event.get("parent_chain") or []):
        known = by_uuid.get(uuid)
        steps.append(
            {
                "type": uuid.split(":")[0],
                "value": _value(known) if known else "",
                "module": known.get("module", "") if known else "",
                "text": mask(texts[i]) if i < len(texts) else "",
            }
        )
    for i, step in enumerate(steps):
        if step["module"] == "SEED" and step["value"] in origins:
            return [*origins[step["value"]], *steps[i + 1 :]]
    return steps


def _origins(scan_dir):
    """{host: how it was found before it became a seed}; see assets.origins."""
    try:
        return json.loads((scan_dir / "origins.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def load(scan_dir):
    scan_dir = Path(scan_dir)
    match = SCAN_DIR.fullmatch(scan_dir.name)
    if not match:
        raise KitError(f"'{scan_dir.name}' is not a scan folder made by this kit")
    path = scan_dir / "output.json"
    if not path.is_file():
        raise KitError(f"no output.json in {scan_dir}")
    snap = Snapshot(scan_dir.name, match["target"], match["profile"], match["stamp"], scan_dir)
    events = []
    with path.open(encoding="utf-8", errors="replace") as lines:
        for line in lines:
            if line.strip():
                try:
                    events.append(json.loads(line))
                except ValueError:
                    break  # a killed scan can leave half a line
        else:
            line = ""
    by_uuid = {e["uuid"]: e for e in events if e.get("uuid")}
    origins = _origins(scan_dir)
    shots = {}
    for event in events:
        kind, data = event.get("type"), _data(event)
        host, port = event.get("host") or "", event.get("port")
        if kind == "SCAN":
            snap.finished = data.get("status") == "FINISHED"
            snap.modules = sorted(set(snap.modules) | set((data.get("preset") or {}).get("modules") or []))
            continue
        if not in_scope(event):
            continue
        if kind == "DNS_NAME":
            old = snap.hosts.get(event["data"])
            ips = sorted(set(event.get("resolved_hosts") or []) | set(old["ips"] if old else []))
            snap.hosts[event["data"]] = {
                "host": event["data"],
                "ips": ips,
                "tags": sorted(set(event.get("tags") or []) | set(old["tags"] if old else [])),
                "path": old["path"] if old else _path(event, by_uuid, origins),
            }
        elif kind == "OPEN_TCP_PORT":
            snap.ports.setdefault(event["data"], {"host": host, "port": port, "path": _path(event, by_uuid, origins)})
        elif kind == "URL":
            url = data.get("url") or data.get("value") or ""
            status = next((int(t[7:]) for t in event.get("tags") or [] if re.fullmatch(r"status-\d+", t)), None)
            site = snap.sites.get(origin(url))
            if not site or len(url) < len(site["url"]):  # the shortest URL stands for the site
                snap.sites[origin(url)] = {
                    "url": url,
                    "host": host,
                    "port": port,
                    "title": str(data.get("http_title") or ""),
                    "status": status,
                    "body_hash": str((data.get("hash") or {}).get("body_mmh3") or ""),
                    "screenshot": "",
                    "path": _path(event, by_uuid, origins),
                }
        elif kind == "WEBSCREENSHOT":
            if data.get("url") and data.get("path"):
                shots.setdefault(origin(data["url"]), data["path"])
        elif kind == "TECHNOLOGY":
            name, _, version = str(data.get("technology") or "").partition(":")
            if name.startswith("cpe") or name.startswith("/"):  # "cpe:/a:vendor:product:1.0"
                parts = str(data["technology"]).replace("cpe:2.3:", "").replace("cpe:/", "").split(":")
                name, version = parts[2] if len(parts) > 2 else name, parts[3] if len(parts) > 3 else ""
            row = {
                "name": name.strip(),
                "version": version.strip().strip("*"),
                "cpe": str(data.get("cpe") or ""),
                "host": host,
                "port": port,
                "url": str(data.get("url") or ""),
            }
            if row["name"] and row not in snap.tech:
                snap.tech.append(row)
                if row["url"]:
                    key = (origin(row["url"]), row["name"], row["version"])
                    snap.tech_paths.setdefault(key, _path(event, by_uuid, origins))
        elif kind == "FINDING":
            snap.findings.append(
                finding(
                    str(data.get("name") or data.get("description") or data.get("value") or "Finding"),
                    module=event.get("module") or "",
                    severity=data.get("severity") or "INFO",
                    confidence=data.get("confidence") or "UNKNOWN",
                    host=host,
                    port=port,
                    url=str(data.get("url") or ""),
                    description=data.get("description"),
                    cves=data.get("cves"),
                    path=_path(event, by_uuid, origins),
                )
            )
    if line.strip():
        snap.finished = False
    for where, shot in shots.items():
        if where in snap.sites:
            snap.sites[where]["screenshot"] = shot
    extra = scan_dir / EXTRA
    if extra.is_file():
        added = json.loads(extra.read_text())
        snap.findings += added.get("findings", [])
        snap.silent = frozenset(added.get("silent") or ())
        snap.rules = added.get("rules") or {}
        snap.certificates = added.get("certificates") or []
        # BBOT records presets and flags, not always every module they resolve to.
        snap.modules = sorted(set(snap.modules) | set(added.get("modules", [])))
    snap.findings = list({f["id"]: f for f in snap.findings}.values())
    return snap


def folders(target, scans=None):
    """Regular scan folders of a target, oldest first. Proof-of-fix scans are left out."""
    root = Path(scans or SCANS)
    found = []
    for path in root.iterdir() if root.is_dir() else ():
        match = SCAN_DIR.fullmatch(path.name)
        if match and match["target"] == target and not match["profile"].startswith(VERIFY):
            if (path / "output.json").is_file():
                found.append((match["stamp"], path))
    return [path for _, path in sorted(found)]


def history(target, scans=None):
    """Finished regular scans, oldest first, as Snapshots."""
    return [snap for snap in map(load, folders(target, scans)) if snap.finished]
