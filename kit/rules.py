"""Your own rules about what may be on the internet (rules/*.yml).

Rules look only at what a scan already found, so they contact nothing. A broken rule becomes a
finding of the module `rule-<id>`, and is remembered, scored and closed like any other.
"""

import functools
import hashlib
import json
import re
from urllib.parse import urlsplit

import yaml

from . import RULES, KitError, model

PREFIX = "rule-"
ID = re.compile(r"[a-z0-9][a-z0-9-]*")
REQUIRED = {"title", "risk", "severity", "when", "steps"}
OPTIONAL = {"effort", "owner"}
PATTERNS = ("host", "title", "tech")
EFFORTS = ("minutes", "hours", "days")
LOCKED = (401, 403, 407)  # the server asks for a login or refuses before showing anything


def _files():
    return sorted(RULES.glob("*.yml"))


def signature():
    """Changes whenever a rule file does."""
    return tuple((str(f), f.stat().st_mtime_ns, f.stat().st_size) for f in _files())


def load():
    """{module name: rule}, or KitError for a file with a mistake."""
    return _load(signature())


@functools.lru_cache(maxsize=4)
def _load(_):
    found = {}
    for path in _files():
        for module, rule in parse(path).items():
            if module in found:
                raise KitError(f"rules/{path.name}: the rule '{module[len(PREFIX) :]}' exists in another file too")
            found[module] = rule
    return found


def parse(path):
    where = f"rules/{path.name}"
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, ValueError) as e:
        raise KitError(f"{where}: not valid YAML: {' '.join(str(e).split())}") from None
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise KitError(f"{where}: expected rules, each with an id")
    return {PREFIX + str(key): _rule(rule, f"{where}: {key}", str(key)) for key, rule in data.items()}


def _rule(rule, where, key):
    if not ID.fullmatch(key):
        raise KitError(f"{where}: an id has only lower-case letters, digits and hyphens")
    if not isinstance(rule, dict):
        raise KitError(f"{where}: expected title, risk, severity, when and steps")
    for name in sorted(map(str, set(rule) - REQUIRED - OPTIONAL)):
        raise KitError(f"{where}: unknown key '{name}'")
    for name in sorted(REQUIRED - set(rule)):
        raise KitError(f"{where}: '{name}' is missing")
    for name in ("title", "risk", "owner"):
        if not isinstance(rule.get(name, "-"), str) or not rule.get(name, "-").strip():
            raise KitError(f"{where}: '{name}' must be text")
    if rule["severity"] not in model.SEVERITIES:
        raise KitError(f"{where}: severity must be one of {', '.join(model.SEVERITIES)}")
    if rule.get("effort", "hours") not in EFFORTS:
        raise KitError(f"{where}: effort must be one of {', '.join(EFFORTS)}")
    steps = rule["steps"]
    if not isinstance(steps, list) or not steps or not all(isinstance(s, str) and s.strip() for s in steps):
        raise KitError(f"{where}: 'steps' must be a list of texts")
    cases = rule["when"] if isinstance(rule["when"], list) else [rule["when"]]
    if not cases:
        raise KitError(f"{where}: 'when' is empty")
    cases = [_case(case, where) for case in cases]
    # Only a change of the condition makes old answers worthless; better wording does not.
    mark = hashlib.sha256(json.dumps(cases, sort_keys=True).encode()).hexdigest()[:12]
    return {"effort": "hours", "owner": "", **rule, "when": cases, "mark": mark}


def _case(case, where):
    if not isinstance(case, dict) or not case:
        raise KitError(f"{where}: 'when' needs at least one of port, {', '.join(PATTERNS)}")
    for name in sorted(map(str, set(case) - {"port", *PATTERNS})):
        raise KitError(f"{where}: unknown condition '{name}'")
    checked = {}
    if "port" in case:
        ports = case["port"] if isinstance(case["port"], list) else [case["port"]]
        if not ports or not all(type(p) is int and 0 < p < 65536 for p in ports):
            raise KitError(f"{where}: 'port' must be a port number or a list of them")
        checked["port"] = sorted(ports)
    for name in PATTERNS:
        if name in case:
            try:
                re.compile(case[name])
            except (re.error, TypeError):
                raise KitError(f"{where}: '{name}' is not a valid regular expression") from None
            if not case[name]:
                raise KitError(f"{where}: '{name}' is empty, which would match everything")
            checked[name] = case[name]
    return checked


def marks(rules):
    """{module: mark}, kept with each scan to know which version of a rule it was checked against."""
    return {module: rule["mark"] for module, rule in rules.items()}


def findings(rules, snap):
    """What breaks a rule in one scan, as findings."""
    found = {}
    ports, sites = _ports(snap), _sites(snap)
    for module, rule in rules.items():
        for case in rule["when"]:
            for thing in ports if case.keys() <= {"port", "host"} and "port" in case else sites:
                proof = _broken(case, thing)
                if proof:
                    issue = _finding(module, rule, thing, *proof)
                    found.setdefault(issue["id"], issue)
    return list(found.values())


def _ports(snap):
    """Open ports. A website proves its port too."""
    found = {}
    for row in (*snap.ports.values(), *snap.sites.values()):
        if row["host"] and row["port"]:
            found.setdefault((row["host"], row["port"]), {**row, "url": ""})
    return list(found.values())


def _sites(snap):
    rows = []
    for origin, site in snap.sites.items():
        if site["status"] in LOCKED:
            continue
        tech = [t for t in snap.tech if t["url"] and model.origin(t["url"]) == origin]
        parts = urlsplit(site["url"])
        rows.append({**site, "url": f"{parts.scheme}://{parts.netloc}/", "origin": origin, "tech": tech, "snap": snap})
    return rows


def _broken(case, thing):
    """(what was seen, how it was found), or None if the case does not apply."""

    def hit(name, text):
        return name not in case or re.search(case[name], text, re.I)

    if "port" in case and thing["port"] not in case["port"] or not hit("host", thing["host"]):
        return None
    if not thing["url"]:
        return f"Port {thing['port']} is open.", thing["path"]
    if not hit("title", thing["title"]):
        return None
    if "tech" in case:
        for row in thing["tech"]:
            name = f"{row['name']} {row['version']}".strip()
            if hit("tech", name):
                key = (thing["origin"], row["name"], row["version"])
                return f"The website runs {name}.", thing["snap"].tech_paths.get(key) or thing["path"]
        return None
    return f"The website's title is: {thing['title'] or 'empty'}", thing["path"]


def _finding(module, rule, thing, seen, path):
    step = {"type": "FINDING", "value": rule["title"], "module": module, "text": seen}
    found = model.finding(
        module,  # part of the id, so that a better title keeps the history
        module=module,
        severity=rule["severity"],
        host=thing["host"],
        port=thing["port"],
        url=thing["url"],
        description=seen,
        path=[*path, step],
    )
    return {**found, "name": rule["title"], "rule": rule["mark"]}


def _current():
    try:
        return load()
    except KitError:
        return None  # reported by `check` and before each scan; saved results stay readable


def retired(issue):
    """Was the rule behind this issue deleted? Then nobody asks for it any more."""
    known = _current()
    return issue["module"].startswith(PREFIX) and known is not None and issue["module"] not in known


def guide(issue):
    """The advice written in the rule itself, or None."""
    rule = (_current() or {}).get(issue.get("module"))
    if not rule:
        return None
    return {
        "title": rule["title"],
        "risk": rule["risk"],
        "steps": list(rule["steps"]),
        "effort": rule["effort"],
        "owner_hint": rule["owner"],
        "reference": "",
    }
