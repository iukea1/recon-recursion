"""Who closes what: rules such as "*.shop.example.com belongs to the Payments team".

A name that a person gave to one issue always wins. Then the most precise rule counts:
the exact host, the longest pattern, and last a tag of the asset.
"""

import contextlib
import fcntl
import json
import os
import re

from . import KitError, hand_over, model

HOST = re.compile(r"(\*\.)?[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})+|[0-9a-f:.]{3,45}")
MOST = 1000


def _file(target):
    return model.STATE / target / "owners.json"


def load(target):
    """{pattern: owner}"""
    try:
        found = json.loads(_file(target).read_text(encoding="utf-8"))
        return {str(k): str(v) for k, v in found.items()}
    except FileNotFoundError:
        return {}
    except (ValueError, AttributeError):
        raise KitError(f"{_file(target)} is damaged. Fix or delete it, then enter the owners again") from None


@contextlib.contextmanager
def _changing(target):
    path = _file(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        rules = load(target)
        yield rules
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(rules, indent=1, ensure_ascii=False), encoding="utf-8")
        os.replace(temporary, path)
    hand_over(path, path.with_suffix(".lock"))


def pattern(text):
    text = " ".join(str(text or "").split())
    if text.lower().startswith("tag:") and text[4:].strip():
        return f"tag:{text[4:].strip()[:60]}"
    text = text.lower().rstrip(".")
    if not HOST.fullmatch(text):
        raise KitError(f"'{text[:80]}' is not a host. Use shop.example.com, *.shop.example.com or tag:Berlin")
    return text


def save(target, what, owner):
    """Add or change one rule. Without an owner, the rule is removed."""
    what = pattern(what)
    owner = "".join(filter(str.isprintable, " ".join(str(owner or "").split())))[:100]
    with _changing(target) as rules:
        if owner:
            rules[what] = owner
        elif rules.pop(what, None) is None:
            raise KitError(f"there is no owner for '{what}'")
        if len(rules) > MOST:
            raise KitError(f"at most {MOST} owners can be entered. Use patterns such as *.example.com")


def find(rules, host, tags=()):
    """(owner, the rule that says so), or two empty texts."""
    if host in rules:
        return rules[host], host
    fits = [p for p in rules if p.startswith("*.") and host.endswith(p[1:])]
    if fits:
        best = max(fits, key=len)
        return rules[best], best
    tagged = {tag.lower() for tag in tags}
    best = next((p for p in sorted(rules) if p.startswith("tag:") and p[4:].lower() in tagged), "")
    return (rules[best], best) if best else ("", "")


def assign(target, issues, assets):
    """Fill in `owner` where nobody was named, and `owner_rule` with the reason. Changes the issues in place."""
    rules = load(target)
    tags = {a["host"]: a["mine"]["tags"] for a in assets}
    for issue in issues:
        issue["owner_rule"] = ""
        if not issue["owner"]:
            issue["owner"], issue["owner_rule"] = find(rules, issue["host"], tags.get(issue["host"], ()))
    return [{"what": what, "owner": owner} for what, owner in sorted(rules.items(), key=lambda row: (row[1].lower(), row[0]))]
