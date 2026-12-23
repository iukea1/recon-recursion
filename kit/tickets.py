"""Open a ticket for an issue in Jira, ServiceNow or GitHub, and tell it when the issue is fixed.

The settings, with the login, are in tickets.yml next to secrets.yml. A ticket is only opened when a person
or their schedule asks for it. Its text passes `model.mask`, and nothing from a scan can act as markup.
"""

import base64
import contextlib
import datetime as dt
import fcntl
import http.client
import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote, urlsplit

import yaml

from . import KitError, alerts, hand_over, model

WHERE = "custom_bbot/.config/tickets.yml"
SECONDS = 30
MOST = 25  # new tickets in one run, so that a wrong number can't flood a team
NEEDED = {
    "jira": ("url", "email", "token", "project"),
    "servicenow": ("url", "username", "password"),
    "github": ("repository", "token"),
}
NAMES = {"jira": "Jira", "servicenow": "ServiceNow", "github": "GitHub"}


# Settings


def _settings_file():
    return Path("~/.config/bbot/tickets.yml").expanduser()


def settings():
    """(system, its settings), or KitError. Errors never contain a value."""
    try:
        data = yaml.safe_load(_settings_file().read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise KitError(f"no ticket system is set up. Copy tickets.example.yml to {WHERE} and fill it in") from None
    except (OSError, ValueError, yaml.YAMLError):
        raise KitError(f"{WHERE} can't be read. Compare it with tickets.example.yml") from None
    system = data.get("use") if isinstance(data, dict) else None
    if system not in NEEDED:
        raise KitError(f"'use' in {WHERE} must be one of: {', '.join(NEEDED)}")
    found = data.get(system)
    missing = [key for key in NEEDED[system] if not isinstance(found, dict) or not str(found.get(key) or "").strip()]
    if missing:
        raise KitError(f"{system} in {WHERE} needs: {', '.join(missing)}")
    found = {key: str(value).strip() for key, value in found.items() if value is not None}
    if system == "github":
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", found["repository"]):
            raise KitError(f"github.repository in {WHERE} must look like owner/name")
    else:
        address = urlsplit(found["url"])
        if address.scheme != "https" or not address.hostname or address.username or address.path.strip("/"):
            raise KitError(f"{system}.url in {WHERE} must look like https://mycorp.example, without a path")
        found["url"] = f"https://{address.netloc}"
    return system, found


def ready():
    """The name of the ticket system, or None when it isn't set up."""
    try:
        return NAMES[settings()[0]]
    except KitError:
        return None


# What was opened


def _file(target):
    return model.STATE / target / "tickets.json"


def load(target):
    """{issue id: {system, key, id, url, at, told}}"""
    try:
        found = json.loads(_file(target).read_text(encoding="utf-8"))
        if isinstance(found, dict):
            return found
    except FileNotFoundError:
        return {}
    except ValueError:
        pass
    # Forgetting them would open every ticket twice.
    raise KitError(f"{_file(target)} is damaged. Restore it from a backup, or delete it to open new tickets")


@contextlib.contextmanager
def _open(target):
    """The tickets under a lock, so that two clicks can't open the same ticket twice, and a way to save them."""
    path = _file(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        known = load(target)

        def save():
            temporary = path.with_suffix(".tmp")
            temporary.write_text(json.dumps(known, indent=1), encoding="utf-8")
            os.replace(temporary, path)

        yield known, save
    hand_over(path, path.with_suffix(".lock"))


def _status(issue):
    return issue["status"] if issue["status"] in ("fixed", "accepted") else "open"


def about(ticket, issue):
    """What the page shows about a ticket."""
    if not ticket:
        return None
    return {"key": ticket["key"], "url": ticket["url"], "system": NAMES.get(ticket["system"], ""), "behind": ticket["told"] != _status(issue)}


# The text


def _plain(text, limit=2000):
    return "".join(c if c.isprintable() else " " for c in model.mask(str(text or "")))[:limit]


def _title(issue):
    return _plain(f"{issue['playbook']['title']} on {issue['host'] or issue['place']}", 200)


def _body(issue, target):
    """[(heading, [(our words, text from the scan)], as steps?)]"""
    guide, score = issue["playbook"], issue["score"]
    facts = [
        ("Where", issue["place"]),
        ("Priority", f"{score['value']} of 100"),
        ("CVE", ", ".join(issue["cves"][:10])),
        ("First seen", issue["first_seen"][:10]),
        ("Owner", issue["owner"]),
        ("Found as", issue["name"]),
    ]
    way = [(step["label"], step["value"]) for step in issue["path"] if step.get("label")]
    return [
        (guide["risk"], [(name, _plain(value, 500)) for name, value in facts if value], False),
        ("How to close it", [(step, "") for step in guide["steps"]], True),
        ("How it was found", [(name, _plain(value, 300)) for name, value in way[-8:]], False),
        (f"From recon-recursion, {target}, issue {issue['id']}. Mark it as done there with a new check.", [], False),
    ]


def _text(parts):
    """Plain text, for ServiceNow."""
    lines = []
    for heading, rows, steps in parts:
        lines += [heading, *(f"{n}. {name}" if steps else f"- {name}: {value}" for n, (name, value) in enumerate(rows, 1)), ""]
    return "\n".join(lines).strip()


def _code(value):
    """Inside a code span, GitHub follows no link, loads no picture and notifies nobody."""
    return f"`{value.replace('`', chr(39))}`" if value.strip() else ""


def _markdown(parts):
    lines = []
    for heading, rows, steps in parts:
        lines += [f"## {heading}" if steps else heading, ""]
        lines += [f"- [ ] {name}" if steps else f"- {name}: {_code(value)}" for name, value in rows]
        lines += [""] if rows else []
    return "\n".join(lines).strip() + "\n"


def _words(text):
    return {"type": "paragraph", "content": [{"type": "text", "text": text}]}


def _document(parts):
    """Atlassian's document format. Its text nodes are never read as markup."""
    content = []
    for heading, rows, steps in parts:
        content.append(_words(heading))
        if rows:
            items = [{"type": "listItem", "content": [_words(name if steps else f"{name}: {value}")]} for name, value in rows]
            content.append({"type": "orderedList" if steps else "bulletList", "content": items})
    return {"type": "doc", "version": 1, "content": content}


def _news(issue):
    """One sentence about what changed."""
    status = _status(issue)
    events = {"fixed": ("fixed",), "accepted": ("accepted",), "open": ("returned", "reopened")}[status]
    last = next((e for e in reversed(issue["history"]) if e["event"] in events), None)
    word = {"fixed": "Fixed", "accepted": "Risk accepted", "open": "Open again"}[status]
    return _plain(f"{word} on {last['at'][:10]}. {last['detail']}" if last else word, 500)


# Talking to the server


class _Failed(KitError):
    pass


def _ask(method, url, login, body=None):
    """The JSON answer. Addresses and logins may be part of an error text, so only its kind is shown."""
    headers = {"Accept": "application/json", "Content-Type": "application/json", "User-Agent": "recon-recursion", "Authorization": login}
    try:
        request = urllib.request.Request(url, json.dumps(body).encode() if body is not None else None, headers, method=method)
        with urllib.request.build_opener(alerts._NoRedirects).open(request, timeout=SECONDS) as answer:
            return json.loads(answer.read(5_000_000) or b"{}")
    except urllib.error.HTTPError as e:
        hint = {401: "check the login", 403: "the login may not do this", 404: "check the project or address"}.get(e.code)
        raise _Failed(f"HTTP {e.code}, {hint}" if hint else f"HTTP {e.code}") from None
    except urllib.error.URLError as e:
        if isinstance(e.reason, TimeoutError):
            raise _Failed("no answer in time. Look there before you try again, the ticket may exist") from None
        raise _Failed("can't connect") from None
    except (OSError, ValueError, http.client.HTTPException):
        raise _Failed("the answer was cut off. Look there before you try again, the ticket may exist") from None


def _basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


class Jira:
    def __init__(self, s):
        self.s, self.login, self.api = s, _basic(s["email"], s["token"]), f"{s['url']}/rest/api/3/issue"

    def create(self, issue, target):
        fields = {
            "project": {"key": self.s["project"]},
            "issuetype": {"name": self.s.get("type") or "Task"},
            "summary": _title(issue),
            "description": _document(_body(issue, target)),
            "labels": ["recon-recursion"],
        }
        key = str(_ask("POST", self.api, self.login, {"fields": fields}).get("key") or "")
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*-\d+", key):
            raise _Failed("the answer names no ticket")
        return key, key, f"{self.s['url']}/browse/{key}"

    def tell(self, key, text, status):
        _ask("POST", f"{self.api}/{quote(key)}/comment", self.login, {"body": _document([(text, [], False)])})


class ServiceNow:
    def __init__(self, s):
        self.s, self.login, self.api = s, _basic(s["username"], s["password"]), f"{s['url']}/api/now/table/incident"

    def create(self, issue, target):
        score = issue["score"]["value"]
        level = "1" if score >= 80 else "2" if score >= 60 else "3"
        fields = {"short_description": _title(issue), "description": _text(_body(issue, target)), "urgency": level, "impact": level}
        if self.s.get("group"):
            fields["assignment_group"] = self.s["group"]
        made = _ask("POST", f"{self.api}?sysparm_fields=number,sys_id", self.login, fields).get("result") or {}
        number, key = str(made.get("number") or ""), str(made.get("sys_id") or "")
        if not re.fullmatch(r"\w{1,40}", number) or not re.fullmatch(r"[0-9a-f]{32}", key):
            raise _Failed("the answer names no ticket")
        return number, key, f"{self.s['url']}/nav_to.do?uri=incident.do?sys_id={key}"

    def tell(self, key, text, status):
        _ask("PATCH", f"{self.api}/{quote(key)}?sysparm_fields=number", self.login, {"work_notes": text})


class GitHub:
    def __init__(self, s):
        self.s, self.login, self.api = s, f"Bearer {s['token']}", f"https://api.github.com/repos/{s['repository']}"
        self.private = False

    def _check(self):
        """Tickets describe open weaknesses, so a public repository is refused."""
        if not self.private and _ask("GET", self.api, self.login).get("private") is not True:
            raise _Failed("this repository is public. Use a private one")
        self.private = True

    def create(self, issue, target):
        self._check()
        number = _ask("POST", f"{self.api}/issues", self.login, {"title": _title(issue), "body": _markdown(_body(issue, target))}).get("number")
        if type(number) is not int:
            raise _Failed("the answer names no ticket")
        return f"#{number}", str(number), f"https://github.com/{self.s['repository']}/issues/{number}"

    def tell(self, key, text, status):
        self._check()
        _ask("POST", f"{self.api}/issues/{quote(key)}/comments", self.login, {"body": _code(text)})
        change = {"state": "open"} if status == "open" else {"state": "closed", "state_reason": "completed" if status == "fixed" else "not_planned"}
        _ask("PATCH", f"{self.api}/issues/{quote(key)}", self.login, change)


class Pretend:
    """The demo's ticket system. It contacts nobody."""

    s = {"url": ""}

    def create(self, issue, target):
        key = f"DEMO-{int(issue['id'][:4], 16) % 900 + 100}"
        return key, key, ""

    def tell(self, key, text, status):
        pass


SYSTEMS = {"jira": Jira, "servicenow": ServiceNow, "github": GitHub}


def _connect(demo):
    if demo:
        return "demo", Pretend()
    system, found = settings()
    return system, SYSTEMS[system](found)


def _place(system, server):
    """Which server a ticket is on, so that a new address never gets news meant for an old one."""
    return server.s.get("repository") or server.s.get("url", "") if system != "demo" else ""


# What people ask for


def open_ticket(target, issue, demo=False):
    """Open a ticket for one issue, unless it has one."""
    name, server = _connect(demo)
    with _open(target) as (known, save):
        if issue["id"] not in known:
            _create(known, save, name, server, target, issue)
    return known[issue["id"]]


def _create(known, save, name, server, target, issue):
    try:
        key, inner, url = server.create(issue, target)
    except _Failed as e:
        raise KitError(f"{NAMES.get(name, name)} opened no ticket: {e}") from None
    at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    known[issue["id"]] = {"system": name, "on": _place(name, server), "key": key, "id": inner, "url": url, "at": at, "told": _status(issue)}
    save()


def open_many(target, issues, emit=print):
    """Open tickets for issues that have none, at most MOST in one run. Returns how many were opened."""
    name, server = _connect(False)
    done = 0
    with _open(target) as (known, save):
        waiting = [i for i in issues if i["id"] not in known]
        for issue in waiting[:MOST]:
            _create(known, save, name, server, target, issue)  # a failure ends the run; the next one would fail too
            done += 1
            emit(f"  {known[issue['id']]['key']}  {_title(issue)}")
    if len(waiting) > done:
        emit(f"{len(waiting) - done} more are waiting. Run it again to open the next {MOST}.")
    return done


def update(target, issues, demo=False, emit=print):
    """Tell each ticket whose issue was fixed, accepted or came back since. Returns whether all of them know."""
    if not any((ticket := load(target).get(i["id"])) and ticket["told"] != _status(i) for i in issues):
        return True
    name, server = _connect(demo)
    complete = True
    with _open(target) as (known, save):
        for issue in issues:
            ticket = known.get(issue["id"])
            if not ticket or ticket["told"] == _status(issue):
                continue
            if (ticket["system"], ticket["on"]) != (name, _place(name, server)):
                emit(f"Warning: {ticket['key']} is in another ticket system than the one set up now, so it was not updated.")
                complete = False
                continue
            try:
                server.tell(ticket["id"], _news(issue), _status(issue))
            except _Failed as e:
                emit(f"Warning: {ticket['key']} was not updated: {e}")
                complete = False
                continue
            ticket["told"] = _status(issue)
            save()
            emit(f"  {ticket['key']}  {_news(issue)}")
    return complete
