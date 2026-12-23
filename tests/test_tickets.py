"""Tickets in Jira, ServiceNow and GitHub. Nothing is really sent."""

import io
import json
import urllib.error
import urllib.request

import pytest

from kit import KitError, model, tickets

ISSUE = {
    "id": "0123456789ab", "name": "Leak `@everyone` ![x](https://evil.test/x.png) Secret: [AKIAIOSFODNN7EXAMPLE]", "host": "dev.corp.test",
    "place": "https://dev.corp.test/.git/`@admin`", "cves": [], "first_seen": "2026-12-01T00:00:00Z", "owner": "Web", "status": "open",
    "history": [], "score": {"value": 85}, "path": [{"label": "Linked on www", "value": "dev.corp.test"}],
    "playbook": {"title": "Block the exposed .git folder", "risk": "Anyone can download it.", "steps": ["Block it", "Check the logs"]},
}  # fmt: skip
FIXED = {**ISSUE, "status": "fixed", "history": [{"at": "2026-12-22T00:00:00Z", "event": "fixed", "detail": "Proven by a check: 404"}]}
CONFIG = {
    "jira": "{url: https://corp.example, email: a@corp.example, token: s3cret, project: SEC, type: Bug}",
    "servicenow": "{url: https://corp.example, username: u, password: s3cret, group: Web}",
    "github": "{repository: corp/security, token: s3cret}",
}
ANSWERS = {
    "jira": {"key": "SEC-7", "self": "https://evil.test"},
    "servicenow": {"result": {"number": "INC0010001", "sys_id": "a" * 32}},
    "github": {"number": 12, "private": True, "html_url": "https://evil.test"},
}


@pytest.fixture
def server(monkeypatch, tmp_path):
    class Opener:
        def __init__(self):
            self.sent, self.answer = [], {}

        def open(self, request, timeout):
            self.sent.append((request.method, request.full_url, json.loads(request.data) if request.data else None))
            assert "s3cret" in request.headers["Authorization"] or request.headers["Authorization"].startswith("Basic ")
            if isinstance(self.answer, Exception):
                raise self.answer
            return io.BytesIO(json.dumps(self.answer).encode())

        def use(self, system):
            (tmp_path / "tickets.yml").write_text(f"use: {system}\n{system}: {CONFIG[system]}\n")
            self.answer = ANSWERS[system]

    opener = Opener()
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: opener)
    monkeypatch.setattr(model, "STATE", tmp_path / "state")
    monkeypatch.setattr(tickets, "_settings_file", lambda: tmp_path / "tickets.yml")
    return opener


@pytest.mark.parametrize("system, key, url", [
    ("jira", "SEC-7", "https://corp.example/browse/SEC-7"),
    ("servicenow", "INC0010001", f"https://corp.example/nav_to.do?uri=incident.do?sys_id={'a' * 32}"),
    ("github", "#12", "https://github.com/corp/security/issues/12"),
])  # fmt: skip
def test_a_ticket_is_opened_once_and_told_about_the_fix_once(server, system, key, url):
    server.use(system)
    ticket = tickets.open_ticket("a", ISSUE)
    assert (ticket["key"], ticket["url"]) == (key, url)  # the address never comes from the answer
    before = len(server.sent)
    assert tickets.open_ticket("a", ISSUE) == ticket and len(server.sent) == before
    assert tickets.update("a", [ISSUE], emit=print) and len(server.sent) == before
    assert not tickets.about(ticket, ISSUE)["behind"] and tickets.about(ticket, FIXED)["behind"]
    assert tickets.update("a", [FIXED], emit=print) and len(server.sent) > before
    assert "Proven by a check: 404" in json.dumps(server.sent[before:])
    after = len(server.sent)
    assert tickets.update("a", [FIXED], emit=print) and len(server.sent) == after


@pytest.mark.parametrize("system", CONFIG)
def test_secrets_never_leave_and_nothing_acts_as_markup(server, system):
    server.use(system)
    tickets.open_ticket("a", ISSUE)
    sent = next(body for _, _, body in server.sent if body)
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(sent) and "Block it" in json.dumps(sent)
    if system == "github":
        for line in sent["body"].splitlines():
            if "evil.test" in line or "@" in line:
                name, code = line.split(": ", 1)
                assert code.count("`") == 2 and code[0] == code[-1] == "`"


def test_github_is_told_to_close_and_reopen(server):
    server.use("github")
    tickets.open_ticket("a", ISSUE)
    tickets.update("a", [FIXED], emit=print)
    assert server.sent[-1][0] == "PATCH" and server.sent[-1][2]["state"] == "closed"
    tickets.update("a", [ISSUE], emit=print)
    assert server.sent[-1][2] == {"state": "open"}


def test_a_public_repository_is_refused(server):
    server.use("github")
    server.answer = {"private": False, "number": 1}
    with pytest.raises(KitError, match="public"):
        tickets.open_ticket("a", ISSUE)
    assert [method for method, *_ in server.sent] == ["GET"] and tickets.load("a") == {}


@pytest.mark.parametrize("answer, message", [
    (urllib.error.HTTPError("https://s3cret", 401, "s3cret", {}, None), "check the login"),
    (urllib.error.URLError("s3cret"), "can't connect"),
    (TimeoutError("s3cret"), "the ticket may exist"),
    ({"key": "../../evil"}, "names no ticket"),
])  # fmt: skip
def test_failures_say_what_to_do_and_tell_no_secrets(server, answer, message):
    server.use("jira")
    server.answer = answer
    with pytest.raises(KitError, match=message) as e:
        tickets.open_ticket("a", ISSUE)
    assert "s3cret" not in str(e.value) and tickets.load("a") == {}


def test_many_tickets_are_opened_in_parts(server):
    server.use("jira")
    said, issues = [], [{**ISSUE, "id": f"{n:012x}"} for n in range(tickets.MOST + 3)]
    assert tickets.open_many("a", issues, said.append) == tickets.MOST and "3 more" in said[-1]
    assert tickets.open_many("a", issues, said.append) == 3


def test_a_ticket_on_another_server_is_left_alone(server):
    server.use("jira")
    tickets.open_ticket("a", ISSUE)
    server.use("github")
    said, before = [], len(server.sent)
    assert not tickets.update("a", [FIXED], emit=said.append)
    assert len(server.sent) == before and "another ticket system" in said[0]


@pytest.mark.parametrize("text, message", [
    (None, "no ticket system"),
    ("use: trello", "must be one of"),
    ("use: jira\njira: {url: https://x.example, token: s3cret}", "needs: email, project"),
    ("use: jira\njira: {url: http://x.example, email: a, token: s3cret, project: A}", "https"),
    ("use: jira\njira: {url: https://u:s3cret@x.example, email: a, token: b, project: A}", "https"),
    ("use: github\ngithub: {repository: s3cret, token: b}", "owner/name"),
    ("use: [", "can't be read"),
])  # fmt: skip
def test_settings(server, tmp_path, text, message):
    if text:
        (tmp_path / "tickets.yml").write_text(text)
    with pytest.raises(KitError, match=message) as e:
        tickets.settings()
    assert "s3cret" not in str(e.value) and tickets.ready() is None


def test_the_demo_contacts_nobody(server):
    assert tickets.open_ticket("a", ISSUE, demo=True)["url"] == ""
    assert tickets.update("a", [FIXED], demo=True) and server.sent == []


def test_a_damaged_list_is_never_replaced(server, tmp_path):
    server.use("jira")
    tickets.open_ticket("a", ISSUE)
    (tmp_path / "state/a/tickets.json").write_text("{")
    with pytest.raises(KitError, match="damaged"):
        tickets.open_ticket("a", FIXED)
