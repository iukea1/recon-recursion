"""The one Slack message per scan. Nothing is really sent."""

import io
import json
import urllib.error
import urllib.request

import pytest

from kit import alerts, intel, model, score

URL = "https://hooks.example/services/T0/s3cret"
NOW, BEFORE = "a.lab.20270102-000000", "a.lab.20270101-000000"
ROWS = [{"name": BEFORE, "at": "2027-01-01T00:00:00Z"}, {"name": NOW, "at": "2027-01-02T00:00:00Z"}]


def issue(name="Exposed .git", host="web.a.test", severity="HIGH", first=NOW, status="open", events=("found",)):
    history = [{"at": ROWS[1]["at"], "event": e, "detail": ""} for e in events]
    about = {"name": name, "host": host, "severity": severity, "first_scan": first, "status": status}
    return {**about, "history": history}


def register(*issues):
    return {"target": "a", "scans": ROWS, "issues": {str(n): i for n, i in enumerate(issues)}}


@pytest.fixture
def slack(monkeypatch):
    """Requests that would have been sent. Set .error to make the delivery fail."""

    class Opener:
        sent, error = [], None

        def open(self, request, timeout):
            self.sent.append(request)
            if self.error:
                raise self.error
            return io.BytesIO(b"ok")

    opener = Opener()
    opener.sent = []
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: opener)
    monkeypatch.setattr(intel, "load", dict)
    monkeypatch.setattr(score, "rate", lambda i, known: {"value": model.SEVERITIES.index(i["severity"]) * 10})
    return opener


def text(slack):
    [request] = slack.sent
    return json.loads(request.data)["text"]


def test_only_news_is_sent(slack):
    alerts.send(
        register(
            issue("Medium one", severity="MEDIUM"),
            issue("High one"),
            issue("Came back", first=BEFORE, events=("returned",)),
            issue("Old one", first=BEFORE),
            issue("Small one", severity="LOW"),
            issue("Accepted one", status="accepted"),
        ),
        NOW,
        URL,
    )
    assert slack.sent[0].full_url == URL
    lines = text(slack).splitlines()
    assert lines[0] == "*3 new or returned issues for a*"
    assert [line.split("  ")[1] for line in lines[1:]] == [
        "Came back (web.a.test), came back",
        "High one (web.a.test)",
        "Medium one (web.a.test)",
    ]


def test_no_news_is_no_message(slack):
    alerts.send(register(issue(first=BEFORE)), NOW, URL)
    assert not slack.sent


def test_long_lists_are_cut(slack):
    alerts.send(register(*(issue(f"n{n}") for n in range(18))), NOW, URL)
    lines = text(slack).splitlines()
    assert len(lines) == 1 + alerts.MAX_LINES + 1 and lines[-1] == "and 3 more"


def test_text_from_servers_is_harmless(slack):
    name = "<!channel> & Secret: [abcdefghijklmnopqrstuvwxyz]\n*Fake*"
    alerts.send(register(issue(name)), NOW, URL)
    sent = text(slack)
    assert "&lt;!channel&gt; &amp;" in sent and "<" not in sent
    assert "defghijkl" not in sent and len(sent.splitlines()) == 2


@pytest.mark.parametrize(
    "error, reason",
    [
        (urllib.error.HTTPError(URL, 404, URL, {}, None), "HTTP 404"),
        (urllib.error.URLError(f"no route to {URL}"), "URLError"),
        (TimeoutError(URL), "TimeoutError"),
        (ValueError(URL), "ValueError"),
    ],
)
def test_a_failed_delivery_is_a_warning(slack, error, reason):
    slack.error, said = error, []
    alerts.send(register(issue()), NOW, URL, said.append)
    assert said == [f"Warning: the Slack message could not be delivered ({reason}). The scan is complete."]


def test_only_https_and_no_redirects(slack):
    said = []
    alerts.send(register(issue()), NOW, "http://hooks.example/s3cret", said.append)
    assert not slack.sent and len(said) == 1 and "s3cret" not in said[0]
    assert alerts._NoRedirects().redirect_request(None, None, 302, "", {}, "https://evil.example") is None
