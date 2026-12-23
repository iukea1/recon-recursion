"""The feed to Splunk and Elastic. Nothing is really sent."""

import io
import json
import urllib.error
import urllib.request

import pytest

from kit import KitError, feeds, model

SPLUNK = {"url": "https://splunk.example:8088/services/collector/event", "hectoken": "s3cret", "index": "sec"}
ELASTIC = {"url": "https://es.example:9200/recon/_doc", "username": "u", "password": "s3cret"}


def state(*events):
    issue = dict.fromkeys(feeds.FIELDS, "") | {"id": "abc", "name": "Exposed .git", "score": {"value": 62}}
    issue["description"] = "Raw result: [AKIAIOSFODNN7EXAMPLE]"
    issue["history"] = [{"at": f"2027-01-0{n}T00:00:00Z", "event": e, "detail": ""} for n, e in enumerate(events, 1)]
    return {"target": {"name": "a"}, "issues": [issue]}


@pytest.fixture
def server(monkeypatch, tmp_path):
    class Opener:
        def __init__(self):
            self.sent, self.answer = [], b'{"text":"Success","code":0}'

        def open(self, request, timeout):
            self.sent.append(request)
            if isinstance(self.answer, Exception):
                raise self.answer
            return io.BytesIO(self.answer)

    opener = Opener()
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: opener)
    monkeypatch.setattr(model, "STATE", tmp_path)
    return opener


def test_only_changes_are_listed_and_secrets_are_hidden():
    rows = [json.loads(line) for line in feeds.lines(state("found", "seen", "fixed")).splitlines()]
    assert [row["event"] for row in rows] == ["found", "fixed"]
    assert rows[0]["issue"]["score"] == 62
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(rows)


def test_each_event_is_sent_once(server):
    assert feeds.send(state("found"), {"splunk": SPLUNK}, lambda _: None)
    assert feeds.send(state("found", "fixed"), {"splunk": SPLUNK}, lambda _: None)
    assert feeds.send(state("found", "fixed"), {"splunk": SPLUNK}, lambda _: None)
    first, second = (json.loads(request.data) for request in server.sent)
    assert (first["event"]["event"], second["event"]["event"]) == ("found", "fixed")
    assert first["index"] == "sec" and first["time"] == 1798761600
    assert server.sent[0].headers["Authorization"] == "Splunk s3cret"
    other = {**SPLUNK, "url": "https://new.example/services/collector/event"}
    feeds.send(state("found", "fixed"), {"splunk": other}, lambda _: None)
    assert len(server.sent[-1].data.splitlines()) == 2


@pytest.mark.parametrize(
    "answer",
    [urllib.error.HTTPError("https://s3cret", 503, "s3cret", {}, None), OSError("s3cret"), b'{"code":7}', b"<html>"],
)
def test_a_failed_delivery_is_tried_again_and_tells_no_secrets(server, answer):
    said, good = [], server.answer
    server.answer = answer
    assert not feeds.send(state("found"), {"splunk": SPLUNK}, said.append)
    assert "Warning" in said[0] and "s3cret" not in " ".join(said)
    server.answer = good
    assert feeds.send(state("found"), {"splunk": SPLUNK}, said.append)
    assert "1 event sent" in said[-1]


def test_elastic_gets_a_bulk_request_with_stable_ids(server):
    server.answer = b'{"errors":false}'
    assert feeds.send(state("found"), {"elastic": ELASTIC}, lambda _: None)
    [request] = server.sent
    action, document = map(json.loads, request.data.splitlines())
    assert request.full_url == "https://es.example:9200/recon/_bulk"
    assert action["index"]["_id"] == document["event_id"] and document["@timestamp"] == document["time"]
    server.answer = b'{"errors":true}'
    assert not feeds.send(state("found", "fixed"), {"elastic": ELASTIC}, lambda _: None)


def test_settings():
    unset = {"url": "https://localhost:9200/bbot_events/_doc", "username": "elastic", "password": "bbotislife"}
    assert list(feeds.destinations({"splunk": SPLUNK, "elastic": unset})) == ["splunk"]
    for options, message in (
        ({"elastic": unset}, "no feed is set up"),
        ({"splunk": {"url": SPLUNK["url"]}}, "both url and hectoken"),
        ({"splunk": {**SPLUNK, "url": "http://splunk.example"}}, "https"),
        ({"elastic": {**ELASTIC, "url": "https://es.example"}}, "must look like"),
    ):
        with pytest.raises(KitError, match=message):
            feeds.destinations(options)
