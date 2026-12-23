"""Send what happened to each issue to Splunk or Elastic, or print it for any other tool.

BBOT's own outputs are not used: they post every event as it is, secrets included. Only their
settings are, so they stay in one place. What was delivered is remembered per destination, so
nothing is lost while a server is down, and nothing is sent twice.
"""

import base64
import datetime as dt
import hashlib
import http.client
import json
import os
import urllib.error
import urllib.request

from . import KitError, alerts, hand_over, model, register

BATCH = 500
SECONDS = 30
FIELDS = (
    "id", "name", "severity", "status", "host", "port", "url", "place", "cves", "exploited", "owner", "module",
    "description", "first_seen", "last_seen",
)  # fmt: skip
EXAMPLE_PASSWORD = "bbotislife"  # BBOT's default; with it, nobody has set up Elastic


def events(state):
    """What happened to each issue, oldest first. Routine sightings are left out."""
    target, found = state["target"]["name"], []
    for issue in state["issues"]:
        about = {key: issue[key] for key in FIELDS} | {"score": issue["score"]["value"]}
        for entry in issue["history"]:
            if entry["event"] in register.ROUTINE:
                continue
            key = "\n".join((target, issue["id"], entry["at"], entry["event"], entry["detail"]))
            row = {"time": entry["at"], "event": entry["event"], "detail": entry["detail"], "target": target}
            found.append(_masked({"event_id": hashlib.sha256(key.encode()).hexdigest()[:20], **row, "issue": about}))
    return sorted(found, key=lambda row: (row["time"], row["event_id"]))


def _masked(value):
    if isinstance(value, dict):
        return {key: _masked(v) for key, v in value.items()}
    if isinstance(value, list):
        return [_masked(v) for v in value]
    return model.mask(value) if isinstance(value, str) else value


def lines(state):
    """One JSON object per line."""
    return "".join(json.dumps(row) + "\n" for row in events(state))


def destinations(options):
    """{name: settings} of what is set up in secrets.yml, or KitError."""
    where = "in custom_bbot/.config/secrets.yml"
    found = {}
    splunk, elastic = options.get("splunk") or {}, options.get("elastic") or {}
    if splunk.get("url") or splunk.get("hectoken"):
        if not splunk.get("url") or not splunk.get("hectoken"):
            raise KitError(f"modules.splunk {where} needs both url and hectoken")
        found["splunk"] = splunk
    if (elastic.get("password") or EXAMPLE_PASSWORD) != EXAMPLE_PASSWORD:
        if not str(elastic.get("url")).endswith("/_doc"):
            raise KitError(f"modules.elastic.url {where} must look like https://<server>:9200/<index>/_doc")
        found["elastic"] = elastic
    if not found:
        raise KitError(f"no feed is set up. Fill in modules.splunk or modules.elastic {where}, or use: feed --print")
    for name, settings in found.items():
        if not alerts.usable(settings["url"]):
            raise KitError(f"modules.{name}.url {where} must start with https://")
    return found


def send(state, found, emit=print):
    """Deliver what each destination has not received yet. Returns whether everything arrived.

    A failure is a warning, because the scan is complete; the next feed sends the rest.
    """
    path = model.STATE / state["target"]["name"] / "feed.json"
    try:
        sent = json.loads(path.read_text())
    except (OSError, ValueError):
        sent = {}
    rows, complete = events(state), True
    for name, settings in found.items():
        # Another address is another server, which starts from the beginning.
        key = f"{name}-{hashlib.sha256(settings['url'].encode()).hexdigest()[:12]}"
        known = set(sent.get(key, ()))
        waiting = [row for row in rows if row["event_id"] not in known]
        done = 0
        for start in range(0, len(waiting), BATCH):
            batch = waiting[start : start + BATCH]
            problem = _post(*{"splunk": _splunk, "elastic": _elastic}[name](settings, batch))
            if problem:
                emit(f"Warning: {name} did not accept the feed ({problem}). The next feed tries again.")
                complete = False
                break
            done += len(batch)
            known |= {row["event_id"] for row in batch}
            sent[key] = sorted(known & {row["event_id"] for row in rows})
            _save(path, sent)
        emit(f"Feed: {done} event{'s' if done != 1 else ''} sent to {name}")
    return complete


def _save(path, sent):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(sent))
    os.replace(temporary, path)
    hand_over(path)


def _splunk(settings, rows):
    envelope = {"source": settings.get("source") or "recon-recursion", "sourcetype": "_json"}
    if settings.get("index"):
        envelope["index"] = settings["index"]
    body = "\n".join(json.dumps({"time": _seconds(row["time"]), **envelope, "event": row}) for row in rows)
    return settings["url"], body, {"Authorization": f"Splunk {settings['hectoken']}"}


def _elastic(settings, rows):
    # The same id again overwrites the same document.
    body = "".join(
        json.dumps({"index": {"_id": row["event_id"]}}) + "\n" + json.dumps({"@timestamp": row["time"], **row}) + "\n"
        for row in rows
    )
    login = base64.b64encode(f"{settings.get('username')}:{settings['password']}".encode()).decode()
    url = settings["url"].removesuffix("/_doc") + "/_bulk"
    return url, body, {"Authorization": f"Basic {login}", "Content-Type": "application/x-ndjson"}


def _seconds(text):
    return dt.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def _post(url, body, headers):
    """None, or a short reason. Addresses and keys are secrets, so error texts are never shown."""
    try:
        request = urllib.request.Request(url, body.encode(), {"Content-Type": "application/json", **headers})
        with urllib.request.build_opener(alerts._NoRedirects).open(request, timeout=SECONDS) as answer:
            reply = json.loads(answer.read() or b"{}")
    except urllib.error.HTTPError as e:
        return f"HTTP {e.code}"
    except (OSError, ValueError, http.client.HTTPException) as e:
        return type(e).__name__
    if isinstance(reply, dict) and (reply.get("errors") or reply.get("code")):
        return "it refused some events"  # Elastic says so with HTTP 200
    return None
