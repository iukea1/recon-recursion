"""One Slack message per scan, about the issues that are new or came back.

BBOT's own Slack output is not used: it posts every event as it is, secrets included.
"""

import http.client
import json
import urllib.request

from . import model

MAX_LINES = 15
SECONDS = 15
MIN_SEVERITY = "MEDIUM"


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None  # the message goes to the address in secrets.yml or nowhere


def news(register, scan_name):
    """[(score, issue, came back?)] for unresolved issues that this scan brought, the worst first."""
    from . import intel, score

    at = next((row["at"] for row in register["scans"] if row["name"] == scan_name), None)
    known, found = intel.load(), []
    for issue in register["issues"].values():
        back = any(e["event"] == "returned" and e["at"] == at for e in issue["history"])
        loud = model.SEVERITIES.index(issue["severity"]) >= model.SEVERITIES.index(MIN_SEVERITY)
        if loud and issue["status"] == "open" and (back or issue["first_scan"] == scan_name):
            found.append((score.rate(issue, known)["value"], issue, back))
    return sorted(found, key=lambda row: (-row[0], row[1]["name"], row[1]["host"]))


def message(target, found):
    """The text for Slack. Names and hosts come from other people's servers, so none of it may act as markup."""
    lines = [f"*{len(found)} new or returned issue{'s' if len(found) != 1 else ''} for {_plain(target)}*"]
    for value, issue, back in found[:MAX_LINES]:
        lines.append(f"• {value}  {_plain(issue['name'])} ({_plain(issue['host'])}){', came back' if back else ''}")
    if len(found) > MAX_LINES:
        lines.append(f"and {len(found) - MAX_LINES} more")
    return "\n".join(lines)


def _plain(text):
    text = "".join(c if c.isprintable() else " " for c in model.mask(text))[:150]
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def send(register, scan_name, url, emit=print):
    """Post the news of one scan. A failure is a warning: the scan itself is complete."""
    found = news(register, scan_name)
    if not found:
        return
    body = json.dumps({"text": message(register["target"], found), "unfurl_links": False}).encode()
    try:
        if not usable(url):
            raise ValueError
        request = urllib.request.Request(url, body, {"Content-Type": "application/json"})
        with urllib.request.build_opener(_NoRedirects).open(request, timeout=SECONDS):
            pass
    except (OSError, ValueError, http.client.HTTPException) as e:
        # The address is a secret and may be part of the error text, so only the kind of error is shown.
        reason = f"HTTP {e.code}" if isinstance(e, urllib.request.HTTPError) else type(e).__name__
        emit(f"Warning: the Slack message could not be delivered ({reason}). The scan is complete.")


def usable(url):
    return isinstance(url, str) and url.startswith("https://")
