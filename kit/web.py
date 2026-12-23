"""The local web server behind `./bbot.sh ui`.

It can start scans, so a page in the same browser must not be able to use it. Four things
stop that: a random token in the link, a cookie other sites can't send, a check of the Host
header (DNS rebinding) and a random key in a header of every POST. Browsers send cookies to
every port of this machine, so the cookie is neither the token nor enough to change anything.
"""

import contextlib
import ctypes
import datetime as dt
import hmac
import io
import json
import mimetypes
import os
import queue
import re
import secrets
import shutil
import tempfile
import threading
import time
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import yaml

import kit

from . import KitError, affected, analyst, assets, exports, family, gate, intel, limits, model, owners, register, report
from . import scanner, scope, tickets, view

PORT = 8808
UI = Path(__file__).with_name("ui")
MAX_BODY = 64 * 1024
MAX_CLIENTS = 32
MAX_CONNECTIONS = 64
HEARTBEAT = 15  # seconds
DEADLINE = 30  # seconds for a whole request to arrive, counted from the end of the one before
LOCAL_HOST = re.compile(r"(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?", re.I)
STATIC = {".html", ".css", ".js", ".svg", ".png", ".ico", ".woff2", ".json"}
PICTURES = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png"}

CSP = (
    "default-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
# The report is one file with its style inside. It has no scripts, and none may run.
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; frame-ancestors 'none'"
HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",  # the first address contains the token
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
}
COLORS = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
EVENT_LINE = re.compile(r"\[(DNS_NAME|URL|OPEN_TCP_PORT|FINDING)\]\s+([^\t]*)")
COUNTERS = {"DNS_NAME": "hosts", "OPEN_TCP_PORT": "ports", "URL": "sites", "FINDING": "issues"}


class Refusal(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class Events:
    """Sends every event to every open page."""

    def __init__(self):
        self._lock = threading.Lock()
        self._clients = set()

    def join(self):
        inbox = queue.Queue(maxsize=2000)
        with self._lock:
            if len(self._clients) >= MAX_CLIENTS:
                raise Refusal(503, "too many open pages, close some")
            self._clients.add(inbox)
        return inbox

    def leave(self, inbox):
        with self._lock:
            self._clients.discard(inbox)

    def send(self, name, data):
        with self._lock:
            for inbox in list(self._clients):
                try:
                    inbox.put_nowait((name, data))
                except queue.Full:  # a page that stopped reading; it reconnects and refetches
                    self._clients.discard(inbox)
                    _close(inbox)

    def close(self):
        with self._lock:
            for inbox in self._clients:
                _close(inbox)
            self._clients.clear()


def _close(inbox):
    while True:
        try:
            return inbox.put_nowait(None)
        except queue.Full:
            try:
                inbox.get_nowait()
            except queue.Empty:
                pass


NEW_LINE = re.compile(r"\[[A-Z_]+\]")
AFTER_TEXT = re.compile(r"[\w>.-]+|\(.*\)")  # the module and the tags at the end of an event


def masked(emit):
    """Wrap `emit` so that no part of a secret gets through that spans tabs or lines, such as a private key.

    `model.mask` sees one piece at a time and can't know that the next one belongs to it.
    """
    hiding = False

    def clean(text):
        nonlocal hiding
        for raw in str(text).splitlines() or [""]:
            line = COLORS.sub("", raw).rstrip()
            if hiding and not NEW_LINE.match(line):
                continue
            hiding = False
            columns = line.split("\t")
            at = next((i for i, column in enumerate(columns) if model.RAW_SECRET.search(column)), None)
            if at is not None:
                rest = columns[at + 1 :]
                hiding = not rest or not all(map(AFTER_TEXT.fullmatch, rest))
                columns = columns[: at + 1] if hiding else columns
            emit("\t".join(map(model.mask, columns)))

    return clean


def found_in(line):
    """What a line of BBOT's output reports: {type, value} or None."""
    match = EVENT_LINE.match(line)
    if not match:
        return None
    kind, value = match[1], match[2].strip()
    if kind == "URL":  # "[200] http://lab.test/ - [Lab home]"
        address = re.search(r"https?://\S+", value)
        value = address[0] if address else value
    if kind == "FINDING":  # "Severity: [HIGH] Confidence: [HIGH] text"
        value = re.sub(r"^((Severity|Confidence): \[\w+\]\s*)+", "", value)
    return {"type": kind, "value": value}


class Jobs:
    """Runs at most one scan or check at a time, on a thread of its own."""

    def __init__(self, events, demo=False, pace=0.2):
        self.events, self.demo, self.pace = events, demo, pace
        self.current = None
        self._seen = set()
        self._lock = threading.Lock()
        self._thread = None

    def snapshot(self):
        with self._lock:
            return self._copy()

    def _copy(self):
        return self.current and {**self.current, "found": dict(self.current["found"])}

    def start(self, kind, target, profile, issue_id=None, present=False):
        with self._lock:
            if self.current and self.current["status"] == "running":
                raise Refusal(409, f"'{self.current['target']}' is being scanned. Wait for it or stop it first.")
            self._seen = set()
            self.current = {
                "id": uuid.uuid4().hex[:12],
                "target": target,
                "kind": kind,
                "profile": profile,
                "issue_id": issue_id,
                "status": "running",
                "started": view.iso(dt.datetime.now(dt.timezone.utc)),
                "ended": None,
                "error": None,
                "found": {"hosts": 0, "ports": 0, "sites": 0, "issues": 0},
                "last": "Starting",
            }
            job = self._copy()
        self.events.send("job", job)
        self._thread = threading.Thread(target=self._run, args=(job, present), name="job", daemon=True)
        self._thread.start()
        return job

    def close(self):
        """End a running scan before the program ends. BBOT is a process of its own and would go on alone."""
        if self._thread and self._thread.is_alive():
            print("\nEnding the running scan first.", flush=True)
            # Ctrl+C only reaches the main thread. This hands it on, and the scanner then ends BBOT in order.
            ident = ctypes.c_ulong(self._thread.ident)
            ctypes.pythonapi.PyThreadState_SetAsyncExc(ident, ctypes.py_object(KeyboardInterrupt))
            self._thread.join(scanner.GRACE + 5)

    def _run(self, job, present):
        status, error = "done", None
        try:
            if self.demo:
                self._pretend(job)
            else:
                self._work(job, present)
        except KitError as e:
            status, error = "stopped" if _stopped(job["target"]) else "failed", str(e)
        except KeyboardInterrupt:
            status, error = "stopped", "The server was closed."
        except Exception:  # the page must hear about every end; the details stay in the terminal
            traceback.print_exc()
            status, error = "failed", "Something went wrong. The terminal shows the details."
        with self._lock:
            last = {"done": "Finished", "failed": "Failed", "stopped": "Stopped"}[status]
            ended = view.iso(dt.datetime.now(dt.timezone.utc))
            self.current.update(status=status, error=error, ended=ended, last=last)
            job = self._copy()
        self.events.send("job", job)
        self.events.send("state", {"target": job["target"]})

    def _work(self, job, present):
        if job["kind"] == "verify":
            scanner.verify(job["target"], job["issue_id"], present=present, emit=masked(self._emit))
            if _stopped(job["target"]):
                raise KitError("The check was stopped before it could tell.")
        else:
            scanner.run(job["target"], job["profile"], present=present, emit=masked(self._emit))

    def _pretend(self, job):
        """The demo's stand-in for a scan. It never touches the network."""
        state = view.build(job["target"], demo=True)
        for line in demo_lines(state, job["issue_id"]):
            if _stopped(job["target"]):
                raise KitError("stopped")
            self._emit(line)
            threading.Event().wait(self.pace)
        if job["kind"] == "verify":
            register.record_check(job["target"], job["issue_id"], "gone", "Demo: the page no longer answers.", "")

    def _emit(self, line):
        """Send one line of output to the pages, and count what it reports."""
        line = line[:2000]
        if not line:
            return
        self.events.send("line", {"text": line})
        found = found_in(line)
        if not found or (found["type"], found["value"]) in self._seen:
            return
        self._seen.add((found["type"], found["value"]))
        self.events.send("found", found)
        with self._lock:
            self.current["found"][COUNTERS[found["type"]]] += 1
            self.current["last"] = found["value"][:200]
            job = self._copy()
        self.events.send("job", job)


def _stopped(target):
    return limits.stopped(target)


def demo_lines(state, issue_id=None):
    """Lines like BBOT's own, made from what the demo already knows."""
    assets, issues = state["assets"], state["issues"]
    if issue_id:
        issues = [i for i in issues if i["id"] == issue_id]
        assets = [a for a in assets if issues and a["host"] == issues[0]["host"]]
        issues = []  # the problem is gone
    yield f"[SCAN]              \t{state['target']['name']} (demo, nothing is scanned)\tSEED"
    for asset in assets[:12]:
        yield f"[DNS_NAME]          \t{asset['host']}\tcrt\t(in-scope)"
        for port in asset["ports"][:2]:
            yield f"[OPEN_TCP_PORT]     \t{asset['host']}:{port}\tportscan\t(in-scope)"
        for site in asset["sites"][:1]:
            yield f"[URL]               \t[{site['status']}] {site['url']} - [{site['title']}]\thttp\t(in-scope)"
    for issue in [i for i in issues if i["status"] == "open"][:4]:
        found = f"Severity: [{issue['severity']}] {issue['name']} at {issue['place']}"
        yield f"[FINDING]           \t{found}\t{issue['module']}"


def rate(path):
    """One profile as the page shows it, judged from its files as they are now."""
    flags = gate.module_flags(gate.resolve(["-p", str(path)]))
    return {
        "name": path.stem,
        "description": str((yaml.safe_load(path.read_text()) or {}).get("description") or ""),
        "intensity": gate.intensity(flags),
        "modules": len(flags),
        "invasive": bool(gate.with_flag(flags, "invasive")),
    }


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = MAX_CONNECTIONS

    def __init__(self, address, demo=False, public_port=None, pace=0.2):
        self.events = Events()  # first, because a port in use ends in server_close
        super().__init__(address, Handler)
        self.demo = demo
        self.token = secrets.token_urlsafe(32)  # in the link
        self.session = secrets.token_urlsafe(32)  # in the cookie
        self.key = secrets.token_urlsafe(32)  # with every POST
        self.public_port = public_port or self.server_address[1]
        # Browsers share cookies between ports, so the name keeps two running copies apart.
        self.cookie = f"recon-{self.public_port}"
        self.jobs = Jobs(self.events, demo, pace)
        self._profiles = None, []
        self._rating = threading.Lock()
        self.asking = threading.Lock()  # one question at a time: a model needs the whole computer
        self._free = threading.BoundedSemaphore(MAX_CONNECTIONS)

    @property
    def link(self):
        return f"http://127.0.0.1:{self.public_port}/?token={self.token}"

    def process_request(self, request, client_address):
        if not self._free.acquire(blocking=False):
            return self.shutdown_request(request)
        try:
            super().process_request(request, client_address)
        except BaseException:  # no thread was started, so nobody else gives the place back
            self._free.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._free.release()

    def profiles(self):
        """What each profile does, rated again when a preset file changes."""
        paths = sorted(kit.PRESETS.rglob("*.yml"))
        with self._rating:
            stamp = [(str(path), path.stat().st_mtime_ns) for path in paths]
            if self._profiles[0] != stamp:
                rows = []
                for path in sorted(kit.PRESETS.glob("*.yml")):
                    try:
                        rows.append(rate(path))
                    except KitError as e:  # the results must stay readable
                        print(f"Profile '{path.stem}' is left out: {e}", flush=True)
                order = {name: i for i, name in enumerate(scope.INTENSITIES)}
                self._profiles = stamp, sorted(rows, key=lambda r: (order.get(r["name"], 9), r["name"]))
            return self._profiles[1]

    def refresh_lists(self):
        """Fetch the exploit lists in the background, if they are old. The demo stays offline."""
        if self.demo:
            return None

        def work():
            try:
                intel.keep_fresh(lambda line: None)
            except Exception:  # old lists still work
                traceback.print_exc()
            scanner._give_back(model.STATE)
            view.forget()
            for name in view.names():
                self.events.send("state", {"target": name})

        thread = threading.Thread(target=work, name="lists", daemon=True)
        thread.start()
        return thread

    def handle_error(self, request, client_address):
        pass  # a browser that closes a connection early is normal

    def server_close(self):
        self.events.close()
        super().server_close()


class Timed(io.RawIOBase):
    """Reads from a connection until its handler's deadline, however slowly the bytes drip in."""

    def __init__(self, handler):
        self.handler = handler

    def readable(self):
        return True

    def readinto(self, buffer):
        connection, left = self.handler.connection, self.handler.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("the request took too long")
        connection.settimeout(left)
        try:
            return connection.recv_into(buffer)
        finally:
            connection.settimeout(self.handler.timeout)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "recon", ""
    timeout = 60  # for sending

    def setup(self):
        super().setup()
        self.rfile.close()
        self.rfile = io.BufferedReader(Timed(self))

    def handle_one_request(self):
        self.deadline = time.monotonic() + DEADLINE
        super().handle_one_request()

    def log_message(self, *_):
        pass  # request lines can contain the token

    # Requests

    def do_GET(self):
        self._answer(self._get)

    def do_POST(self):
        self._answer(self._post)

    def _answer(self, handle):
        try:
            handle()
        except Refusal as e:
            if self.path.startswith("/api/"):
                self._json({"error": str(e)}, e.status)
            else:
                self._send(e.status, f"{e}\n".encode(), "text/plain; charset=utf-8")
        except KitError as e:
            self._json({"error": str(e)}, 400)
        except (BrokenPipeError, ConnectionError, TimeoutError):
            self.close_connection = True
        except Exception:
            traceback.print_exc()
            self._json({"error": "Something went wrong. The terminal shows the details."}, 500)

    def _get(self):
        if self.headers.get("Content-Length", "0") != "0" or self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            raise Refusal(400, "a GET request has no body")
        self._check_host()
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        if parts.path == "/" and "token" in query:
            return self._sign_in(query["token"][0])
        self._check_cookie()
        route = [unquote(piece) for piece in parts.path.split("/")[1:]]
        match route:
            case ["api", "targets"]:
                self._json(self._targets())
            case ["api", "state", target]:
                self._json(view.build(self._target(target), self.server.demo))
            case ["api", "affected", target]:
                self._json(self._affected(self._target(target), query.get("q", [""])[0]))
            case ["api", "events"]:
                self._stream()
            case ["export", target, file]:
                self._export(self._target(target), file)
            case ["shot", target, scan, *rest]:
                self._shot(self._target(target), scan, "/".join(rest))
            case ["api" | "export" | "shot", *_]:
                raise Refusal(404, "not found")
            case _:
                self._static("/".join(route) or "index.html")

    def _post(self):
        body = self._body()
        route = [unquote(piece) for piece in urlsplit(self.path).path.split("/")[1:]]
        match route:
            case ["api", "issue", target, issue_id]:
                self._json(self._act(self._target(target), self._issue_id(issue_id), body))
            case ["api", "verify", target, issue_id]:
                target, issue = self._target(target), self._issue_id(issue_id)
                self._json(self._verify(target, issue, body), 202)
            case ["api", "scan", target]:
                self._json(self._scan(self._target(target), body), 202)
            case ["api", "domain", target]:
                self._json(self._domain(self._target(target), body))
            case ["api", "asset", target]:
                self._json(self._asset(self._target(target), body))
            case ["api", "owner", target]:
                self._json(self._owner(self._target(target), body))
            case ["api", "ticket", target, issue_id]:
                self._json(self._ticket(self._target(target), self._issue_id(issue_id)))
            case ["api", "ask", target]:
                self._ask(self._target(target), body)
            case ["api", "company", target]:
                self._json(self._company(self._target(target), body))
            case ["api", "stop" | "resume" as action]:
                self._json(self._pause(action, body))
            case _:
                raise Refusal(404, "not found")

    # Who may ask

    def _check_host(self):
        """A foreign domain that resolves to 127.0.0.1 still sends its own name here."""
        if not LOCAL_HOST.fullmatch(self.headers.get("Host", "")):
            raise Refusal(403, "open this page through http://127.0.0.1")

    def _check_cookie(self):
        # Other programs on this machine set cookies too, and some of them are not well-formed.
        pairs = (part.strip().partition("=") for part in self.headers.get("Cookie", "").split(";"))
        if not any(name == self.server.cookie and _same(value, self.server.session) for name, _, value in pairs):
            raise Refusal(401, "Open the link that ./bbot.sh ui printed in the terminal.")

    def _sign_in(self, token):
        if not _same(token, self.server.token):
            raise Refusal(401, "This link is from an earlier start. Open the newest one from the terminal.")
        cookie = f"{self.server.cookie}={self.server.session}; Path=/; HttpOnly; SameSite=Strict"
        # What follows # stays in the browser, so only this page learns the key, not a server that gets the cookie.
        self._send(303, b"", "text/plain", {"Location": f"/#key={self.server.key}", "Set-Cookie": cookie})

    def _body(self):
        # Until the body has been read, this connection can't be used for another request.
        self.close_connection = True
        self._check_host()
        self._check_cookie()
        origin = self.headers.get("Origin")
        if origin and origin != f"http://{self.headers['Host']}":
            raise Refusal(403, "requests from other pages are refused")
        if not _same(self.headers.get("X-Recon", ""), self.server.key):
            raise Refusal(403, "This page is from an earlier start. Open the newest link from the terminal.")
        if self.headers.get_content_type() != "application/json":
            raise Refusal(415, "send JSON")
        length = self.headers.get("Content-Length", "")
        if self.headers.get("Transfer-Encoding") or not re.fullmatch(r"[0-9]{1,9}", length):
            raise Refusal(411, "the Content-Length header is missing")
        if int(length) > MAX_BODY:
            raise Refusal(413, "the request is too large")
        try:
            body = json.loads(self.rfile.read(int(length)) or b"{}")
        except ValueError:
            raise Refusal(400, "the request is not valid JSON") from None
        if not isinstance(body, dict):
            raise Refusal(400, "send a JSON object")
        self.close_connection = self.headers.get("Connection", "").lower() == "close"
        return body

    def _target(self, name):
        if name not in view.names():
            raise Refusal(404, "no such target")
        return name

    def _issue_id(self, value):
        if not re.fullmatch(r"[0-9a-f]{6,64}", value):
            raise Refusal(404, "no such issue")
        return value

    # What they get

    def _targets(self):
        server = self.server
        return {
            "targets": view.targets(server.demo),
            "profiles": server.profiles(),
            "job": server.jobs.snapshot(),
            "demo": server.demo,
        }

    def _affected(self, target, query):
        if not query.strip() or len(query) > 200:
            raise Refusal(400, "Type a CVE number or a product name.")
        return affected.search(target, query.strip())

    def _act(self, target, issue_id, body):
        action = body.pop("action", None)
        fields = {
            "accept": ("until", "reason"),
            "reopen": (),
            "assign": ("owner",),
            "note": ("text",),
            "close": ("reason",),
        }.get(action)
        if fields is None:
            raise Refusal(400, "unknown action")
        given = {}
        for key in fields:
            value = body.get(key) or ""
            if not isinstance(value, str) or len(value) > 2000:
                raise Refusal(400, f"'{key}' must be a short text")
            given[key] = value
        register.act(target, issue_id, action, **given)
        scanner._give_back(model.STATE)
        self.server.events.send("state", {"target": target})
        # Answer with the same shape as in State, so that the page can swap it in.
        issues = view.build(target, self.server.demo)["issues"]
        return next(issue for issue in issues if issue["id"] == issue_id)

    def _domain(self, target, body):
        """A suggested domain is not ours, or is after all. This never touches a scope file."""
        domain, ours = body.get("domain"), body.get("ours")
        if not isinstance(domain, str) or len(domain) > 253 or not isinstance(ours, bool):
            raise Refusal(400, "send a domain and whether it is yours")
        family.decide(target, domain, ours)
        if domain in assets.load(target):  # both lists must tell the same story
            assets.mark(scope.load(target, kit.TARGETS), [domain], mine="" if ours else "no")
        return self._family(target)

    def _asset(self, target, body):
        """Tags, and whether assets are ours. This never touches a scope file and starts no scan."""
        hosts, tags, mine = body.get("hosts"), body.get("tags"), body.get("mine")
        for texts in (hosts, tags or []):
            if not isinstance(texts, list) or not all(isinstance(text, str) for text in texts):
                raise Refusal(400, "send lists of texts")
        if body.get("forget") is True:
            assets.forget(target, hosts)
        else:
            assets.mark(scope.load(target, kit.TARGETS), hosts, mine=mine, tags=tags)
        scanner._give_back(model.STATE)
        self.server.events.send("state", {"target": target})
        named = set(map(assets._host, hosts))
        return {a["host"]: a["mine"] for a in view.build(target, self.server.demo)["assets"] if a["host"] in named}

    def _owner(self, target, body):
        """Who closes what is found on a host, below a domain or on assets with a tag."""
        what, owner = body.get("what"), body.get("owner")
        if not isinstance(what, str) or not isinstance(owner, str) or max(len(what), len(owner)) > 300:
            raise Refusal(400, "send a host and an owner")
        owners.save(target, what, owner)
        return self._changed(target)["owners"]

    def _ticket(self, target, issue_id):
        """Open a ticket, or tell the one there is what happened since."""
        demo = self.server.demo
        issue = next((i for i in view.build(target, demo)["issues"] if i["id"] == issue_id), None)
        if not issue:
            raise Refusal(404, "no such issue")
        if issue["ticket"]:
            said = []
            if not tickets.update(target, [issue], demo, said.append):
                raise KitError(said[-1].removeprefix("Warning: "))
        else:
            tickets.open_ticket(target, issue, demo)
        return next(i["ticket"] for i in self._changed(target)["issues"] if i["id"] == issue_id)

    def _ask(self, target, body):
        """Send the answer line by line as JSON, while the model writes it. A closed page stops the model."""
        question, issue, earlier = body.get("question"), body.get("issue"), body.get("earlier") or []
        if not isinstance(question, str) or len(question) > analyst.LONGEST:
            raise Refusal(400, f"ask in at most {analyst.LONGEST} characters")
        if issue is not None and not isinstance(issue, str):
            raise Refusal(400, "no such issue")
        turns = earlier if isinstance(earlier, list) else [None]
        if len(turns) > 20 or not all(isinstance(t, list) and len(t) == 2 and all(isinstance(x, str) for x in t) for t in turns):
            raise Refusal(400, "send earlier questions with their answers")
        if not self.server.asking.acquire(blocking=False):
            raise Refusal(409, "The model is still busy with another question.")
        try:
            state = view.build(target, self.server.demo)
            about, pieces = analyst.ask(state, question, issue, turns, self.server.demo)
            self.close_connection = True
            self.send_response(200)
            self._send_headers({"Content-Type": "application/x-ndjson", "Connection": "close"})
            answer = ""
            with contextlib.closing(pieces):
                self._write(json.dumps(about).encode() + b"\n")
                try:
                    for piece in pieces:
                        answer += piece
                        self._write(json.dumps({"text": piece}).encode() + b"\n")
                    last = {"done": True, "doubts": analyst.doubts(state, question, answer)}
                except KitError as e:
                    last = {"error": str(e)}
                self._write(json.dumps(last).encode() + b"\n")
        finally:
            self.server.asking.release()

    def _changed(self, target):
        scanner._give_back(model.STATE)
        self.server.events.send("state", {"target": target})
        return view.build(target, self.server.demo)

    def _company(self, target, body):
        """What a person knows about their companies. This never touches a scope file."""
        action = body.pop("action", None)
        if not all(isinstance(value, str) for value in body.values()):
            raise Refusal(400, "send texts")
        if action == "enter":
            family.enter(target, [body], body.get("was", ""))
        elif action == "remove":
            family.remove(target, body.get("name", ""))
        elif action == "import":
            family.enter(target, family.read_list(body.get("list", "")))
        else:
            raise Refusal(400, "unknown action")
        return self._family(target)

    def _family(self, target):
        return self._changed(target)["family"]

    def _verify(self, target, issue_id, body):
        issue = next((i for i in view.build(target, self.server.demo)["issues"] if i["id"] == issue_id), None)
        if not issue:
            raise Refusal(404, "no such issue")
        confirmed = body.get("confirm") == target
        if issue["needs_confirm"] and not confirmed:
            raise Refusal(400, f"This check sends attack-like requests. Type '{target}' to confirm it.")
        return self.server.jobs.start("verify", target, issue["profile"], issue_id, confirmed)

    def _scan(self, target, body):
        path = next((p for p in kit.PRESETS.glob("*.yml") if p.stem == body.get("profile")), None)
        if not path:
            raise Refusal(400, "no such profile")
        profile = rate(path)  # now, because the file may have changed since the page was loaded
        confirmed = body.get("confirm") == target
        if (profile["invasive"] or profile["intensity"] == "full") and not confirmed:
            raise Refusal(400, f"This scan is loud. Type '{target}' to confirm it.")
        return self.server.jobs.start("scan", target, profile["name"], present=confirmed)

    def _pause(self, action, body):
        target = body.get("target")
        if target is not None:
            self._target(target)
        getattr(limits, action)(target)
        scanner._give_back(model.STATE)
        for name in [target] if target else view.names():
            self.server.events.send("state", {"target": name})
        # Resuming one target doesn't lift a stop of everything.
        return {"stopped": limits.stopped(target) if target else action == "stop"}

    def _export(self, target, file):
        kinds = {
            "issues.csv": (exports.issues_csv, "text/csv; charset=utf-8"),
            "assets.csv": (exports.assets_csv, "text/csv; charset=utf-8"),
            "evidence.csv": (exports.evidence_csv, "text/csv; charset=utf-8"),
            "issues.json": (exports.issues_json, "application/json"),
            "report.html": (report.html, "text/html; charset=utf-8"),
        }
        if file not in kinds:
            raise Refusal(404, "not found")
        write, kind = kinds[file]
        body = write(view.build(target, self.server.demo)).encode()
        shown = "inline" if file == "report.html" else "attachment"
        extra = {"Content-Disposition": f'{shown}; filename="{target}-{file}"'}
        self._send(200, body, kind, extra, REPORT_CSP if file == "report.html" else CSP)

    def _shot(self, target, scan, file):
        """Pictures only. HTML or SVG from a scan would be someone else's code on this page."""
        match = model.SCAN_DIR.fullmatch(scan)
        kind = PICTURES.get(Path(file).suffix.lower())
        if not match or match["target"] != target or not kind:
            raise Refusal(404, "not found")
        self._send(200, _read(model.SCANS / scan, file), kind)

    def _static(self, file):
        path = Path(file)
        if path.suffix not in STATIC:
            raise Refusal(404, "not found")
        kind = "font/woff2" if path.suffix == ".woff2" else mimetypes.guess_type(path.name)[0]
        if path.suffix in (".html", ".css", ".js"):
            kind = {".js": "text/javascript"}.get(path.suffix, kind) + "; charset=utf-8"
        self._send(200, _read(UI, file), kind, {"Cache-Control": "no-cache"})

    def _stream(self):
        inbox = self.server.events.join()
        self.close_connection = True
        try:
            self.send_response(200)
            self._send_headers({"Content-Type": "text/event-stream", "Connection": "close"})
            job = self.server.jobs.snapshot()
            self._event("job", job) if job else self._write(b": hello\n\n")
            while True:
                try:
                    item = inbox.get(timeout=HEARTBEAT)
                except queue.Empty:
                    self._write(b": still here\n\n")
                    continue
                if item is None:
                    return
                self._event(*item)
        finally:
            self.server.events.leave(inbox)

    def _event(self, name, data):
        self._write(f"event: {name}\ndata: {json.dumps(data)}\n\n".encode())

    def _write(self, data):
        self.wfile.write(data)
        self.wfile.flush()

    # Replies

    def _json(self, data, status=200):
        self._send(status, json.dumps(data).encode(), "application/json")

    def _send(self, status, body, kind, extra=None, csp=CSP):
        self.send_response(status)
        closing = {"Connection": "close"} if self.close_connection else {}
        self._send_headers({"Content-Type": kind, "Content-Length": str(len(body)), **closing, **(extra or {})}, csp)
        self.wfile.write(body)

    def _send_headers(self, headers, csp=CSP):
        every = {"Cache-Control": "no-store", "Content-Security-Policy": csp, **HEADERS, **headers}
        for name, value in every.items():
            self.send_header(name, value)
        self.end_headers()


def _same(given, secret):
    return hmac.compare_digest(given.encode(), secret.encode())


def _read(folder, file):
    """The file's bytes, if it really is inside the folder. Links that lead out are refused."""
    try:
        root = folder.resolve(strict=True)
        path = (root / file).resolve(strict=True)
        if path.is_relative_to(root) and path.is_file():
            return path.read_bytes()
    except (OSError, ValueError):  # missing, or a name such as "a\0b"
        pass
    raise Refusal(404, "not found")


def serve(host="127.0.0.1", port=PORT, demo=False, public_port=None):
    """Run until Ctrl+C. `public_port` is the port outside the container."""
    folder = Path(tempfile.mkdtemp(prefix="recon-demo-")) if demo else None
    try:
        if folder:
            from . import demo as example

            example.create(folder)
            kit.TARGETS, model.SCANS, model.STATE = folder / "targets", folder / "scans", folder / "state"
        try:
            server = Server((host, port), demo, public_port)
        except OSError as e:
            raise KitError(f"can't use port {port} ({e.strerror}). Set RECON_UI_PORT to another one.") from None
        with server:
            server.profiles()  # now, so that BBOT's messages come before the link
            server.refresh_lists()
            print(f"\n  Open {server.link}\n")
            print("  Demo data. Nothing is scanned." if demo else "  Only this computer can reach it.", end="")
            print(" Press Ctrl+C to quit.", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                server.jobs.close()
                print("\nStopped.")
    finally:
        if folder:
            shutil.rmtree(folder, ignore_errors=True)
    return 0


def address():
    """(host, port, public_port). In the container only bbot.sh's port mapping can reach the server."""
    public = os.environ.get("RECON_UI_PORT") or str(PORT)
    if not public.isdecimal() or not 0 < int(public) < 65536:
        raise KitError("RECON_UI_PORT must be a port number, such as 8808")
    if os.environ.get("RECON_ENGINE") == "docker":
        return "0.0.0.0", PORT, int(public)
    return "127.0.0.1", int(public), int(public)
