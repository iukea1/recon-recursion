"""Start BBOT, watch it, and turn what it wrote into a scan the other modules can use.

`run` is a normal scan. `verify` scans only the place of one issue again, to prove a fix.
Both pass the gate first, and both end BBOT at once when the permission ends: the emergency
stop is pulled, the allowed hours are over, or the scope file expires.
"""

import asyncio
import dataclasses
import datetime as dt
import functools
import json
import os
import queue
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import PRESETS, KitError, cloud, diff, gate, health, model, ranges, rules, scope

LOOK_EVERY = 0.5  # seconds between looks at the stop flags and the clock
KNOCK_SECONDS = 6
GRACE = 15  # seconds BBOT gets to clean up after SIGINT, before SIGKILL
CONTROL = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|[\x00-\x08\x0b-\x1f\x7f]")
BBOT = Path(sys.executable).with_name("bbot")  # the one that belongs to the library the gate asks
MESSAGE = re.compile(r"\[[A-Z]{4}\] ")  # BBOT's own messages; events look like "[FINDING]  ..."
MAX_FOLDERS = 8  # of one address, that a recheck visits


def run(target, profile, *, alerts=False, feed=False, server=False, extra=(), present=False, emit=print, dry_run=False):
    """Scan a target. `present` means that a person confirmed this very scan; only callers that asked may set it."""
    from . import alerts as slack
    from . import assets, feeds, intel, register, view, visual

    allowed = scope.load(target)
    own_rules = rules.load()  # a mistake in them should show now, not after hours of scanning
    name = _name(allowed, profile)
    addons = ["reports", *(["server"] if server else [])]
    known_assets = assets.seeds(view.build(target)["assets"])
    preset = allowed.as_preset()
    if set(known_assets) - {t.lower() for t in allowed.targets}:
        preset["seeds"] = list(dict.fromkeys([*allowed.targets, *known_assets]))
    with tempfile.TemporaryDirectory() as tmp:
        args = [*_arguments(tmp, profile, addons, preset, name), *extra]
        baked = gate.resolve(args)
        modules = gate.authorize(allowed, baked, name, present is True, known=known_assets)
        _require_destinations(alerts, server, baked.config.get("modules", {}))
        feed_to = feeds.destinations(baked.config.get("modules", {})) if feed else {}
        emit(f"Target:     {', '.join(allowed.targets)}")
        emit(f"Excluded:   {', '.join(allowed.blacklist) or 'nothing'}")
        emit(f"Authorized: {allowed.granted_by}, until {allowed.expires} {allowed.reference}".rstrip())
        if allowed.limits:
            emit(f"Limits:     {allowed.limits.summary}")
        emit(f"Profile:    {profile} ({len(modules)} modules, {gate.intensity(modules)} intensity)")
        if "seeds" in preset:
            emit(f"Starts at:  your targets and {len(known_assets)} known assets")
        if dry_run:
            emit("Dry run: allowed, nothing was scanned.")
            return {"name": name, "dir": model.SCANS / name, "changes": None, "health": None}
        known = register.sync(target)["issues"].values()  # before the new folder exists, as it is not complete yet
        listed = {t.lower() for t in allowed.targets}
        origins = assets.origins(target, [host for host in known_assets if host not in listed])
        _bbot(allowed, args, name, emit)

    scan_dir = model.SCANS / name
    if origins:
        _write(scan_dir / assets.ORIGINS, json.dumps(origins))
    active = gate.intensity(modules) != "passive" and allowed.kind != "supplier"
    emit("Scan finished. Running the kit's own checks.")
    _add_checks(allowed, scan_dir, _ran(baked), active, known, own_rules)
    changes = _changes(target, profile, emit)
    _give_back(scan_dir)

    found = register.sync(target)
    intel.keep_fresh(emit)
    if cloud.load(target):
        ranges.keep_fresh(emit)
    visual.compare(target)  # reading screenshots is slow, and the result is kept for the page
    if alerts:
        slack.send(found, name, baked.config["modules"]["slack"]["webhook_url"], emit)
    if feed_to:
        feeds.send(view.build(target), feed_to, emit)
    _give_back(model.STATE)
    return {"name": name, "dir": scan_dir, "changes": changes, "health": health.report(scan_dir)}


def _name(allowed, profile, prefix=""):
    if Path(profile).name != profile or not (PRESETS / f"{profile}.yml").is_file():
        available = ", ".join(sorted(p.stem for p in PRESETS.glob("*.yml")))
        raise KitError(f"no profile '{profile}'. Available: {available}")
    start = dt.datetime.now(dt.timezone.utc)
    while (model.SCANS / (name := f"{allowed.name}.{prefix}{profile}.{start:%Y%m%d-%H%M%S}")).exists():
        start += dt.timedelta(seconds=1)  # two scans in one folder would mix their results
    return name


def _arguments(tmp, profile, addons, scope_preset, name):
    path = Path(tmp) / "scope.yml"
    path.write_text(yaml.safe_dump(scope_preset))
    presets = [PRESETS / f"{profile}.yml", *(PRESETS / f"addons/{a}.yml" for a in addons)]
    # The scope preset goes last so that no other preset can override it.
    args = ["-p", *map(str, presets), str(path), "-n", name, "-o", str(model.SCANS)]
    if os.environ.get("RECON_ENGINE") == "docker":
        # Everything is in the image already. BBOT's install cache is keyed on the
        # hostname, which Docker randomizes, so without this it reinstalls every time.
        args.append("--no-deps")
    return args


def _require_destinations(alerts, server, options):
    """BBOT would only notice these gaps after starting, and still exit with 0."""
    from .alerts import usable

    url = options.get("slack", {}).get("webhook_url")
    if alerts and not url:
        raise KitError("--alerts needs modules.slack.webhook_url in custom_bbot/.config/secrets.yml")
    if alerts and not usable(url):
        raise KitError("modules.slack.webhook_url in custom_bbot/.config/secrets.yml must start with https://")
    if server and not options.get("webhook", {}).get("headers"):
        where = "custom_bbot/.config/secrets.yml (see server/compose.yml)"
        raise KitError(f"--server needs modules.webhook.headers in {where}")


def _give_back(path):
    """Hand files written as root in the container to the user who started it."""
    owner = os.environ.get("RECON_OWNER")
    if owner and path.exists():
        subprocess.run(["chown", "-R", owner, str(path)], check=False)


def _write(path, text):
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, path)


def _ran(baked):
    return set(baked.scan_modules) | set(baked.internal_modules)


# Running BBOT


def _bbot(allowed, args, name, emit):
    """Run BBOT to the end. Raises KitError if it does not finish, and makes sure nobody counts that scan."""
    messages = []
    scan_dir = model.SCANS / name
    code = why = None
    try:
        code, why = _watch(allowed, args, messages, emit)
    finally:
        if scan_dir.is_dir():
            _write(scan_dir / health.CONSOLE, "".join(f"{line}\n" for line in messages))
            if code != 0 or why:
                _discard(scan_dir)
        _give_back(scan_dir)
    if why:
        raise KitError(f"scan {name} was ended early: {why}")
    if code or not (scan_dir / "output.json").is_file() or not diff.load(scan_dir).finished:
        last = next((m for m in reversed(messages) if m.startswith(("[ERRR]", "[CRIT]"))), "")
        text = f"scan {name} did not finish (BBOT exit code {code}); it will not be used for comparisons."
        raise KitError(f"{text} {last[7:200]}".strip())


def _watch(allowed, args, messages, emit):
    """(exit code, why the kit ended it or None). Whatever happens, no BBOT process is left behind."""
    gate.in_force(allowed)  # time has passed since the gate: a person may have been reading
    # The gate used BBOT inside this process, which leaves these markers. With them, a new
    # BBOT believes that logging is set up already, and writes empty log files.
    env = {k: v for k, v in os.environ.items() if not k.startswith("_BBOT_")} | {"NO_COLOR": "1"}
    process = subprocess.Popen(
        [str(BBOT), *args],
        # BBOT's own "press enter" prompt can stay invisible, which looks like a hang, so the
        # caller asks instead. --yes would also skip it, but it trusts custom modules too.
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
        encoding="utf-8",
        errors="replace",
        start_new_session=True,  # Ctrl+C reaches only the kit, which then ends BBOT in order
    )
    lines = queue.Queue()
    reader = threading.Thread(target=lambda: [lines.put(line) for line in process.stdout], daemon=True)
    reader.start()

    def handle(line):
        line = _clean(line)
        if MESSAGE.match(line):
            messages.append(line)
        emit(line)

    why, look, deadline = None, 0, None
    try:
        while process.poll() is None:
            now = time.monotonic()
            if why is None and now >= look:
                look = now + LOOK_EVERY
                why = _reason_to_stop(allowed)
                if why:
                    emit(f"Ending the scan: {why}")
                    process.send_signal(signal.SIGINT)
                    deadline = now + GRACE
            if deadline and now >= deadline:
                break
            try:
                handle(lines.get(timeout=0.1))
            except queue.Empty:
                pass
    except BaseException:
        process.send_signal(signal.SIGINT)
        try:
            process.wait(GRACE)
        except subprocess.TimeoutExpired:
            pass
        raise
    finally:
        # Tools that BBOT started, such as nuclei, must not outlive it.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        process.wait()
        reader.join(2)
    while not lines.empty():
        handle(lines.get())
    return process.returncode, why


def _clean(line):
    """One line of BBOT's output without colors, control characters and secrets."""
    fields = CONTROL.sub("", line.rstrip()).split("\t")  # an event's text ends at a tab, not at the end of the line
    return "\t".join(field if model.mask(field) == field.strip() else model.mask(field) for field in fields)


def _reason_to_stop(allowed):
    try:
        gate.in_force(allowed)
    except KitError as e:
        return str(e)
    return None


def _discard(scan_dir):
    """Mark an interrupted scan as such, in the way BBOT does. Everyone reads the last status."""
    path = scan_dir / "output.json"
    if path.is_file() and diff.load(scan_dir).finished:
        with path.open("a", encoding="utf-8") as out:
            out.write(json.dumps({"type": "SCAN", "data_json": {"status": "ABORTED"}}) + "\n")


# After a scan


def _add_checks(allowed, scan_dir, modules, active, known, own_rules):
    from . import checks

    may_continue = functools.partial(_reason_to_stop, allowed)
    snap = model.load(scan_dir)
    found = checks.run(allowed, snap, active, known=known, may_continue=may_continue)
    kit = {"modules": sorted(modules | set(found["ran"]) | set(own_rules)), "failed": found["failed"]}
    kit["findings"] = found["findings"] + rules.findings(own_rules, snap)
    kit["silent"] = found.get("silent", [])
    kit["certificates"] = found.get("certificates", [])
    kit["rules"] = rules.marks(own_rules)
    _write(scan_dir / model.EXTRA, json.dumps(kit, indent=1))


def _changes(target, profile, emit):
    try:
        (old, before), (new, after) = diff.latest_pair(model.SCANS, target, profile)
    except KitError as e:
        emit(f"Changes: {e}")
        return None
    changes = diff.compare(before, after)
    _write(new / "changes.md", diff.to_markdown(changes, old.name, new.name))
    for line in diff.to_text(changes, old.name, new.name).splitlines():
        emit(line)
    return changes


# Proof of a fix


def verify(target, issue_id, *, present=False, emit=print):
    """Look at the place of one issue again and record the answer. Returns the updated issue."""
    from . import checks, register

    allowed = scope.load(target)
    issue = register.sync(target)["issues"].get(issue_id)
    if not issue:
        raise KitError(f"'{target}' has no issue '{issue_id}'. Use issues {target} --all to list them.")
    if issue["module"] in checks.CHECKS:
        answer = _verify_check(allowed, issue, emit)
    elif "rule" in issue and not issue["url"]:
        answer = _verify_port(allowed, issue, emit)
    else:
        answer = _verify_scan(allowed, issue, present is True, emit)
    emit(f"Result: {answer[0]}. {answer[1]}")
    issue = register.record_check(target, issue_id, *answer)
    _give_back(model.STATE)
    return issue


def _verify_check(allowed, issue, emit):
    """Issues found by the kit itself: (result, detail, scan)."""
    from . import checks

    host, port, check = issue["host"], issue["port"], issue["module"]
    active = check == "certificate"
    gate.may_recheck(allowed, host, active=active)
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    snap = model.Snapshot("", allowed.name, "", now, model.SCANS, finished=True)
    if active:
        addresses = _addresses(host)
        gate.may_recheck(allowed, host, active=True, addresses=addresses)
        snap.hosts = {host: {"host": host, "ips": addresses}}
        place = f"https://{_bracketed(host)}:{port or 443}"
        snap.sites = {place: {"url": place, "host": host, "port": port or 443}}
    emit(_clean(f"Checking again: {issue['name']} ({issue['place']})"))
    only_this = dataclasses.replace(allowed, targets=[host])
    may_continue = functools.partial(_reason_to_stop, allowed)
    found = checks.run(only_this, snap, active, known=[issue], may_continue=may_continue)
    if any(_same(issue, f) for f in found["findings"]):
        return "still-there", "The check found it again.", ""
    problem = found["failed"].get(check)
    if problem:
        return "unreachable" if "no answer" in problem else "inconclusive", f"The check said: {problem}.", ""
    if check not in found["ran"]:
        return "inconclusive", f"The {check} check did not run.", ""
    if active and found.get("silent"):  # there is only one place
        return "unreachable", f"No certificate could be read at {found['silent'][0]}.", ""
    return "gone", "The check ran again and found nothing.", ""


def _verify_port(allowed, issue, emit):
    """A rule about an open port: (result, detail, scan). One connection per address says it all."""
    host, port = issue["host"], issue["port"]
    gate.may_recheck(allowed, host, active=True)
    addresses = _addresses(host)
    gate.may_recheck(allowed, host, active=True, addresses=addresses)
    emit(_clean(f"Checking again: {issue['name']} ({issue['place']})"))

    async def knock(address):
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(address, port), KNOCK_SECONDS)
        except ConnectionRefusedError:
            return "closed"
        except (OSError, asyncio.TimeoutError):
            return "silent"
        writer.close()
        return "open"

    async def everywhere():
        return set(await asyncio.gather(*map(knock, addresses)))

    answers = asyncio.run(everywhere())
    if "open" in answers:
        return "still-there", f"Port {port} still accepts connections.", ""
    if answers == {"closed"}:
        return "gone", f"The server answered that port {port} is closed.", ""
    text = "A firewall may block it now, or the server is down. If you blocked it, close the issue."
    return "unreachable", f"Port {port} did not answer. {text}", ""


def _addresses(host):
    """Where the name points right now. An address from an old scan may belong to someone else by now."""
    from . import checks

    if ":" in host or host.replace(".", "").isdigit():
        return [host]

    async def ask():
        lookup = checks._resolver()
        return await asyncio.gather(lookup(host, "A"), lookup(host, "AAAA"))

    try:
        found = sorted({address for answer in asyncio.run(ask()) for address in answer})
    except checks.NoAnswer:
        raise KitError(f"no DNS answer for {host}. Try again later.") from None
    if not found:
        raise KitError(f"{host} no longer resolves to an address. If it was shut down on purpose, close the issue.")
    return found


def _verify_scan(allowed, issue, present, emit):
    """Issues found by BBOT: (result, detail, scan)."""
    host, seeds = _place(issue)
    gate.may_recheck(allowed, host)
    own_rules = {}
    profile, finder = issue["profile"], issue["module"]
    if "rule" in issue:  # judged by the kit, from what BBOT sees on the website
        own_rules, finder = {finder: rules.load().get(finder)}, "http"
        if not own_rules[issue["module"]] or own_rules[issue["module"]]["mark"] != issue["rule"]:
            raise KitError("the rule behind this issue has changed. Run a normal scan instead.")
    name = _name(allowed, profile, model.VERIFY)
    original = gate.resolve(["-p", str(PRESETS / f"{profile}.yml")])
    if finder not in _ran(original):
        raise KitError(
            f"the profile '{profile}' no longer uses {finder}, which found this issue. Run a normal scan instead."
        )
    if own_rules and (lost := set(issue["needs"]) - _ran(original)):
        raise KitError(f"the profile '{profile}' no longer uses {', '.join(sorted(lost))}. Run a normal scan instead.")
    trail = {step.get("module") for step in issue["path"]}
    preset = dataclasses.replace(allowed, targets=[host], strict=True).as_preset() | {
        "seeds": seeds,
        "exclude_modules": [
            m for m, flags in gate.module_flags(original).items() if not _needed(m, flags, finder, trail)
        ],
    }
    if issue["port"] and not issue["url"] and "http" in original.scan_modules:
        preset["modules"] = ["fingerprintx"]  # tells a service that is up and fixed from one that is down
    with tempfile.TemporaryDirectory() as tmp:
        args = _arguments(tmp, profile, [], preset, name)
        baked = gate.resolve(args)
        modules = gate.authorize_recheck(allowed, host, seeds, baked, name, present)
        emit(_clean(f"Checking again: {issue['name']} ({issue['place']})"))
        emit(f"Only {host}, with {len(modules)} modules of '{profile}' ({gate.intensity(modules)} intensity)")
        try:
            _bbot(allowed, args, name, emit)
        except KitError as e:
            return "inconclusive", str(e), name
    found = rules.findings(own_rules, model.load(model.SCANS / name))
    kit = {"modules": sorted(_ran(baked) | set(own_rules)), "findings": found, "failed": {}}
    _write(model.SCANS / name / model.EXTRA, json.dumps(kit))
    _give_back(model.SCANS / name)
    return *_conclude(issue, host, model.SCANS / name, _ran(baked), trail), name


def _place(issue):
    """(host, where to start) for a recheck. All of it came from a scan, so the gate judges it again."""
    host, port = str(issue["host"]).lower(), issue["port"]
    try:
        parts = urlsplit(issue["url"])
        if parts.scheme in ("http", "https") and parts.hostname:
            # Without user names or odd characters, so that BBOT can't read another host in it.
            if re.search(r"[\s\\\x00-\x1f]", issue["url"]):
                raise ValueError
            host = parts.hostname
            usual = {"http": 80, "https": 443}[parts.scheme]
            port = "" if parts.port in (None, usual) else f":{parts.port}"
            root = f"{parts.scheme}://{_bracketed(host)}{port}"
            path = re.sub("/+", "/", parts.path or "/")
            folders = path.split("/")[1:-1][:MAX_FOLDERS]
            paths = ["/" + "".join(f"{f}/" for f in folders[:n]) for n in range(len(folders) + 1)]
            page = path + (f"?{parts.query}" if parts.query else "")
            return host, [root + path for path in dict.fromkeys([*paths, page])]
    except ValueError:
        raise KitError(
            "the address of this issue is damaged, so it can't be checked again. Run a normal scan."
        ) from None
    return host, [f"{_bracketed(host)}:{port}" if port else host]


def _bracketed(host):
    return f"[{host}]" if ":" in host else host


def _needed(module, flags, finder, trail):
    """Leave out what only searches for more hosts, and loud modules that had no part in finding the issue."""
    if module == finder:
        return True
    if flags & {"subdomain-enum", "portscan"} and "web" not in flags:
        return False
    return module in trail or not flags & {"loud", "invasive"}


def _same(issue, finding):
    """Same problem, same place. Other text still counts: a page can leak a new secret instead of the old one."""
    return finding["id"] == issue["id"] or all(
        str(finding[key]).lower() == str(issue[key]).lower() for key in ("module", "name", "place")
    )


def _conclude(issue, host, scan_dir, ran, trail):
    """(result, detail). Only "gone" claims something, so everything that could fake it comes first."""
    from . import register

    snap = model.load(scan_dir)
    if any(_same(issue, f) for f in snap.findings):
        return "still-there", f"{issue['module']} found it again."
    state = health.report(scan_dir)
    problems = {**health.errors(scan_dir), **state["skipped"], **state["failed"]}
    for module in [issue["module"], "http", *sorted(trail & ran), ""]:
        if module in problems and (module in ran or not module):
            return "inconclusive", f"{module or 'BBOT'} did not work properly: {problems[module]}"
    if issue["url"] and "http" not in ran:
        return "inconclusive", "This profile does not visit websites, so it can't show that the page changed."
    answers = _answers(issue, host, scan_dir)
    if issue["url"] and not any(urlsplit(url).path == "/" for _, url in answers):
        answers = []  # the front page is always asked, and answers unless a firewall steps in
    if not answers:
        return "unreachable", f"{issue['place']} did not answer. If it was shut down on purpose, close the issue."
    for status, url in answers:
        if register.turned_away(status, url):
            text = "which hides the problem but may not fix it. If you know it is fixed, close the issue."
            return "inconclusive", f"The site answered with status {status}, {text}"
    return "gone", f"{issue['place']} was checked again and the problem was not there."


def _answers(issue, host, scan_dir):
    """Signs that the place itself answered: [(HTTP status or 0, url or "")].

    A port that BBOT only heard about from us is no sign, so OPEN_TCP_PORT does not count.
    """
    found = []
    with (scan_dir / "output.json").open(encoding="utf-8", errors="replace") as lines:
        for event in map(json.loads, filter(str.strip, lines)):
            kind, port = event.get("type"), event.get("port")
            if str(event.get("host") or "").lower() != host:
                continue
            status = next((int(t[7:]) for t in event.get("tags") or [] if re.fullmatch(r"status-\d+", t)), 0)
            url = event["data_json"]["url"] if kind == "URL" else ""
            if issue["url"]:
                answered = url and model.origin(url) == model.origin(issue["url"])
            elif issue["port"]:
                answered = kind in ("URL", "PROTOCOL") and port == issue["port"]
            else:
                answered = kind in ("URL", "PROTOCOL") or (kind == "DNS_NAME" and event.get("resolved_hosts"))
            if answered:
                found.append((status, url))
    return found
