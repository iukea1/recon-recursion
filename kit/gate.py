"""Decide whether a scan may start.

The gate resolves the exact argument list that BBOT will receive, using BBOT's
own parser, and compares the outcome with the scope file. Checking the outcome
rather than the arguments means that every route to a wider scan (extra -t,
seeds, a preset with its own targets, -c overrides) hits the same check.

A recheck of one issue is narrower than its scope file, so it has its own way in,
`authorize_recheck`. The rule for normal scans stays: exactly the targets in the file.
"""

import datetime as dt
import ipaddress
import sys
import threading

from . import KitError, limits
from .scope import HOST, INTENSITIES

_parser = threading.Lock()  # BBOT's parser reads sys.argv, which all threads of the web UI share


def intensity(flags_by_module):
    """Classify a set of modules, given {module: flags}."""
    flags = set().union(*flags_by_module.values()) if flags_by_module else set()
    if flags & {"loud", "invasive"}:
        return "full"
    return "standard" if "active" in flags else "passive"


def with_flag(flags_by_module, flag):
    return sorted(m for m, flags in flags_by_module.items() if flag in flags)


def resolve(bbot_args):
    """Resolve BBOT arguments to a baked preset, exactly as BBOT's CLI does."""
    from bbot.errors import BBOTError
    from bbot.scanner import Preset

    with _parser:
        saved = sys.argv
        sys.argv = ["bbot", *bbot_args]
        try:
            _forget_files()
            preset = Preset()
            preset.parse_args()
            preset.validate()
            return preset.bake()
        except BBOTError as e:
            raise KitError(f"BBOT rejected the configuration: {e}") from None
        finally:
            sys.argv = saved


def _forget_files():
    """BBOT reads each preset and config file once per process. The web UI runs for days, and
    must not judge an old version of a file while the scan itself reads the new one."""
    from bbot.core import CORE
    from bbot.scanner.preset import preset

    preset._preset_cache.clear()
    CORE.custom_config = CORE.files_config.get_custom_config()


def module_flags(baked):
    return {m: set(baked.preloaded_module(m).get("flags", [])) for m in baked.scan_modules}


def _normal(entries):
    return {str(e).lower() for e in entries}


def in_force(scope, now=None):
    """Raise KitError unless the permission holds at this moment. Also asked while a scan runs."""
    now = now or dt.datetime.now(dt.timezone.utc)
    if scope.expired(now.astimezone(dt.timezone.utc).date()):
        raise KitError(f"authorization for '{scope.name}' expired on {scope.expires}. Renew it before scanning.")
    if limits.stopped(scope.name):
        raise KitError(f"scans of '{scope.name}' are stopped. Use resume when it is safe to continue.")
    if scope.limits and not scope.limits.is_open(now):
        opens = scope.limits.next_change(now)
        raise KitError(
            f"'{scope.name}' may only be scanned {scope.limits.summary}. Try again after {opens:%Y-%m-%d %H:%M} UTC."
        )


def authorize(scope, baked, scan_name, interactive, now=None, known=()):
    """Raise KitError unless `baked` stays inside `scope`. Returns {module: flags}.

    `known`: hosts that are confirmed as ours. The scan may start at them too, if the scope file covers them.
    """
    in_force(scope, now)
    if _normal(baked.target.target.inputs) != _normal(scope.targets):
        raise KitError("the scan's targets differ from the scope file. Edit the scope file instead of passing targets.")
    extra = _normal(baked.target.seeds.inputs) - _normal(scope.targets)
    if extra - _normal(known):
        raise KitError("the scan has seeds that are neither in the scope file nor confirmed assets")
    _inside(scope, extra)
    if _normal(scope.targets) - _normal(baked.target.seeds.inputs):
        raise KitError("the scan doesn't start at every target in the scope file")
    return _within(scope, baked, scan_name, interactive)


def _inside(scope, hosts):
    """Raise KitError unless the scope file covers every one of these hosts."""
    from bbot.scanner.target import BBOTTarget

    allowed = BBOTTarget(target=scope.targets, blacklist=scope.blacklist, strict_scope=scope.strict)
    for host in sorted(hosts):
        if not _is_host(host) or not allowed.in_scope(host):
            raise KitError(f"the scan would start at {host}, which is outside the scope file")


def may_recheck(scope, host, now=None, active=False, addresses=()):
    """Raise KitError unless one host may be contacted again to see if an issue is gone.

    `active` is for checks that connect without BBOT, and `addresses` are the ones they will use.
    """
    from bbot.scanner.target import BBOTTarget

    if scope.kind == "supplier":
        raise KitError(
            f"'{scope.name}' is a supplier. Its systems may only be watched, so ask them to confirm the fix."
        )
    in_force(scope, now)
    if active and scope.max_intensity == "passive":
        raise KitError(f"'{scope.name}' only allows passive scans, and this check has to connect to {host}")
    if not _is_host(host):
        raise KitError("this issue has no single host that could be checked again")
    # The same class that keeps BBOT in scope, so both agree on subdomains, networks and patterns.
    allowed = BBOTTarget(target=scope.targets, blacklist=scope.blacklist, strict_scope=scope.strict)
    if allowed.blacklisted(host):
        raise KitError(f"{host} is on the blacklist of '{scope.name}', so it can't be checked again")
    for address in addresses:
        if allowed.blacklisted(address):
            raise KitError(f"{host} now points to {address}, which is on the blacklist of '{scope.name}'")
    if not allowed.in_target(host):
        raise KitError(f"{host} is outside the scope file of '{scope.name}', so it can't be checked again")


def authorize_recheck(scope, host, seeds, baked, scan_name, interactive, now=None):
    """Like `authorize`, for a scan of a single host inside the scope that starts at `seeds`."""
    may_recheck(scope, host, now)
    if _normal(baked.target.target.inputs) != {host.lower()}:
        raise KitError(f"the recheck has other targets than {host}")
    entries = baked.target.seeds.event_seeds
    if {str(e.host).lower() for e in entries} != {host.lower()} or {(e.type, e.data) for e in entries} != _parsed(
        seeds
    ):
        raise KitError(f"the recheck has seeds outside {host}")
    if not baked.config.get("scope", {}).get("strict"):
        raise KitError("a recheck must keep strict scope on")
    return _within(scope, baked, scan_name, interactive)


def _parsed(seeds):
    """Seeds the way BBOT writes them, for example without ":443" after https."""
    from bbot.core.event.helpers import EventSeed
    from bbot.errors import ValidationError

    try:
        return {(e.type, e.data) for e in map(EventSeed, seeds)}
    except ValidationError:
        raise KitError(
            "the address of this issue is damaged, so it can't be checked again. Run a normal scan."
        ) from None


def _is_host(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return bool(HOST.fullmatch(str(text)))


def _within(scope, baked, scan_name, interactive):
    """The rules that every scan must meet, whatever it targets."""
    if _normal(scope.blacklist) - _normal(baked.target.blacklist.inputs):
        raise KitError("the scan drops blacklist entries from the scope file")

    config = baked.config.get("scope", {})
    if config.get("search_distance", 0) != 0:
        raise KitError("scope.search_distance must stay 0: anything higher scans beyond the authorized targets")
    if scope.strict and not config.get("strict"):
        raise KitError("the scope file sets strict_scope, but the scan turns it off")
    if baked.scan_name != scan_name:
        raise KitError("the scan name is set by the kit, because comparisons rely on it")

    modules = module_flags(baked)
    if not modules:
        raise KitError("no scan modules are enabled")
    needed = intensity(modules)
    if scope.kind == "supplier" and needed != "passive":
        raise KitError(f"'{scope.name}' is a supplier, so only passive scans are allowed, not '{needed}'")
    if INTENSITIES.index(needed) > INTENSITIES.index(scope.max_intensity):
        noisy = with_flag(modules, "loud") or with_flag(modules, "active")
        raise KitError(
            f"this scan is '{needed}' intensity but '{scope.name}' only allows '{scope.max_intensity}'"
            f" (because of: {', '.join(noisy)})"
        )
    invasive = with_flag(modules, "invasive")
    if invasive and not interactive:
        raise KitError(
            f"invasive modules ({', '.join(invasive)}) need a person at the terminal; they never run unattended"
        )
    if scope.limits:
        scope.limits.check(baked)
    return modules
