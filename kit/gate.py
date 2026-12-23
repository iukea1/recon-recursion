"""Decide whether a scan may start.

The gate resolves the exact argument list that BBOT will receive, using BBOT's
own parser, and compares the outcome with the scope file. Checking the outcome
rather than the arguments means that every route to a wider scan (extra -t,
seeds, a preset with its own targets, -c overrides) hits the same check.
"""

import sys

from . import KitError
from .scope import INTENSITIES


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

    saved = sys.argv
    sys.argv = ["bbot", *bbot_args]
    try:
        preset = Preset()
        preset.parse_args()
        preset.validate()
        return preset.bake()
    except BBOTError as e:
        raise KitError(f"BBOT rejected the configuration: {e}") from None
    finally:
        sys.argv = saved


def module_flags(baked):
    return {m: set(baked.preloaded_module(m).get("flags", [])) for m in baked.scan_modules}


def _normal(entries):
    return {str(e).lower() for e in entries}


def authorize(scope, baked, scan_name, interactive, today=None):
    """Raise KitError unless `baked` stays inside `scope`. Returns {module: flags}."""
    if scope.expired(today):
        raise KitError(f"authorization for '{scope.name}' expired on {scope.expires}. Renew it before scanning.")

    if _normal(baked.target.target.inputs) != _normal(scope.targets):
        raise KitError("the scan's targets differ from the scope file. Edit the scope file instead of passing targets.")
    if _normal(baked.target.seeds.inputs) - _normal(scope.targets):
        raise KitError("the scan has seeds that are not in the scope file")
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
    if INTENSITIES.index(needed) > INTENSITIES.index(scope.max_intensity):
        noisy = with_flag(modules, "loud") or with_flag(modules, "active")
        raise KitError(
            f"this scan is '{needed}' intensity but '{scope.name}' only allows '{scope.max_intensity}'"
            f" (because of: {', '.join(noisy)})"
        )
    invasive = with_flag(modules, "invasive")
    if invasive and not interactive:
        raise KitError(f"invasive modules ({', '.join(invasive)}) need a person at the terminal; they never run unattended")
    return modules
