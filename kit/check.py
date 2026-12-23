"""Validate every preset and scope file. Resolves configuration only; never scans."""

from . import PRESETS, RULES, TARGETS, KitError, scope
from . import rules as own
from .gate import intensity, module_flags, resolve, with_flag


def presets():
    """[(name, ok, message)] for each profile and add-on."""
    rows = []
    for path in sorted(PRESETS.glob("*.yml")) + sorted((PRESETS / "addons").glob("*.yml")):
        name = str(path.relative_to(PRESETS).with_suffix(""))
        try:
            baked = resolve(["-p", str(path)])
        except KitError as e:
            rows.append((name, False, str(e)))
            continue
        if path.parent != PRESETS:
            rows.append((name, True, "add-on"))
            continue
        flags = module_flags(baked)
        level = intensity(flags)
        # The three intensity profiles promise a level by name. An upstream flag
        # change must fail here instead of quietly making a profile louder.
        ok = path.stem not in scope.INTENSITIES or path.stem == level
        message = (
            f"{len(flags)} modules, {level} intensity"
            f" ({len(with_flag(flags, 'active'))} active, {len(with_flag(flags, 'loud'))} loud,"
            f" {len(with_flag(flags, 'invasive'))} invasive)"
        )
        rows.append((name, ok, message if ok else f"should be {path.stem} but is {level}: {message}"))
    return rows


def targets():
    """[(name, ok, message)] for each scope file. Expiry is reported, not failed."""
    rows = []
    for path in sorted(TARGETS.glob("*.yml")):
        try:
            loaded = scope.load(path.stem)
        except KitError as e:
            rows.append((path.stem, False, str(e)))
            continue
        until = f"expired {loaded.expires}, scans refused" if loaded.expired() else f"valid until {loaded.expires}"
        rows.append((path.stem, True, f"{until}, up to {loaded.max_intensity}, authorized by {loaded.granted_by}"))
    return rows


def rules():
    """[(file, ok, message)] for each file with exposure rules."""
    rows, seen = [], {}
    for path in sorted(RULES.glob("*.yml")):
        try:
            found = own.parse(path)
            for module in found.keys() & seen.keys():
                raise KitError(f"the rule '{module[len(own.PREFIX) :]}' is in rules/{seen[module]} too")
        except KitError as e:
            rows.append((path.stem, False, str(e)))
            continue
        seen |= dict.fromkeys(found, path.name)
        rows.append((path.stem, True, f"{len(found)} rule{'s' if len(found) != 1 else ''}"))
    return rows
