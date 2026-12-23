"""Report which API keys are configured, without ever showing a value."""

from .gate import resolve
from . import PRESETS


def accepting(baked):
    """Modules in a resolved preset that have an `api_key` option."""
    return sorted(m for m in baked.scan_modules if "api_key" in baked.preloaded_module(m).get("config", {}))


def state(value):
    values = [str(v).strip() for v in (value if isinstance(value, list) else [value]) if v]
    if not any(values):
        return "missing"
    return "placeholder" if any(v.upper().startswith("YOUR_") for v in values) else "set"


def report():
    """{module: "set" | "missing" | "placeholder"} for every key the full profile can use."""
    baked = resolve(["-p", str(PRESETS / "full.yml")])
    modules = baked.config.get("modules", {})
    return {m: state((modules.get(m) or {}).get("api_key")) for m in accepting(baked)}
