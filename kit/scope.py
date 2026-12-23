"""Load and validate scope files (targets/<name>.yml).

A scope file is the written permission for a scan. BBOT rejects unknown preset
keys, so `authorization` is checked here and only the part BBOT understands is
passed on (see `Scope.as_preset`).
"""

import datetime as dt
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import TARGETS, KitError

INTENSITIES = ("passive", "standard", "full")  # ordered, quietest first
SCOPE_KEYS = {"description", "authorization", "targets", "blacklist", "strict_scope"}
AUTH_KEYS = {"granted_by", "reference", "expires", "max_intensity"}
NAME = re.compile(r"[a-z0-9][a-z0-9-]*")
HOST = re.compile(r"(?!-)[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})+", re.I)
WIDEST_NETWORK = {4: 16, 6: 48}


@dataclass
class Scope:
    name: str
    granted_by: str
    expires: dt.date
    targets: list
    reference: str = ""
    max_intensity: str = "standard"
    blacklist: list = field(default_factory=list)
    strict: bool = False

    def expired(self, today=None):
        return (today or dt.datetime.now(dt.timezone.utc).date()) > self.expires

    def as_preset(self):
        """The subset of the scope file that BBOT itself enforces."""
        preset = {"targets": self.targets, "config": {"scope": {"strict": self.strict}}}
        if self.blacklist:
            preset["blacklist"] = self.blacklist
        return preset


def _string_list(data, key, where):
    value = data.get(key) or []
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise KitError(f"{where}: '{key}' must be a list of strings")
    return value


def _check_target(entry, where):
    try:
        net = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        if not HOST.fullmatch(entry):
            raise KitError(
                f"{where}: target '{entry}' is not a domain name, IP address or CIDR range"
            ) from None
        return
    if net.prefixlen < WIDEST_NETWORK[net.version]:
        raise KitError(f"{where}: target '{entry}' is wider than /{WIDEST_NETWORK[net.version]}; split it up")


def parse(name, data, where):
    """Turn the parsed YAML of a scope file into a Scope, or raise KitError."""
    if not isinstance(data, dict):
        raise KitError(f"{where}: expected a YAML mapping")
    auth = data.get("authorization")
    if not isinstance(auth, dict):
        raise KitError(f"{where}: missing 'authorization' section (who allowed this scan, and until when)")
    for unknown in sorted(map(str, (set(data) - SCOPE_KEYS) | (set(auth) - AUTH_KEYS))):
        raise KitError(f"{where}: unknown key '{unknown}'")

    granted_by = auth.get("granted_by")
    if not isinstance(granted_by, str) or not granted_by.strip():
        raise KitError(f"{where}: authorization.granted_by must name who gave permission")
    expires = auth.get("expires")
    if type(expires) is not dt.date:
        raise KitError(f"{where}: authorization.expires must be a date such as 2027-03-31")
    intensity = auth.get("max_intensity", "standard")
    if intensity not in INTENSITIES:
        raise KitError(f"{where}: authorization.max_intensity must be one of {', '.join(INTENSITIES)}")
    strict = data.get("strict_scope", False)
    if not isinstance(strict, bool):
        raise KitError(f"{where}: strict_scope must be true or false")

    targets = _string_list(data, "targets", where)
    if not targets:
        raise KitError(f"{where}: 'targets' is empty")
    for entry in targets:
        _check_target(entry, where)

    return Scope(
        name=name,
        granted_by=granted_by,
        reference=str(auth.get("reference") or ""),
        expires=expires,
        max_intensity=intensity,
        targets=targets,
        blacklist=_string_list(data, "blacklist", where),
        strict=strict,
    )


def load(name, directory=TARGETS):
    if not NAME.fullmatch(name):
        raise KitError(f"invalid target name '{name}': use lower-case letters, digits and hyphens")
    path = Path(directory) / f"{name}.yml"
    where = f"targets/{path.name}"
    if not path.is_file():
        raise KitError(f"no scope file at {where}. Copy targets/example.yml and record who authorized the scan.")
    try:
        data = yaml.safe_load(path.read_text())
    except (yaml.YAMLError, ValueError) as e:
        raise KitError(f"{where}: not valid YAML: {e}") from None
    return parse(name, data, where)
