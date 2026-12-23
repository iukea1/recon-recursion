"""recon-recursion helper package. Runs inside the BBOT container; see DOCUMENTATION.md."""

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRESETS = ROOT / "presets"
TARGETS = ROOT / "targets"
RULES = ROOT / "rules"


class KitError(Exception):
    """A problem the user can fix. Printed as one line, without a traceback."""


def hand_over(*paths):
    """Give files written as root in the container, and the two folders they are in, to the user who started it."""
    owner = os.environ.get("RECON_OWNER")
    if not owner:
        return
    user, group = map(int, owner.split(":"))
    for path in {p for path in paths for p in (path, path.parent, path.parent.parent) if p.exists()}:
        os.chown(path, user, group)
