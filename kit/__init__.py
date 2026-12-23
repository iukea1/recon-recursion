"""recon-recursion helper package. Runs inside the BBOT container; see DOCUMENTATION.md."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRESETS = ROOT / "presets"
TARGETS = ROOT / "targets"


class KitError(Exception):
    """A problem the user can fix. Printed as one line, without a traceback."""
