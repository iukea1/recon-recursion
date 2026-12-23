"""Command line. Usually started by bbot.sh inside the container."""

import argparse
import datetime as dt
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

from . import PRESETS, KitError, check, diff, gate, keys, scope

SCANS = Path(os.environ.get("RECON_SCANS", "~/.bbot/scans")).expanduser()


def cmd_scan(args):
    target = scope.load(args.target)
    profile = PRESETS / f"{args.profile}.yml"
    if Path(args.profile).name != args.profile or not profile.is_file():
        available = ", ".join(sorted(p.stem for p in PRESETS.glob("*.yml")))
        raise KitError(f"no profile '{args.profile}'. Available: {available}")

    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    name = f"{target.name}.{args.profile}.{stamp}"
    with tempfile.TemporaryDirectory() as tmp:
        scope_preset = Path(tmp) / "scope.yml"
        scope_preset.write_text(yaml.safe_dump(target.as_preset()))
        chosen = [profile, PRESETS / "addons/reports.yml"]
        chosen += [PRESETS / f"addons/{a}.yml" for a in ("alerts", "server") if getattr(args, a)]
        # The scope preset goes last so that no other preset can override it.
        bbot_args = ["-p", *map(str, chosen), str(scope_preset), "-n", name, "-o", str(SCANS)]
        if os.environ.get("RECON_ENGINE") == "docker":
            # Everything is in the image already. BBOT's install cache is keyed on the
            # hostname, which Docker randomizes, so without this it reinstalls every time.
            bbot_args.append("--no-deps")
        bbot_args += args.bbot_args

        baked = gate.resolve(bbot_args)
        modules = gate.authorize(target, baked, name, sys.stdin.isatty())
        _require_destinations(args, baked.config.get("modules", {}))
        print(f"Target:     {', '.join(target.targets)}")
        print(f"Excluded:   {', '.join(target.blacklist) or 'nothing'}")
        print(f"Authorized: {target.granted_by}, until {target.expires} {target.reference}".rstrip())
        print(f"Profile:    {args.profile} ({len(modules)} modules, {gate.intensity(modules)} intensity)", flush=True)
        if args.dry_run:
            print("Dry run: allowed, nothing was scanned.")
            return 0
        if sys.stdin.isatty() and not {"-y", "--yes"} & set(args.bbot_args):
            _confirm()
        try:
            bbot = Path(sys.executable).with_name("bbot")  # the one the gate just consulted
            # BBOT's own "press enter" prompt can stay invisible, which looks like a hang, so
            # _confirm asks instead. --yes would also skip it, but it trusts custom modules too.
            code = subprocess.run([str(bbot), *bbot_args], stdin=subprocess.DEVNULL).returncode
        finally:
            _give_back(SCANS / name)

    scan_dir = SCANS / name
    if code or not (scan_dir / "output.json").is_file() or not diff.load(scan_dir).finished:
        raise KitError(f"scan {name} did not finish (BBOT exit code {code}); it will not be used for comparisons")
    shown = Path(os.environ.get("RECON_SCANS_ON_HOST", SCANS)) / name
    print(f"\nResults: {shown}/")
    try:
        (old, before), (new, after) = diff.latest_pair(SCANS, target.name, args.profile)
    except KitError as e:
        print(f"Changes: {e}")
        return 0
    changes = diff.compare(before, after)
    (new / "changes.md").write_text(diff.to_markdown(changes, old.name, new.name))
    _give_back(new)
    print(diff.to_text(changes, old.name, new.name))
    return 0


def _confirm():
    try:
        input("\nPress Enter to start, or Ctrl+C to cancel. ")
    except (EOFError, KeyboardInterrupt):
        raise KitError("cancelled, nothing was scanned") from None


def _require_destinations(args, options):
    """BBOT would only notice these gaps after starting, and still exit with 0."""
    if args.alerts and not options.get("slack", {}).get("webhook_url"):
        raise KitError("--alerts needs modules.slack.webhook_url in custom_bbot/.config/secrets.yml")
    if args.server and not options.get("webhook", {}).get("headers"):
        raise KitError("--server needs modules.webhook.headers in custom_bbot/.config/secrets.yml (see server/compose.yml)")


def _give_back(path):
    """Hand files written as root in the container to the user who started it."""
    owner = os.environ.get("RECON_OWNER")
    if owner and path.exists():
        subprocess.run(["chown", "-R", owner, str(path)], check=False)


def cmd_check(args):
    presets, targets = check.presets(), check.targets()
    if args.json:
        rows = {
            kind: [{"name": n, "ok": ok, "detail": m} for n, ok, m in found]
            for kind, found in (("presets", presets), ("targets", targets))
        }
        print(json.dumps(rows, indent=2))
    else:
        for title, found in (("Presets", presets), ("Targets", targets)):
            print(title)
            for name, ok, message in found:
                print(f"  {'ok  ' if ok else 'FAIL'} {name:32} {message}")
    return 0 if all(ok for _, ok, _ in presets + targets) else 1


def cmd_keys(args):
    report = keys.report()
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    for module, state in report.items():
        print(f"  {state:12} {module}")
    print(f"{list(report.values()).count('set')} of {len(report)} keys set. Add them in custom_bbot/.config/secrets.yml")
    return 0


def cmd_diff(args):
    (old, before), (new, after) = diff.latest_pair(SCANS, args.target, args.profile)
    changes = diff.compare(before, after)
    if args.json:
        print(json.dumps({"old": old.name, "new": new.name, "changes": changes}, indent=2))
    else:
        print(diff.to_text(changes, old.name, new.name))
    return 0


def parser():
    p = argparse.ArgumentParser(prog="bbot.sh", description="Scoped, repeatable BBOT scans.")
    sub = p.add_subparsers(dest="command", required=True, metavar="command")

    s = sub.add_parser("scan", help="scan an authorized target", epilog="Anything after -- goes to BBOT unchanged.")
    s.add_argument("target", help="name of a scope file in targets/, without .yml")
    s.add_argument("profile", nargs="?", default="passive", help="preset name (default: passive)")
    s.add_argument("--alerts", action="store_true", help="send findings to Slack")
    s.add_argument("--server", action="store_true", help="send results to BBOT Server")
    s.add_argument("--dry-run", action="store_true", help="run the authorization check only")
    s.set_defaults(run=cmd_scan)

    c = sub.add_parser("check", help="validate presets and scope files without scanning")
    c.set_defaults(run=cmd_check)
    k = sub.add_parser("keys", help="show which API keys are configured, never their values")
    k.set_defaults(run=cmd_keys)
    d = sub.add_parser("diff", help="compare the last two finished scans of a target")
    d.add_argument("target")
    d.add_argument("profile", nargs="?", help="default: the profile of the latest scan")
    d.set_defaults(run=cmd_diff)
    for command in (c, k, d):
        command.add_argument("--json", action="store_true", help="machine-readable output")
    return p


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    split = argv.index("--") if "--" in argv else len(argv)
    args = parser().parse_args(argv[:split])
    args.bbot_args = argv[split + 1 :]
    if args.bbot_args and args.command != "scan":
        parser().error("arguments after -- are only for scan")
    try:
        return args.run(args)
    except KitError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nstopped; an unfinished scan is not used for comparisons", file=sys.stderr)
        return 130
    finally:
        _give_back(Path("~/.config/bbot").expanduser())  # BBOT creates its config files on first use


if __name__ == "__main__":
    sys.exit(main())
