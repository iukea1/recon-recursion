"""Command line. Usually started by bbot.sh inside the container."""

import argparse
import json
import os
import signal
import sys
from pathlib import Path

from . import (
    analyst, assets, exports,
    PRESETS, KitError, affected, check, cloud, diff, family, feeds, gate, intel, keys, limits, model, owners, ranges, report, scanner,
    scope, tickets, view, web,
)  # fmt: skip


def cmd_scan(args):
    at_terminal = sys.stdin.isatty()
    options = {
        "alerts": args.alerts,
        "feed": args.feed,
        "server": args.server,
        "extra": args.bbot_args,
        "present": at_terminal,
    }
    if args.dry_run:
        scanner.run(args.target, args.profile, **options, dry_run=True)
        return 0
    say = _say
    if at_terminal and not {"-y", "--yes"} & set(args.bbot_args):
        say = _ask_first(lambda emit: scanner.run(args.target, args.profile, **options, dry_run=True, emit=emit))
    result = scanner.run(args.target, args.profile, **options, emit=web.masked(say))
    print(f"\nResults: {_on_host(result['dir'])}/")
    return 0


def _ask_first(preview):
    """Show what would run and wait for a person. Returns an emit that doesn't repeat it."""
    shown = []

    def show(line):
        if not line.startswith("Dry run"):
            shown.append(line)
            print(line)

    preview(show)
    _confirm()
    return lambda line: shown.remove(line) if line in shown else _say(line)


def _say(line):
    print(line, flush=True)


def _confirm():
    try:
        input("\nPress Enter to start, or Ctrl+C to cancel. ")
    except (EOFError, KeyboardInterrupt):
        raise KitError("cancelled, nothing was scanned") from None


def _on_host(path):
    """The path outside the container."""
    return Path(os.environ.get("RECON_SCANS_ON_HOST", model.SCANS)) / Path(path).name


def cmd_verify(args):
    at_terminal = sys.stdin.isatty()
    if at_terminal:
        print(f"This checks one problem of '{args.target}' again, on the system where it was found.")
        _confirm()
    issue = scanner.verify(args.target, args.issue, present=at_terminal, emit=web.masked(_say))
    check = issue["last_check"] or {}
    what = _plain(f"{issue['name']} ({issue['place']})")
    print(f"\n{what}: {check.get('result', 'inconclusive')}, now {issue['status']}")
    if check.get("detail"):
        print(f"  {check['detail']}")
    return 0


def cmd_issues(args):
    state = view.build(args.target)
    if args.sarif:
        print(exports.sarif(state), end="")
        return 0
    issues = state["issues"]
    if not args.all:
        issues = [i for i in issues if i["status"] in view.UNRESOLVED]
    if args.json:
        print(json.dumps(issues, indent=2))
        return 0
    for i in issues:
        owner = f", {i['owner']}" if i["owner"] else ""
        what = _plain(f"{i['name']} ({i['place']}){owner}")
        print(f"  {i['score']['value']:3}  {i['id']}  {i['status']:8}  {what}")
    print(f"{len(issues)} {'in total' if args.all else 'open'}")
    return 0


def _plain(text):
    """Text from other people's servers, without the control characters that could drive a terminal."""
    return "".join(c if c.isprintable() else " " for c in str(text))


def cmd_ask(args):
    state = view.build(args.target)
    question = " ".join(args.question) or analyst.IDEAS[0]
    about, pieces = analyst.ask(state, question, args.issue)
    _say(f"Asking {about['model']} on this computer. It may need a minute to read {about['read']} open exposures")
    if about["read"] < about["of"]:
        _say(f"Only {about['read']} of {about['of']} exposures fit. Raise 'context' in {analyst.WHERE}")
    answer = ""
    for piece in pieces:
        answer += piece
        print("".join(c if c == "\n" or c.isprintable() else " " for c in piece), end="", flush=True)
    print()
    known = {issue["id"]: issue for issue in state["issues"]}
    mentioned = [name for name in dict.fromkeys(f"E{n}" for n in analyst.NUMBER.findall(answer)) if name in about["refs"]]
    if mentioned:
        print("\nWhat the register says:")
    for name in mentioned:
        issue = known[about["refs"][name]]
        print(_plain(f"  {name:4} {issue['score']['value']:3}  {issue['id']}  {issue['status']:8}  {issue['playbook']['title']} ({issue['host']})"))
    for doubt in analyst.doubts(state, question, answer):
        _say(f"Warning: {doubt}")
    return 0


def cmd_paths(args):
    state = view.build(args.target)
    if args.json:
        print(json.dumps(state["paths"], indent=2))
        return 0
    issues = {i["id"]: i for i in state["issues"]}
    for path in state["paths"]:
        print(f"{path['title']}. {path['why']}")
        for number, key in enumerate((path["start"], *path["others"])):
            print(_plain(f"  {'then' if number else 'first':5}  {key}  {issues[key]['playbook']['title']} ({issues[key]['host']})"))
    print(f"{len(state['paths'])} attack paths. The pieces are there; nobody tried them.")
    return 0


def cmd_owners(args):
    scope.load(args.target)
    if bool(args.what) != bool(args.owner or args.remove):
        raise KitError('name both, for example: owners mycorp "*.shop.example.com" "Payments team"')
    if args.what:
        owners.save(args.target, args.what, None if args.remove else args.owner)
    state = view.build(args.target)
    if args.json:
        print(json.dumps(state["owners"], indent=2))
        return 0
    for row in state["owners"]:
        print(_plain(f"  {row['what']:40}  {row['owner']}"))
    nobody = sum(not i["owner"] for i in state["issues"] if i["status"] in view.UNRESOLVED)
    print(f"{len(state['owners'])} rules. {nobody} open issues have no owner.")
    return 0


def cmd_tickets(args):
    state = view.build(args.target)
    issues = {i["id"]: i for i in state["issues"]}
    unresolved = [i for i in state["issues"] if i["status"] in view.UNRESOLVED]
    for key in args.issue:
        if key not in issues:
            raise KitError(f"no issue '{key}' for '{args.target}'. List them with: ./bbot.sh issues {args.target}")
    if args.issue:
        for key in args.issue:
            print(f"  {tickets.open_ticket(args.target, issues[key])['key']}  {_plain(tickets._title(issues[key]))}")
        return 0
    if args.min is not None:
        tickets.open_many(args.target, [i for i in unresolved if i["score"]["value"] >= args.min])
    if args.update:
        return 0 if tickets.update(args.target, state["issues"]) else 1
    if args.min is None:
        rows = [i for i in state["issues"] if i["ticket"]]
        for i in rows:
            print(_plain(f"  {i['ticket']['key']:12}  {i['status']:8}  {tickets._title(i)}{'  (ticket is behind)' if i['ticket']['behind'] else ''}"))
        print(f"{len(rows)} tickets")
    return 0


def cmd_evidence(args):
    state = view.build(args.target)
    if args.csv:
        print(exports.evidence_csv(state), end="")
        return 0
    if args.json:
        print(json.dumps(state["controls"], indent=2))
        return 0
    before = None
    for row in state["controls"]:
        if row["framework"] != before:
            before = row["framework"]
            print(before)
        print(f"  {row['control']:7} {row['open']:3} open {row['fixed']:3} fixed {row['accepted']:3} accepted  {row['about']}")
    print("Evidence for your auditor, not a certificate. For PCI DSS you also need scans by an approved vendor.")
    return 0


def cmd_affected(args):
    scope.load(args.target)
    found = affected.search(args.target, args.query)
    if args.json:
        print(json.dumps(found, indent=2))
        return 0
    for m in found["matches"]:
        product = f"{m['name']} {m['version']}".strip()
        print(f"  {m['certainty']:8}  {_plain(m['url'] or m['host'])}  {_plain(product)}  {_plain(m['why'])}")
    print(f"{len(found['matches'])} matches for '{args.query}'. {found['note']}".rstrip())
    return 0


def cmd_family(args):
    scope.load(args.target)
    if args.import_list:
        text = sys.stdin.read(family.MAX_LIST + 1)
        if len(text) > family.MAX_LIST:
            raise KitError("the list is too large; at most 2 MB")
        print(f"Saved {family.enter(args.target, family.read_list(text))} companies.", file=sys.stderr)
    elif args.enter:
        if not args.company:
            raise KitError('which company? For example: family mycorp "Tinkerfox" --enter --domains tinkerfox.com')
        about = {"name": args.company, "domains": args.domains, "since": args.acquired, "until": args.sold, "owner": args.owner}
        family.enter(args.target, [about])
    elif args.remove:
        family.remove(args.target, args.company or "")
    elif any((args.domains, args.acquired, args.sold, args.owner)):
        raise KitError("add --enter to save what you know about this company")
    elif args.company or family.load(args.target).get("id") or not family.load(args.target).get("entered"):
        print("Reading Wikidata's list of companies (about 7 MB a week) ...", file=sys.stderr)
        family.refresh()
        family.update(args.target, args.company)
    found = view.build(args.target)["family"]
    if args.json:
        print(json.dumps(found, indent=2))
        return 0
    for c in found["companies"]:
        note = f"  (sold {c['until']})" if c["status"] == "sold" else "  (dissolved)" if c["status"] == "dissolved" else ""
        sites = ", ".join(d["domain"] for d in c["domains"])
        print(_plain(f"{'  ' * c['depth']}{c['name']}{note}  {sites}".rstrip()))
    if found["domains"]:
        print("\nDomains outside your scope files that may be yours:")
    for d in found["domains"]:
        print(_plain(f"  {d['certainty']:8}  {d['domain']}  {'; '.join(d['why'])}"))
    print("\nNothing was scanned. Get permission before you add one to a scope file." if found["domains"] else
          "\nNo other domains found in these sources.")  # fmt: skip
    return 0


def cmd_assets(args):
    allowed = scope.load(args.target)
    mine = "yes" if args.confirm else "no" if args.not_ours else None
    if args.forget:
        assets.forget(args.target, args.host)
    elif mine or args.track or args.tag or args.untag:
        assets.mark(allowed, args.host, mine=mine, add=(args.tag or "").split(","), drop=(args.untag or "").split(","))
    rows = view.build(args.target)["assets"]
    if args.host and not args.forget:
        wanted = {assets._host(host) for host in args.host}
        rows = [row for row in rows if row["host"] in wanted]
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    for row in rows:
        about = row["mine"]
        tags = f"  [{', '.join(about['tags'])}]" if about["tags"] else ""
        wait = {"outside": "  (no scope file covers it)", "excluded": "  (on the blacklist)"}.get(about["scope"], "")
        print(_plain(f"  {about['state']:9}  {about['score']:3}%  {row['host']}{tags}{wait}"))
    print(f"{len(rows)} assets, {len(assets.seeds(rows))} of them are starting points for the next scan")
    return 0


def cmd_cloud(args):
    scope.load(args.target)
    if args.forget:
        cloud.forget(args.target)
        print("The cloud exports of this target are deleted.")
        return 0
    if args.add:
        text = sys.stdin.read(cloud.MAX_INPUT + 1)
        if len(text) > cloud.MAX_INPUT:
            raise KitError("the export is larger than 200 MB. Send it in parts, one account at a time")
        cloud.add(args.target, text, emit=_say)
        ranges.keep_fresh(_say)
    state = view.build(args.target)
    if not state["cloud"]:
        if args.add:
            print("Scan this target to compare.")
            return 0
        raise KitError("no cloud export yet. Pipe one in with --add; docs/cloud-match.md lists the commands")
    hosts = {a["host"]: a["cloud"] for a in state["assets"] if a["cloud"]}
    if args.json:
        print(json.dumps({**state["cloud"], "hosts": hosts}, indent=2))
        return 0
    for verdict, title in cloud.VERDICTS.items():
        rows = [(host, about["text"]) for host, about in hosts.items() if about["verdict"] == verdict]
        if rows:
            print(f"{title}: {len(rows)}")
        if verdict != "yours":
            for host, text in rows:
                print(_plain(f"  {host}  {text}"))
    if state["cloud"]["unseen"]:
        print(f"In your cloud, not seen by a scan: {len(state['cloud']['unseen'])}")
    for row in state["cloud"]["unseen"]:
        print(_plain(f"  {row['name']}  {row['kind']}, {row['where']}"))
    if state["cloud"]["no_list"]:
        print(f"Addresses at {', '.join(state['cloud']['no_list'])} can't be recognized without the provider's list.")
    return 0


def cmd_report(args):
    page = report.html(view.build(args.target))
    if args.output == "-":
        print(page, end="")
        return 0
    name = Path(args.output or f"{args.target}-report.html")
    mounted = os.environ.get("RECON_OUT")  # the current folder, as the container sees it
    if mounted and (name.is_absolute() or ".." in name.parts):
        raise KitError("the report can only be saved below the current folder; use -o with a relative path")
    path = Path(mounted or ".") / name
    try:
        path.write_text(page, encoding="utf-8")
    except OSError as e:
        raise KitError(f"can't write {name}: {e.strerror}") from None
    scanner._give_back(path)
    print(f"Report: {name}")
    return 0


def cmd_feed(args):
    state = view.build(args.target)
    if args.print:
        print(feeds.lines(state), end="")
        return 0
    baked = gate.resolve(["-p", str(PRESETS / "passive.yml")])  # BBOT reads secrets.yml
    return 0 if feeds.send(state, feeds.destinations(baked.config.get("modules", {}))) else 1


def cmd_stop(args):
    if args.target:
        scope.load(args.target)
    what = f"'{args.target}'" if args.target else "every target"
    if args.command == "stop":
        limits.stop(args.target)
        print(f"Stopped {what}. Running scans end, and no new ones start until you run: resume")
    else:
        limits.resume(args.target)
        print(f"Resumed {what}.")
    return 0


def cmd_intel(args):
    intel.refresh()
    print(f"Exploit lists are up to date ({intel.load().updated or 'nothing downloaded'}).")
    return 0


def cmd_check(args):
    presets, targets, rules = check.presets(), check.targets(), check.rules()
    if args.json:
        rows = {
            kind: [{"name": n, "ok": ok, "detail": m} for n, ok, m in found]
            for kind, found in (("presets", presets), ("targets", targets), ("rules", rules))
        }
        print(json.dumps(rows, indent=2))
    else:
        for title, found in (("Presets", presets), ("Targets", targets), ("Rules", rules)):
            print(title)
            for name, ok, message in found:
                print(f"  {'ok  ' if ok else 'FAIL'} {name:32} {message}")
    return 0 if all(ok for _, ok, _ in presets + targets + rules) else 1


def cmd_keys(args):
    states = keys.report()
    if args.json:
        print(json.dumps(states, indent=2))
        return 0
    for module, state in states.items():
        print(f"  {state:12} {module}")
    ready = list(states.values()).count("set")
    print(f"{ready} of {len(states)} keys set. Add them in custom_bbot/.config/secrets.yml")
    return 0


def cmd_diff(args):
    (old, before), (new, after) = diff.latest_pair(model.SCANS, args.target, args.profile)
    changes = diff.compare(before, after)
    if args.json:
        print(json.dumps({"old": old.name, "new": new.name, "changes": changes}, indent=2))
    else:
        print(diff.to_text(changes, old.name, new.name))
    return 0


def cmd_ui(args):
    host, port, public = web.address()
    return web.serve(host, port, args.demo, public)


def parser():
    about = "Scoped attack surface scans, and what to do about the results."
    p = argparse.ArgumentParser(prog="bbot.sh", description=about)
    sub = p.add_subparsers(dest="command", required=True, metavar="command")

    s = sub.add_parser("scan", help="scan an authorized target", epilog="Anything after -- goes to BBOT unchanged.")
    s.add_argument("target", help="name of a scope file in targets/, without .yml")
    s.add_argument("profile", nargs="?", default="passive", help="preset name (default: passive)")
    s.add_argument("--alerts", action="store_true", help="send one summary of new issues to Slack")
    s.add_argument("--feed", action="store_true", help="send issue changes to Splunk or Elastic")
    s.add_argument("--server", action="store_true", help="send results to BBOT Server")
    s.add_argument("--dry-run", action="store_true", help="run the authorization check only")
    s.set_defaults(run=cmd_scan)

    c = sub.add_parser("check", help="validate presets, scope files and rules without scanning")
    c.set_defaults(run=cmd_check)
    k = sub.add_parser("keys", help="show which API keys are configured, never their values")
    k.set_defaults(run=cmd_keys)
    d = sub.add_parser("diff", help="compare the last two finished scans of a target")
    d.add_argument("target")
    d.add_argument("profile", nargs="?", help="default: the profile of the latest scan")
    d.set_defaults(run=cmd_diff)
    i = sub.add_parser("issues", help="list what needs fixing, most urgent first")
    i.add_argument("target")
    i.add_argument("--all", action="store_true", help="include fixed and accepted issues")
    i.add_argument("--sarif", action="store_true", help="print the open ones for GitHub's Security tab")
    i.set_defaults(run=cmd_issues)
    q = sub.add_parser("ask", help="ask a language model on this computer about the results")
    q.add_argument("target")
    q.add_argument("question", nargs="*", help="in your own words; without one, it says what to fix first")
    q.add_argument("--issue", help="an id, as shown by issues, that the question is about")
    q.set_defaults(run=cmd_ask)
    h = sub.add_parser("paths", help="show problems that are worse together")
    h.add_argument("target")
    h.set_defaults(run=cmd_paths)
    m = sub.add_parser("owners", help="say which team closes what")
    m.add_argument("target")
    m.add_argument("what", nargs="?", help="shop.example.com, *.shop.example.com or tag:Berlin")
    m.add_argument("owner", nargs="?", help="a team or person")
    m.add_argument("--remove", action="store_true", help="delete this rule")
    m.set_defaults(run=cmd_owners)
    j = sub.add_parser("tickets", help="open tickets in Jira, ServiceNow or GitHub, and keep them up to date")
    j.add_argument("target")
    j.add_argument("issue", nargs="*", help="ids, as shown by issues; without any, all tickets are listed")
    j.add_argument("--min", type=int, metavar="PRIORITY", help="open one for every open issue from this priority on")
    j.add_argument("--update", action="store_true", help="tell tickets what was fixed, accepted or came back")
    j.set_defaults(run=cmd_tickets)
    y = sub.add_parser("evidence", help="show which audit controls the issues touch")
    y.add_argument("target")
    y.add_argument("--csv", action="store_true", help="every issue with its proof, as a spreadsheet")
    y.set_defaults(run=cmd_evidence)
    v = sub.add_parser("verify", help="check again whether one issue is fixed")
    v.add_argument("target")
    v.add_argument("issue", help="its id, as shown by issues")
    v.set_defaults(run=cmd_verify)
    a = sub.add_parser("affected", help="find systems that run a product or are hit by a CVE")
    a.add_argument("target")
    a.add_argument("query", help="such as CVE-2024-3400 or nginx")
    a.set_defaults(run=cmd_affected)
    o = sub.add_parser("family", help="list the companies yours owns, and domains that may be yours")
    o.add_argument("target")
    o.add_argument("company", nargs="?", help="its name or Wikidata number, only needed once")
    what = o.add_mutually_exclusive_group()
    what.add_argument("--enter", action="store_true", help="save this company yourself, or change it")
    what.add_argument("--remove", action="store_true", help="delete what you entered about this company")
    what.add_argument("--import", dest="import_list", action="store_true", help="read a CSV list from standard input")
    o.add_argument("--domains", help="with --enter: its domains, separated by commas")
    o.add_argument("--acquired", metavar="DATE", help="with --enter: 2025 or 2025-04-01")
    o.add_argument("--sold", metavar="DATE", help="with --enter: when it left the family")
    o.add_argument("--owner", help="with --enter: which of your companies owns it")
    o.set_defaults(run=cmd_family)
    w = sub.add_parser("assets", help="tag assets, and confirm which ones are yours")
    w.add_argument("target")
    w.add_argument("host", nargs="*", help="host names or IP addresses; without any, all are listed")
    answer = w.add_mutually_exclusive_group()
    answer.add_argument("--confirm", action="store_true", help="they are yours: the next scan starts at them too")
    answer.add_argument("--not-ours", action="store_true", help="they are not yours")
    answer.add_argument("--track", action="store_true", help="keep an eye on them, undecided")
    answer.add_argument("--forget", action="store_true", help="delete your answer and tags")
    w.add_argument("--tag", metavar="TAGS", help="add tags, separated by commas")
    w.add_argument("--untag", metavar="TAGS", help="take tags away")
    w.set_defaults(run=cmd_assets)
    x = sub.add_parser("cloud", help="compare what is exposed with what your cloud accounts say you own")
    x.add_argument("target")
    x.add_argument("--add", action="store_true", help="read the output of a cloud command from standard input")
    x.add_argument("--forget", action="store_true", help="delete what was added")
    x.set_defaults(run=cmd_cloud)
    r = sub.add_parser("report", help="write a one-page report for management")
    r.add_argument("target")
    r.add_argument("-o", "--output", help="file name, or - for standard output (default: <target>-report.html)")
    r.set_defaults(run=cmd_report)
    f = sub.add_parser("feed", help="send issue changes to Splunk or Elastic")
    f.add_argument("target")
    f.add_argument("--print", action="store_true", help="print all of them as JSON lines instead, for any other tool")
    f.set_defaults(run=cmd_feed)
    for name, what in (("stop", "end running scans and refuse new ones"), ("resume", "allow scans again")):
        t = sub.add_parser(name, help=what)
        t.add_argument("target", nargs="?", help="default: every target")
        t.set_defaults(run=cmd_stop)
    n = sub.add_parser("intel", help="download the public lists of exploited vulnerabilities")
    n.set_defaults(run=cmd_intel)
    u = sub.add_parser("ui", help="open the results in your browser")
    u.add_argument("--demo", action="store_true", help="show made-up data; nothing can be scanned")
    u.set_defaults(run=cmd_ui)
    demo = sub.add_parser("demo", help="same as ui --demo")
    demo.set_defaults(run=cmd_ui, demo=True)
    for command in (c, k, d, i, a, o, w, x, h, m, y):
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
        scanner._give_back(Path("~/.config/bbot").expanduser())  # BBOT creates its config files on first use
        scanner._give_back(model.STATE)


if __name__ == "__main__":
    # `docker stop`, systemd or a closed terminal end a scan in order, like Ctrl+C, so BBOT never runs on alone.
    for name in (signal.SIGTERM, signal.SIGHUP):
        if signal.getsignal(name) is not signal.SIG_IGN:  # nohup
            signal.signal(name, signal.default_int_handler)
    sys.exit(main())
