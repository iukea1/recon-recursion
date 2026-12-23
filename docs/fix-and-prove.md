# Fix it and prove it

[All features](README.md)

An exposure stays open until a new check shows that it's gone.

![An exposure marked as proven fixed after a new check](images/ui-fixed.png)

## Use it

1. Open an exposure. It shows the risk in one line and the steps to close it.
2. Assign it, add a note, copy it as a ticket, or accept the risk until a date.
3. After the fix, press **Check if fixed**. Only that one place is scanned again.

```bash
./bbot.sh issues mycorp              # lists the ids
./bbot.sh verify mycorp <issue id>
```

## How it decides

`custom_bbot/state/<target>/register.json` remembers every issue ever found. An issue is the same one if the module, the place and the kind of problem match, whatever the wording. Scans don't overwrite what a person decided, with one exception: an accepted risk opens again when it becomes more severe.

```mermaid
stateDiagram-v2
    [*] --> open: a scan finds it
    open --> fixed: probed again, and gone
    open --> unseen: not reached
    unseen --> open: seen again
    unseen --> fixed: probed again, and gone
    fixed --> open: it came back
    open --> accepted: a person, until a date
    accepted --> open: the date passes, or it gets worse
```

**A missing finding is not a fix.** An issue becomes `fixed` only if the module that found it ran again, without errors, and reached the same place. If the server was down, blocked the scanner or the module crashed, it is `unseen`. If the profile doesn't look for it at all, nothing changes.

**Check if fixed** (`./bbot.sh verify <target> <id>`) looks at that one place again and answers:

| Answer | Meaning |
|---|---|
| `gone` | The place answered and the problem is not there. The issue is fixed |
| `still-there` | Found again |
| `unreachable` | Nothing answered. It may have been shut down, but a person has to say so |
| `inconclusive` | The check could not decide, for example because a firewall refused it |

It uses only the modules needed for that issue. If one of them is invasive (nuclei), a person has to type the target's name.

**Blind spots.** `health.py` reads BBOT's log for sources and modules that failed, and says in plain words what may be missing. A broken source looks exactly like a source that found nothing, so without this an outage would read as good news.

---

See also: [Owners and tickets](owners-and-tickets.md) · [Exposure map and priorities](exposure-map.md) · [Changes between scans](changes.md) · [Reports and exports](reports.md)
