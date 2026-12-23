# Confirm and tag assets

[All features](README.md)

Say which systems are yours. The next scan starts at them, so a known system isn't lost when a public source forgets it.

![An asset with its tags, the question whether it is yours, and how sure the app is](images/ui-asset.png)

## Use it

Under **Assets**, open any system to say "Yes, ours" or "Not ours" and to tag it. "Add asset" tracks one that no scan has found. The filter "To confirm" collects what the kit isn't sure about, and "Tracked" what you touched. The search finds tags too.

```bash
./bbot.sh assets mycorp                                             # everything, with state and confidence
./bbot.sh assets mycorp vpn.mycorp.com --confirm --tag "Remote access,Berlin"
./bbot.sh assets mycorp old.mycorp.com --not-ours                   # also --track, --untag and --forget
```

## How sure it is

Without an answer from you, these signs are added up. From 80% on, an asset counts as verified. Your answer always wins.

| Sign | Points |
|---|---|
| The scope file covers it | 60 |
| A scan of the last 60 days got an answer | +20 |
| Its address is in your [cloud export](cloud-match.md) | +20 |
| Its address is at that provider, but not in your export | -20 |
| It points to something that somebody else could take over | -50 |
| Outside the scope file: you entered the domain for a [company](companies.md), it is likely theirs, or possibly theirs | 90, 70 or 40 |
| A second piece of evidence for a likely one | +15 |

## The next scan

Confirmed and verified assets become extra starting points (BBOT's `seeds`) of every normal scan, whatever the profile. So a system is looked at again even if the source that once revealed it fails or no longer lists it. The scan prints how many there are, and `--dry-run` shows it without scanning. At most 5,000 are used, your own answers first.

## Confirmed is not permitted

An asset becomes a starting point only if the scope file covers it and its blacklist doesn't. The gate checks that again by itself. Any other asset is only tracked: "Needs permission" stays until you add it to a scope file. "Not ours" takes away the starting point, but a scan can still find the asset again; to keep scans away from it, put it on the blacklist.

BBOT reports a seed as "seeded" and forgets how it was found before. The kit writes the earlier path to `origins.json` in the scan folder and puts it back when it reads the scan, so the map keeps its routes. A supplier's assets can be tagged, but never confirmed. Everything is kept in `state/<target>/assets.json`.

---

See also: [Companies and acquisitions](companies.md) · [Cloud match](cloud-match.md) · [Scan safely](scanning.md)
