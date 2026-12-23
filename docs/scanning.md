# Scan safely

[All features](README.md)

Every scan needs a written permission, and stays inside it.

![Choosing how loud a scan is](images/ui-scan.png)

## Use it

```bash
cp targets/example.yml targets/mycorp.yml     # 1. write down who allowed what
./bbot.sh scan mycorp passive --dry-run       # 2. check it; this scans nothing
./bbot.sh scan mycorp passive                 # 3. scan, or press Scan in the app
```

Start with `passive`, then use `standard`. A `full` scan can cause side effects, so a person has to confirm it. Before each scan, [the gate](../DOCUMENTATION.md#the-gate) compares what BBOT would do with the scope file.

## Scope files

One file per engagement: `targets/<name>.yml`. Names use lower-case letters, digits and hyphens.

| Key | Required | Meaning |
|---|---|---|
| `authorization.granted_by` | yes | Who gave permission |
| `authorization.expires` | yes | Last day scans are allowed (UTC), as `2027-03-31` |
| `authorization.max_intensity` | no | `passive`, `standard` (default) or `full` |
| `authorization.reference` | no | Contract, ticket or bounty program |
| `targets` | yes | Domains, IP addresses or CIDR ranges. A domain includes its subdomains |
| `blacklist` | no | Never touched, even when discovered |
| `limits` | no | Hours, days, time zone and speed; see [Limits](#limits-and-the-emergency-stop) |
| `kind` | no | `supplier` for a company you depend on but don't own. Default: `owned` |
| `strict_scope` | no | `true` limits the scan to the exact names listed |
| `description` | no | For you |

Unknown keys are errors, so a typo such as `blacklst` can't silently drop an exclusion. Networks wider than /16 (IPv4) or /48 (IPv6) are refused, as are wildcards, URLs and bare names such as `com`.

BBOT rejects unknown preset keys, so `authorization` never reaches it. `Scope.as_preset()` passes on only targets, blacklist, strictness and speed, which BBOT enforces during the scan.

**Suppliers.** With `kind: supplier`, only passive scans are possible: public sources and DNS. `max_intensity` must be `passive`, and "check if fixed" is refused, because the systems aren't yours to probe. Name the person who approved watching them.

## Limits and the emergency stop

```yaml
limits:
  hours: "22:00-06:00"        # belongs to the day it starts on
  days: [mon, tue, wed, thu]
  timezone: Europe/Berlin
  max_requests_per_second: 20
```

Limits are part of the permission, so the gate checks them, and a scan still running when the window closes is ended. The speed applies to each tool that BBOT uses, not to all of them together. Chrome has no speed setting and opens one page at a time instead.

`./bbot.sh stop [target]` ends running scans and refuses new ones until `./bbot.sh resume [target]`. Without a name it covers every target. The flags are plain files in the state folder, so it works from a second terminal, from the page, and for scans started by cron. A scan notices within a second; BBOT then gets 15 seconds to clean up.

## Profiles and add-ons

![Modules per profile: passive 38, standard 59, full 67, colored by how intrusive they are](images/profiles.png)

| Profile | Built from | Modules in 3.1.1 |
|---|---|---|
| `passive` | `subdomain-enum`, passive modules only, minus loud | 38 |
| `standard` | `subdomain-enum`, `web`, `web-screenshots`, minus loud and invasive, plus `retirejs` | 59 |
| `full` | `standard`'s presets without the filter, plus `nuclei`, `portscan` and `trufflehog` | 67 |
| `lab` | `http`, `git`, `gowitness`; works offline | 4 |
| `subdomain-web-nuclei` | Original preset, repaired for BBOT 3 | 63 |
| `subdomain-screenshot-portscan` | Original preset | 50 |

`check` verifies that `passive`, `standard` and `full` still have the intensity they are named after. If a BBOT release re-flags a module, the check fails instead of the profile quietly getting louder.

```console
$ ./bbot.sh check
Presets
  ok   full                             67 modules, full intensity (27 active, 7 loud, 2 invasive)
  ok   passive                          38 modules, passive intensity (0 active, 0 loud, 0 invasive)
  ok   standard                         59 modules, standard intensity (21 active, 0 loud, 0 invasive)
  ...
```

| Add-on | When | Effect |
|---|---|---|
| `addons/reports` | always | Subdomain list, asset spreadsheet, web report, SQLite |
| `addons/server` | `--server` | Every event to BBOT Server |

`trufflehog` runs with `verify: false`: it never tries a secret it finds.

---

See also: [API keys](api-keys.md) · [Confirm and tag assets](confirm-assets.md) · [Alerts, feeds and schedules](alerts.md)
