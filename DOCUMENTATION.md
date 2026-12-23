# Documentation

How every part of this repo works and how the parts connect. For a first scan, read the [README](README.md). For making changes, also read [AGENTS.md](AGENTS.md).

- [The idea](#the-idea)
- [Map of the repo](#map-of-the-repo)
- [What happens during a scan](#what-happens-during-a-scan)
- [Scope files](#scope-files)
- [The gate](#the-gate)
- [Limits and the emergency stop](#limits-and-the-emergency-stop)
- [Profiles and add-ons](#profiles-and-add-ons)
- [The container](#the-container)
- [Results and comparison](#results-and-comparison)
- [From finding to fixed](#from-finding-to-fixed)
- [The score](#the-score)
- [Checks of our own](#checks-of-our-own)
- [Suggestions: looks and leftovers](#suggestions-looks-and-leftovers)
- [Are we affected?](#are-we-affected)
- [Companies you own](#companies-you-own)
- [Cloud match](#cloud-match)
- [The page](#the-page)
- [Report and exports](#report-and-exports)
- [The demo company](#the-demo-company)
- [API keys and secrets](#api-keys-and-secrets)
- [Alerts and scheduling](#alerts-and-scheduling)
- [BBOT Server](#bbot-server)
- [The notebook](#the-notebook)
- [Tests and CI](#tests-and-ci)
- [Common changes](#common-changes)
- [Troubleshooting](#troubleshooting)
- [Upgrading from the first version](#upgrading-from-the-first-version)
- [Known limits](#known-limits)

## The idea

[BBOT](https://www.blacklanternsecurity.com/bbot/Stable/) does the scanning. This repo adds what BBOT leaves to you:

1. **Permission.** A scan can't start without a scope file that says who allowed it, until when, how intrusive it may be, and optionally at which hours and how fast.
2. **Memory.** A pinned BBOT version and named profiles make scans comparable. A register remembers every issue, across all scans.
3. **Closure.** Each issue gets a priority, the way it was found, steps to close it, and a check that proves the fix.

It is a set of small Python modules and one local web page. There is no database, no service to host, and no dependency beyond what the BBOT image contains.

## Map of the repo

| Path | Role |
|---|---|
| `bbot.sh` | Entry point. Starts the container; contains no logic |
| `.bbot-version` | The one place the BBOT version is set |
| `kit/__main__.py` | The command line |
| **Permission** | |
| `kit/scope.py`, `kit/limits.py` | What a scope file allows; hours, speed and the stop flags |
| `kit/gate.py` | Compares BBOT's resolved settings with the scope |
| **Scanning** | |
| `kit/scanner.py` | Starts and watches BBOT, for scans and for rechecks |
| `kit/checks.py` | Email, lookalike domains and certificates, which BBOT doesn't report |
| `kit/rules.py`, `rules/` | Your own rules about what may never be exposed |
| `kit/health.py` | What a scan could not see, from BBOT's log |
| `kit/alerts.py` | One Slack message with what is new |
| `kit/feeds.py` | Issue changes for Splunk, Elastic and other tools |
| **Understanding** | |
| `kit/model.py` | Turns a scan folder into clean data, and hides secrets |
| `kit/diff.py` | What changed between two scans |
| `kit/register.py` | The permanent record of every issue |
| `kit/score.py`, `kit/intel.py` | Priority from 0 to 100, and the public lists of exploited CVEs |
| `kit/playbook.py`, `kit/playbooks.yml` | How to close each kind of finding |
| `kit/visual.py`, `kit/jpeg.py`, `kit/retire.py` | Changed looks, and sites that could be shut down |
| `kit/affected.py` | "Are we affected by this CVE or product?" |
| `kit/family.py` | Companies yours owns, and domains that may be theirs |
| `kit/assets.py` | Tags, which assets are yours and how sure that is, and the extra starting points of the next scan |
| `kit/cloud.py`, `kit/ranges.py` | Your cloud exports compared with what is exposed, and the providers' address lists |
| **Showing** | |
| `kit/view.py` | Everything about one target as plain data; feeds the next three |
| `kit/web.py`, `kit/ui/` | The local page: server, and browser code without a framework |
| `kit/report.py`, `kit/exports.py` | One-page report; CSV and JSON |
| `kit/demo.py`, `kit/demo_story.yml`, `kit/demo_shots/` | The made-up company |
| **Around it** | |
| `presets/`, `presets/addons/` | Profiles, and outputs added to them |
| `targets/` | Scope files; git-ignored except `example` and `lab` |
| `custom_bbot/` | Keys, results and the register; git-ignored, created on first run |
| `server/`, `examples/`, `notebooks/` | Optional BBOT Server, schedules, pandas |
| `tests/` | Unit tests, `lab.sh` end-to-end test, recorded lab scan |

```mermaid
flowchart LR
    subgraph Permission
        scope[scope + limits] --> gate
    end
    gate --> scanner --> bbot[[BBOT]]
    scanner --> checks
    bbot --> folder[(scan folder)]
    checks --> folder
    rules --> folder
    folder --> model --> register[(register)]
    health --> register
    model --> diff
    register --> view
    diff --> view
    score --> view
    playbook --> view
    more["visual, retire, family, cloud, assets"] --> view
    intel --> score
    view --> web --> ui[kit/ui]
    view --> report
    view --> exports
    view --> feeds
    scanner -. "verify one issue" .-> register
```

Two modules know BBOT's output format: `model.py`, and `diff.py` for the plain comparison. Everything else works with a `Snapshot`.

## What happens during a scan

```mermaid
sequenceDiagram
    actor You
    participant sh as bbot.sh
    participant kit as kit (in container)
    participant bbot as BBOT
    participant disk as custom_bbot/
    You->>sh: scan mycorp standard
    sh->>kit: docker run, pinned image
    kit->>kit: load targets/mycorp.yml
    kit->>bbot: resolve presets and options (no scan)
    bbot-->>kit: final targets, modules, settings
    alt outside the scope file
        kit-->>You: error, exit 1
    else allowed
        kit->>bbot: run with exactly those arguments
        bbot->>disk: output.json, reports, screenshots
        kit->>disk: read this scan and the previous one
        kit->>disk: changes.md
        kit-->>You: summary of new and gone
    end
```

In detail, `scanner.run`:

1. Loads the scope file and finds `presets/<profile>.yml`.
2. Names the scan `<target>.<profile>.<YYYYMMDD-HHMMSS>` (UTC). Comparisons depend on this format.
3. Writes the part of the scope BBOT understands, including speed limits, to a temporary preset.
4. Builds one argument list: profile, `reports` add-on, optional add-ons, scope preset, your extra options.
5. Passes that list through the gate, then to BBOT unchanged.
6. Looks at the stop flags, the allowed hours and the expiry date twice a second, and ends BBOT when one of them says no.
7. Reads `output.json` to see if the scan really finished. BBOT can exit with 0 after a failed start, so its exit code alone isn't trusted.
8. Runs the [checks of our own](#checks-of-our-own), writes `kit.json`, and updates the register.
9. Compares with the previous finished scan of the same profile, refreshes the exploit lists if they are a day old, and sends the alert if you asked for one.

`scanner.verify` takes the same route for a single issue; see [From finding to fixed](#from-finding-to-fixed).

Exit codes: 0 success, 1 refused or failed, 2 wrong usage, 130 stopped with Ctrl+C.

At a terminal, the kit asks you to press Enter before BBOT starts. Without one, as in cron, with `-- -y`, or from the page, it starts straight away. BBOT itself runs detached from the keyboard, because its own prompt can stay invisible and look like a hang. Ctrl+C still stops a scan.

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

## The gate

`gate.authorize()` compares the **resolved** configuration with the scope file. It uses BBOT's own parser to resolve the arguments, so it sees what BBOT will do however the setting got there: an abbreviated option, a profile with its own targets, or a `-c` override.

A scan is refused if:

- the authorization has expired, scans are stopped, or it is outside the allowed hours
- the targets differ from the scope file
- it would start anywhere else than at those targets and at [confirmed assets](#your-assets) that the scope file covers
- a blacklist entry from the scope file is missing
- `scope.search_distance` is above 0
- `strict_scope` is set but turned off
- its intensity is above `max_intensity`
- invasive modules (nuclei) are enabled and nobody is at the terminal
- the scan name was changed
- the target is a supplier and the scan is more than passive
- a speed limit is set and the scan goes faster, or uses a module whose speed can't be limited

A **recheck** of one issue has its own rules, `gate.authorize_recheck()`: the host must be inside the scope and off the blacklist, the scan may start only at that one place, and strict scope stays on. The rules above apply as well.

From the page, "somebody is present" means that a person typed the target's name. The server then rates the profile again, so editing a preset can't get around it.

```console
$ ./bbot.sh scan example
error: authorization for 'example' expired on 2020-01-01. Renew it before scanning.

$ ./bbot.sh scan lab full
error: this scan is 'full' intensity but 'lab' only allows 'standard' (because of: dnsbrute, nuclei, portscan, ...)

$ ./bbot.sh scan lab lab -- -t other.test
error: the scan's targets differ from the scope file. Edit the scope file instead of passing targets.
```

**Intensity** comes from BBOT's module flags: any `loud` or `invasive` module makes a scan `full`; otherwise any `active` module makes it `standard`; otherwise it is `passive`.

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

## The container

`bbot.sh` runs `blacklanternsecurity/bbot:<version>-full` and mounts:

| On your machine | In the container | |
|---|---|---|
| `custom_bbot/.bbot/scans` | `/root/.bbot/scans` | results |
| `custom_bbot/.config` | `/root/.config/bbot` | keys and settings |
| `custom_bbot/state` | `/root/.recon` | register, exploit lists, stop flags |
| `kit`, `presets`, `targets` | `/recon/...` | read-only |

Two details matter, because getting either wrong makes BBOT reinstall its tools:

- **Mount only `scans/`.** The image keeps its tools in `/root/.bbot`. Mounting a folder over all of it hides them, which is what the first version of this repo did.
- **Pass `--no-deps`.** BBOT's install cache is keyed on the hostname, and Docker gives every container a new one. Without the option, even the full image reinstalls on every run.

BBOT runs as root in the container. The kit then gives the files to the user who started it (`RECON_OWNER`).

| Variable | Purpose |
|---|---|
| `RECON_ENGINE=local` | Use a BBOT installed on this machine instead of Docker |
| `PYTHON` | Python to use with the local engine |
| `RECON_IMAGE` | Use a different image |
| `RECON_DATA` | Use a different folder than `custom_bbot/` |
| `RECON_UI_PORT` | Port of the page, 8808 by default |
| `RECON_STATE` | Where the local engine keeps the register |
| `RECON_DOCKER_ARGS` | Extra `docker run` options, split on spaces |

## Results and comparison

Each scan folder contains:

| File | Content |
|---|---|
| `changes.md` | New and gone since the previous scan, from the second scan on |
| `output.json` | Every event, one JSON object per line. The source for comparisons |
| `subdomains.txt` | Subdomains found |
| `asset-inventory.csv` | One row per host: ports, status, technologies, findings |
| `web_report.html` | Web findings, with how each page was discovered |
| `output.sqlite`, `output.csv`, `output.txt` | The same events in other formats |
| `gowitness/screenshots/` | Page screenshots (`standard` and up) |
| `kit.json` | What our own checks found, and which modules ran |
| `preset.yml`, `scan.log`, `debug.log` | What ran, and what happened |

![A BBOT web report from the test lab](docs/images/web-report.png)

`diff.py` compares in-scope hosts (`DNS_NAME`), open ports (`OPEN_TCP_PORT`) and findings (`FINDING`), under two rules:

- **Only finished scans count.** Otherwise everything an interrupted scan missed would look as if it had vanished.
- **Only the same profile is compared.** A standard scan sees more than a passive one, and that isn't a change in the target.

"Gone" means not seen this time. Third-party sources come and go, so check before you conclude that a host was removed.

Scans are kept until you delete them. BBOT's own cleanup only removes scans with its random `word_word` names.

## From finding to fixed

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

## The score

`score.py` gives each issue 0 to 100 points and lists every point with its reason; the page shows them when you hover over the number. Severity sets the base, from 4 for informational to 70 for critical. Points are added for exploitation in practice, the likelihood of an attack, leaked secrets and source code, takeovers, open databases and exposed login or admin pages. Unconfirmed findings keep 60%.

`./bbot.sh intel` downloads two public lists: [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (vulnerabilities that attackers use) and [EPSS](https://www.first.org/epss/) (the chance of an attack in the next 30 days). Scans and the page refresh them once a day. The lists are always fetched whole, so nobody outside learns which CVEs you look up. Without them the score still works, with less to go on.

| Score | Level |
|---|---|
| 80 and up | Urgent. Confirmed bugs that attackers use start at 82 |
| 60 to 79 | High |
| 35 to 59 | Medium |
| below 35 | Low |

## Checks of our own

| Check | Finds | Contacts |
|---|---|---|
| `email` | Missing or weak SPF and DMARC, so that others can send mail in your name | DNS only |
| `lookalike` | Registered domains that look like yours, such as `examp1e.com` | DNS only |
| `certificate` | Expired, soon expiring or wrong certificates | Your servers, in `standard` and `full` |

Each check has 150 seconds. Anything without a clear answer is reported as failed, never as "no problem", and can't close an issue.

Together with BBOT's modules, the kit covers leaked secrets (`trufflehog`, `badsecrets`), outdated JavaScript libraries (`retirejs`) and exposed `.git` folders (`git`).

`playbooks.yml` holds the texts for closing a finding. Each entry has a pattern, a title that says what to do, the risk in one sentence, steps, the team it usually belongs to, and the usual effort. The first match wins, and the last entry matches everything.

## Exposure rules

A rule says what may never be reachable from the internet. Every scan is checked against all files in `rules/`. That contacts nothing extra, because rules only look at what the scan already found. A broken rule becomes an issue like any other: it gets a score, shows your steps, triggers alerts, and stays open until it is proven fixed.

`rules/common.yml` comes with six: public databases, remote desktop, file shares, container control ports, unencrypted logins and admin tools. Edit them, or add a file:

```yaml
test-system:
  title: Hide the test system
  risk: Test systems are often unpatched and hold copies of real data.
  severity: LOW
  when: {host: '^(dev|test|staging)[.-]'}
  steps:
    - Allow access only through the VPN.
```

| Condition | Compared with |
|---|---|
| `port` | An open port, or a list of them |
| `host` | The host name, as a regular expression |
| `title` | The website's title, as a regular expression |
| `tech` | The website's software and version, such as `Jenkins 2.426`, as a regular expression |

All conditions in one `when` must match. A list of conditions means that any of them is enough. `./bbot.sh check` finds mistakes, and a scan refuses to start with one.

- **Ports** need a source that sees them: the `full` profile, or Shodan's public data in `passive`. **Titles and software** need `standard` or `full`.
- A website that answers with a login (401, 403 or 407) does not break a rule.
- **Check if fixed** connects to a port once. Closed is proof. No answer is not, because the server may just be down. If you blocked the port in a firewall, close the issue by hand.
- If you change a rule's condition, its old issues become *unseen* rather than fixed, until a scan finds them again. If you delete a rule, they are hidden, and return with the rule.
- To allow an exception, accept the issue with a reason and a date.

## Suggestions: looks and leftovers

**Changed looks.** `visual.py` reduces each screenshot to the brightness and contrast of a 32×32 grid and compares it with the scan before, together with title and status. It reports three things: possibly defaced, a new login page, or clearly different. Clocks, banners and cookie notices stay below the threshold. BBOT's image has no imaging library, so `jpeg.py` reads the coarse part of a JPEG in plain Python.

**Could be shut down.** `retire.py` suggests names and sites that seem unused: parked, pointing nowhere, showing a default page, broken, or abandoned. Each suggestion needs evidence that lasted over several scans or weeks. Your main names and anything that looks like an API or a mail service are left out.

## Are we affected?

Search for a CVE or a product in the page, or run `./bbot.sh affected mycorp CVE-2024-3400`. The answer comes from saved scans; nothing is contacted. *Likely* means a scan saw it. *Worth checking* means that it fits, but the version is unknown or only the product matches. No match is not proof of safety: a scan sees only what is visible from outside.

## Companies you own

`./bbot.sh family mycorp "My Company"` lists the companies yours owns and domains that may be yours. The name is needed once; later runs refresh the answer. If several companies share the name, the kit shows their Wikidata numbers, and you use yours: `family mycorp Q95`.

**Enter your own.** You know your acquisitions better than any public list. Press *Add company* on the page, or use the command. What you enter wins over the public list and survives every update, and the public list isn't needed at all.

```bash
./bbot.sh family mycorp "Tinkerfox" --enter --domains tinkerfox.com,tinkerfox.io --acquired 2025-04-01
./bbot.sh family mycorp "Tinkerfox" --remove
./bbot.sh family mycorp --import < acquisitions.csv
```

The first line of the CSV file names the columns. Only `company` is required; other columns are ignored:

```csv
company,domains,acquired,sold,owner
Tinkerfox,tinkerfox.com tinkerfox.io,2025-04-01,,
Bramble Labs,bramblelabs.com,2023,,Tinkerfox
Oldmill Drives,,2016,2024-06-30,
```

A company with a name that is already there is changed. If one line is wrong, nothing is saved and the message says which company it is. On the page, press a company's name to change it.

**Where the rest comes from.** The whole ownership graph of [Wikidata](https://www.wikidata.org) (CC0, about 7 MB, once a week) is downloaded and searched on your computer. Neither your company nor any domain is sent anywhere. The certificate check of `standard` and `full` scans also records which domains share a certificate and whom it was issued to.

| Shown as | Because |
|---|---|
| Yours | You entered or confirmed it, but no scope file covers it |
| Likely yours | It is the website of a company you own, or on a certificate issued to one and shared with a domain in your scope |
| Possibly yours | It shares a certificate with you, or a company you own has only a page there, or another company uses it too |
| Not shown | It is in a scope file, on the blacklist, set aside with "Not ours", a hosting service, or on a certificate with more than ten domains |

A sold company stays in the list, crossed out, but its domains are not suggested. A dissolved one still counts, because its domains can outlive it. Similar names are never evidence.

A suggestion is not permission. Nothing is scanned and no scope file changes until you do it. Wikidata is written by volunteers: small companies are often missing, and a missing company says nothing. The result is kept in `state/<target>/family.json`.

## Your assets

Under **Assets**, open any system to say "Yes, ours" or "Not ours" and to tag it. "Add asset" tracks one that no scan has found. The filter "To confirm" collects what the kit isn't sure about, and "Tracked" what you touched. The search finds tags too.

```bash
./bbot.sh assets mycorp                                             # everything, with state and confidence
./bbot.sh assets mycorp vpn.mycorp.com --confirm --tag "Remote access,Berlin"
./bbot.sh assets mycorp old.mycorp.com --not-ours                   # also --track, --untag and --forget
```

**Confidence.** Without an answer from you, these signs are added up. From 80% on, an asset counts as verified. Your answer always wins.

| Sign | Points |
|---|---|
| The scope file covers it | 60 |
| A scan of the last 60 days got an answer | +20 |
| Its address is in your [cloud export](#cloud-match) | +20 |
| Its address is at that provider, but not in your export | -20 |
| It points to something that somebody else could take over | -50 |
| Outside the scope file: you entered the domain for a [company](#companies-you-own), it is likely theirs, or possibly theirs | 90, 70 or 40 |
| A second piece of evidence for a likely one | +15 |

**The next scan.** Confirmed and verified assets become extra starting points (BBOT's `seeds`) of every normal scan, whatever the profile. So a system is looked at again even if the source that once revealed it fails or no longer lists it. The scan prints how many there are, and `--dry-run` shows it without scanning. At most 5,000 are used, your own answers first.

**Confirmed is not permitted.** An asset becomes a starting point only if the scope file covers it and its blacklist doesn't. The gate checks that again by itself. Any other asset is only tracked: "Needs permission" stays until you add it to a scope file. "Not ours" takes away the starting point, but a scan can still find the asset again; to keep scans away from it, put it on the blacklist.

BBOT reports a seed as "seeded" and forgets how it was found before. The kit writes the earlier path to `origins.json` in the scan folder and puts it back when it reads the scan, so the map keeps its routes. A supplier's assets can be tagged, but never confirmed. Everything is kept in `state/<target>/assets.json`.

## Cloud match

`./bbot.sh cloud mycorp --add` reads what your cloud accounts say you own and compares it with the scans. The kit never logs in anywhere. You run a read-only command and pipe in its output:

```bash
# AWS, one account, every region. Send all regions in one go: a new export replaces the last one.
for r in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text); do
  aws ec2 describe-network-interfaces --region "$r" --output json
  aws ec2 describe-addresses --region "$r" --output json
  aws elbv2 describe-load-balancers --region "$r" --output json
  aws rds describe-db-instances --region "$r" --output json
done | ./bbot.sh cloud mycorp --add
aws cloudfront list-distributions --output json | ./bbot.sh cloud mycorp --add
aws route53 list-resource-record-sets --hosted-zone-id ZONE --output json | ./bbot.sh cloud mycorp --add

# Azure, up to 1,000 resources
az graph query --first 1000 -q "resources | where type in~ ('microsoft.network/publicipaddresses','microsoft.web/sites','microsoft.cdn/profiles/afdendpoints','microsoft.cdn/profiles/endpoints','microsoft.network/trafficmanagerprofiles','microsoft.storage/storageaccounts','microsoft.app/containerapps','microsoft.sql/servers') | project id, type, location, subscriptionId, ip=properties.ipAddress, fqdn=properties.dnsSettings.fqdn, host=properties.defaultHostName, hosts=properties.hostNames, endpoint=properties.hostName, tm=properties.dnsConfig.fqdn, sql=properties.fullyQualifiedDomainName, app=properties.configuration.ingress.fqdn, blob=properties.primaryEndpoints.blob, web=properties.primaryEndpoints.web, pna=properties.publicNetworkAccess" -o json | ./bbot.sh cloud mycorp --add
az network list-service-tags --location westeurope -o json | ./bbot.sh cloud mycorp --add   # Azure's address ranges
az network dns record-set list -g GROUP -z ZONE -o json | ./bbot.sh cloud mycorp --add

# Google Cloud
gcloud asset list --organization=ORG_ID --content-type=resource --asset-types=compute.googleapis.com/Instance,compute.googleapis.com/Address,compute.googleapis.com/GlobalAddress,compute.googleapis.com/ForwardingRule,compute.googleapis.com/GlobalForwardingRule,run.googleapis.com/Service,sqladmin.googleapis.com/Instance,dns.googleapis.com/ResourceRecordSet --format=json | ./bbot.sh cloud mycorp --add

# Cloudflare
curl -s -H "Authorization: Bearer $TOKEN" "https://api.cloudflare.com/client/v4/zones/ZONE/dns_records?per_page=5000" | ./bbot.sh cloud mycorp --add
```

The output of an AWS Config aggregator query (`select-aggregate-resource-config`), which covers many accounts at once, is read too. Read-only roles are enough: `SecurityAudit` at AWS, Reader at Azure, `roles/cloudasset.viewer` at Google, and DNS Read at Cloudflare.

Only addresses, host names, types, ids, accounts and regions are kept, in `state/<target>/cloud.json`. TXT records, tags, descriptions and settings can hold secrets and are dropped at once. `--forget` deletes everything.

| Answer | Means |
|---|---|
| In your account | The address, or the name the DNS record points to, is in the export |
| Not in the accounts you exported | It runs at that provider. An account may be missing from the export, or someone else runs it for you |
| Check this DNS record | It points to a provider's host name that your export doesn't have. If nobody owns that name, someone else might claim it |
| Shared | Behind a CDN or similar, where many customers have the same address |
| Unknown | The export has no such things for that provider or region, has more pages, or is over 7 days apart from the scan. The reason is shown |
| Only in your cloud | It is public in the export, but no scan has seen it. The page also says when your scope file doesn't cover it. An export is no permission to scan |

Which provider an address belongs to comes from the lists that AWS, Google and Cloudflare publish, downloaded whole once a week. Azure's has no fixed address, so add it with the command above.

## The page

`./bbot.sh ui` prints a link to a page that only this computer can open.

| View | Shows |
|---|---|
| Exposure | The map and the "Fix first" list. Each band on the map is one discovery step away from your domain; diamonds are issues |
| Assets | Every host with screenshot, software and issues |
| Companies | Domains you may have missed, and the companies behind them |
| Changes | Before and after pictures, and what appeared or vanished |
| Report | The trend, key figures and downloads |

Every profile can be started from here. `full`, and any other profile that is as loud, needs the target's name typed in. Press `/` to search.

**How it is protected.** The page can start scans, so other websites and programs must not be able to use it:

- The server listens on 127.0.0.1 only. In Docker, the port is published on 127.0.0.1 only.
- The link contains a random token, which is exchanged for a cookie that other sites can't send.
- Every change also needs a random key. It reaches the page only through the part of the link after `#`, which browsers never send anywhere.
- Requests with a foreign `Host` or `Origin` are refused. That stops DNS rebinding.
- Text from scans is never treated as HTML. There is no `innerHTML`, and a strict Content-Security-Policy backs that up.

**The API** is what the page uses, and may change between versions:

| Request | Does |
|---|---|
| `GET /api/targets`, `/api/state/<target>`, `/api/affected/<target>?q=` | Read |
| `GET /api/events` | Live updates as server-sent events |
| `GET /export/<target>/<file>`, `/shot/<target>/<scan>/<file>` | Downloads and screenshots |
| `POST /api/scan/<target>`, `/api/verify/<target>/<id>` | Start a job; one at a time |
| `POST /api/issue/<target>/<id>` | `accept`, `reopen`, `assign`, `note`, `close` |
| `POST /api/asset/<target>` | `hosts` with `mine` (`yes`, `no` or empty), `tags` or `forget` |
| `POST /api/company/<target>` | `enter`, `remove` or `import` companies |
| `POST /api/domain/<target>` | Set a suggested domain aside, or restore it |
| `POST /api/stop`, `/api/resume` | Emergency stop |

**The browser code** in `kit/ui/` is plain JavaScript modules and one stylesheet, with no build step: `app.js` (navigation and state), `map.js` (the canvas), `issue.js` (an issue card), `views.js` (assets, changes, report), `companies.js`, `scan.js` (starting and watching), `ui.js` (small helpers), `motion.js` (how things move). The look follows nautical charts: flat depth tints, ruled lines, and magenta for routes and notes. Things have weight: what opens comes out of what you pressed, and what closes drops back there. Colors are variables at the top of `style.css`, one set per theme.

## Report and exports

`./bbot.sh report mycorp` writes a single HTML file without scripts, which prints on one page. The page offers the same report, plus `issues.csv`, `assets.csv` and `issues.json`. Cells that a spreadsheet would run as a formula are made harmless.

## The demo company

`./bbot.sh demo` shows Northwind Robotics, a made-up company with several months of history. `demo.py` writes real scan folders from `demo_story.yml` into a temporary folder, and the normal modules read them. Scans and checks are simulated. Nothing is contacted, and everything is deleted when you quit.

## API keys and secrets

Copy `secrets.example.yml` to `custom_bbot/.config/secrets.yml`. It lists all 22 modules in the `full` profile that accept a key; a test keeps that list in step with the pinned BBOT. `./bbot.sh keys` prints `set`, `missing` or `placeholder` for each, never the value.

Git ignores `custom_bbot/`, `secrets.yml`, `.env` and your scope files.

## Alerts and scheduling

For Slack, set `modules.slack.webhook_url` in `secrets.yml` and add `--alerts`. After the scan, the kit sends one message with the issues that are new or came back, medium severity and up. If there are none, it sends nothing. The kit does this itself, because BBOT's own Slack module would post leaked secrets in full.

**Splunk and Elastic.** Fill in `modules.splunk` or `modules.elastic` in `secrets.yml`, and add `--feed` to a scan. Or run `./bbot.sh feed mycorp` at any time, for example after scans started from the page. It sends what happened to each issue: found, fixed, came back, accepted and so on.

- Each event is sent once per destination. If a server is down, the next feed sends the rest. The first feed sends the whole history.
- Addresses must start with `https://`, and the certificate is always verified. For a certificate from your own CA, mount it with `RECON_DOCKER_ARGS` and set `SSL_CERT_FILE` there.
- For Elastic, use the document address, such as `https://es.example.com:9200/recon-issues/_doc`.
- For any other tool, `./bbot.sh feed mycorp --print` writes all events as JSON lines. Each has an `event_id` to recognize repeats.

BBOT has outputs for these tools too, but they send every raw event, leaked secrets included.

Copy a schedule from `examples/` and adjust the path and target name. Schedule `passive` or `standard`. The gate refuses nuclei without a person present.

## BBOT Server

Optional, for several targets or several people. BBOT Server stores assets and their history behind an API. It is an early release (0.3.2).

```mermaid
flowchart LR
    scan["bbot.sh scan ... --server"] -->|events, with API key| api
    subgraph compose [server/compose.yml]
        api[API] --> redis[(Redis)] --> worker[Worker] --> mongo[(MongoDB)]
        api --> mongo
    end
    bbctl[bbctl or HTTP client] -->|127.0.0.1:8807| api
```

```bash
echo "BBOT_SERVER_API_KEY=$(python3 -c 'import uuid; print(uuid.uuid4())')" > server/.env
docker compose -f server/compose.yml up -d
```

Put the same key in `custom_bbot/.config/secrets.yml`:

```yaml
modules:
  webhook:
    headers:
      x-api-key: <the key from server/.env>
```

Then scan with `--server`, and query with BBOT's `bbctl` or the API documented at <http://127.0.0.1:8807/v1/docs>. The port is open to this machine only. `--server` works by joining the `recon-server` Docker network, so the server must be running first.

## The notebook

`notebooks/bbot_python_api.ipynb` loads the latest scan into pandas using `kit/diff.py`. Without scans of your own it uses the recorded lab scan in `tests/fixtures/`. It also shows how to start a scan from Python through the gate.

## Tests and CI

| Command | Needs | Covers |
|---|---|---|
| `make verify` | `make setup` | Shell lint, `check`, and unit tests against the real BBOT parser |
| `make lab` | Docker | A real scan, start to finish |

`tests/lab.sh` starts web servers on an internal Docker network with no route out, scans them, plants a "forgotten" staging server with an exposed `.git` folder, scans again, and checks that exactly that is reported.

It also breaks an exposure rule, and proves it kept again. Then it closes the finding: a recheck says it is still there, a stopped server does not count as fixed, and after the folder is removed it is proven fixed. Last, it writes the report and opens the page with and without the link.

`.github/workflows/check.yml` runs both on every pull request. Every Monday it also runs `make verify` against the **newest** BBOT. A failure there means the next upgrade needs work; the pinned version is unaffected.

## Common changes

**Upgrade BBOT.** Change `.bbot-version`, then run `make setup verify lab`. If `check` fails, read BBOT's migration notes. If the key template test fails, update `secrets.example.yml`. Update the module counts in the README, here, and in `docs/images/profiles.png`.

**Add a profile.** Create `presets/<name>.yml` in [BBOT's preset format](https://www.blacklanternsecurity.com/bbot/Stable/scanning/presets/). It is available at once as `scan <target> <name>`. Leave out `targets`: the gate would refuse it.

**Add an add-on.** Create `presets/addons/<name>.yml`, then add a flag in `parser()` and its name in `cmd_scan`. If it needs a setting, extend `_require_destinations`.

**Add a gate rule.** Add it to `authorize()` and add the refused case to `tests/test_gate.py`.

**Add advice for a finding.** Add an entry to `kit/playbooks.yml` above the last one. `tests/test_playbook.py` checks its form.

**Add an exposure rule.** Add it to a file in `rules/`, then run `./bbot.sh check`. No code is needed.

**Add a feed.** Write a function in `kit/feeds.py` that returns address, body and headers, and add it to `destinations()` and `send()`.

**Add a check of our own.** Write an async function in `kit/checks.py`, add it to `CHECKS`, and give `health.BLIND` the sentence for when it fails. Return places without an answer as failed.

**Show something new in the page.** Add it to `view.build()` first, then to `kit/ui/`. Build elements with `h()`, never from HTML strings. Try it with `./bbot.sh demo`, in both themes and on a narrow window.

**Compare something new.** Add the event type in `diff.load()`, a field on `Results`, and its name in `KINDS`.

## Troubleshooting

| Message | Meaning |
|---|---|
| `no scope file at targets/x.yml` | Copy `targets/example.yml` and fill it in |
| `authorization ... expired` | Renew the permission, then change `expires` |
| `this scan is 'full' intensity but ...` | Use a quieter profile, or raise `max_intensity` if your permission covers it |
| `invasive modules ... need a person` | Run it at a terminal, not from a schedule or a pipe |
| `-p was given more than once` | Presets can't be added after `--`; make a profile that includes both |
| `outside the scan window` | See `limits` in the scope file |
| `scans are stopped` | Someone pulled the emergency stop. `./bbot.sh resume` |
| `Open the link that ./bbot.sh ui printed` | The page was opened without its link, or the server was restarted |
| `This page is from an earlier start` | The server was restarted. Open the new link |
| `scan ... did not finish` | See `scan.log` in the scan folder. A module that needs the internet may have failed to start |
| `network recon-server not found` | Start BBOT Server before using `--server` |

## Upgrading from the first version

- `./bbot.sh -t example.com -p ...` is replaced by a scope file and `./bbot.sh scan <target>`.
- The two original presets still exist as profiles: `subdomain-web-nuclei` and `subdomain-screenshot-portscan`. Both need `max_intensity: full`.
- There is no image to build. BBOT's published image is used, at the version in `.bbot-version`.
- Your `custom_bbot/` folder, keys and old results stay where they are. You can delete the old `tools`, `cache`, `lib` and `temp` folders inside `custom_bbot/.bbot/`.

## Known limits

- The gate prevents mistakes; it is not a security boundary. Anyone who can edit the scope file or run BBOT directly can go around it.
- It checks module flags, scope and speed settings, not every BBOT option.
- Extra options such as `-- -om slack` use BBOT's own outputs, which the kit doesn't mask.
- The kit hides secrets in the page, the terminal, exports and alerts. BBOT's own files in the scan folder still contain them in full, so protect `custom_bbot/`.
- The page has no user accounts. It is for one person on one computer.
- Matching a CVE to a product works for CVEs on the KEV list. For others, only what a scan reported can be matched.
- A site that stops accepting connections isn't suggested for shutdown until its name stops resolving.
- `retirejs` needs `raw.githubusercontent.com`. If it is unreachable, BBOT ends the `standard` or `full` scan.
- The cloud commands follow the providers' documentation and were tested with sample output, not with real accounts. An account you never export can't be noticed; its systems show as "not in the accounts you exported".
- Slack, Splunk and Elastic delivery and scans over the public internet have not been tested as part of this repo. The lab covers the rest offline.
