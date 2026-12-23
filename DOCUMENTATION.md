# Documentation

How the parts of this repo connect. To learn what a feature does, open its page under [docs/](docs/README.md). For a first scan, read the [README](README.md). For making changes, also read [AGENTS.md](AGENTS.md).

- [The idea](#the-idea)
- [Features](#features)
- [Map of the repo](#map-of-the-repo)
- [What happens during a scan](#what-happens-during-a-scan)
- [The gate](#the-gate)
- [The container](#the-container)
- [Results and comparison](#results-and-comparison)
- [Checks of our own](#checks-of-our-own)
- [The page](#the-page)
- [The demo company](#the-demo-company)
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

## Features

Each feature has its own page, with how to use it and how it decides:

- [Exposure map and priorities](docs/exposure-map.md)
- [Fix it and prove it](docs/fix-and-prove.md)
- [Worse together](docs/attack-paths.md)
- [Owners and tickets](docs/owners-and-tickets.md)
- [Changes between scans](docs/changes.md)
- [Asset inventory](docs/asset-inventory.md)
- [Confirm and tag assets](docs/confirm-assets.md)
- [Are we affected?](docs/affected.md)
- [Companies and acquisitions](docs/companies.md)
- [Cloud match](docs/cloud-match.md)
- [Your own rules](docs/exposure-rules.md)
- [Reports and exports](docs/reports.md)
- [Ask your results](docs/analyst.md)
- [Audit evidence](docs/audit-evidence.md)
- [Alerts, feeds and schedules](docs/alerts.md)
- [GitHub Action](docs/github-action.md)
- [Scan safely](docs/scanning.md)
- [API keys](docs/api-keys.md)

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
| `kit/kinds.py`, `kit/kinds.yml` | What sort of problem an issue is, which ones are worse together, and the audit controls they touch |
| `kit/owners.py` | Which team closes what |
| `kit/tickets.py` | Tickets in Jira, ServiceNow and GitHub |
| `kit/analyst.py` | Answers questions with a model on this computer, and checks the answers against the register |
| `action.yml` | The GitHub Action. It only calls `bbot.sh` |
| `kit/report.py`, `kit/exports.py` | Printable report; CSV, JSON, audit evidence and SARIF for GitHub |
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

`scanner.verify` takes the same route for a single issue; see [From finding to fixed](docs/fix-and-prove.md).

Exit codes: 0 success, 1 refused or failed, 2 wrong usage, 130 stopped with Ctrl+C.

At a terminal, the kit asks you to press Enter before BBOT starts. Without one, as in cron, with `-- -y`, or from the page, it starts straight away. BBOT itself runs detached from the keyboard, because its own prompt can stay invisible and look like a hang. Ctrl+C still stops a scan.

## The gate

`gate.authorize()` compares the **resolved** configuration with the scope file. It uses BBOT's own parser to resolve the arguments, so it sees what BBOT will do however the setting got there: an abbreviated option, a profile with its own targets, or a `-c` override.

A scan is refused if:

- the authorization has expired, scans are stopped, or it is outside the allowed hours
- the targets differ from the scope file
- it would start anywhere else than at those targets and at [confirmed assets](docs/confirm-assets.md) that the scope file covers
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

## Checks of our own

| Check | Finds | Contacts |
|---|---|---|
| `email` | Missing or weak SPF and DMARC, so that others can send mail in your name | DNS only |
| `lookalike` | Registered domains that look like yours, such as `examp1e.com` | DNS only |
| `certificate` | Expired, soon expiring or wrong certificates | Your servers, in `standard` and `full` |

Each check has 150 seconds. Anything without a clear answer is reported as failed, never as "no problem", and can't close an issue.

Together with BBOT's modules, the kit covers leaked secrets (`trufflehog`, `badsecrets`), outdated JavaScript libraries (`retirejs`) and exposed `.git` folders (`git`).

`playbooks.yml` holds the texts for closing a finding. Each entry has a pattern, a title that says what to do, the risk in one sentence, steps, the team it usually belongs to, and the usual effort. The first match wins, and the last entry matches everything.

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
| `POST /api/owner/<target>` | `what` (host, pattern or tag) and `owner`; an empty owner removes the rule |
| `POST /api/ask/<target>` | `question`, optional `issue` and `earlier` questions with answers. Answers in JSON lines while the model writes; one question at a time |
| `POST /api/ticket/<target>/<id>` | Open a ticket, or update the one there is |
| `POST /api/domain/<target>` | Set a suggested domain aside, or restore it |
| `POST /api/stop`, `/api/resume` | Emergency stop |

**The browser code** in `kit/ui/` is plain JavaScript modules and one stylesheet, with no build step: `app.js` (navigation and state), `map.js` (the canvas), `issue.js` (an issue card), `views.js` (assets, changes, report), `companies.js`, `scan.js` (starting and watching), `ui.js` (small helpers), `motion.js` (how things move). The look follows nautical charts: flat depth tints, ruled lines, and magenta for routes and notes. Things have weight: what opens comes out of what you pressed, and what closes drops back there. Colors are variables at the top of `style.css`, one set per theme.

## The demo company

`./bbot.sh demo` shows Northwind Robotics, a made-up company with several months of history. `demo.py` writes real scan folders from `demo_story.yml` into a temporary folder, and the normal modules read them. Scans and checks are simulated. Nothing is contacted, and everything is deleted when you quit.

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
- Tickets were tested with stand-ins for Jira, ServiceNow and GitHub, and CI runs the GitHub Action only as a dry run. The cache and the upload to the Security tab have not been tried on a real repository.
- The analyst was tested with Ollama and small models on Linux, without a graphics card, in and outside the container. Mac and Windows were not tried. Its checks catch false "fixed" claims and made-up names, not every wrong sentence.
- Attack paths come from six simple patterns. They miss most of what a skilled attacker would combine.
- Slack, Splunk and Elastic delivery and scans over the public internet have not been tested as part of this repo. The lab covers the rest offline.
