# Documentation

How every part of this repo works and how the parts connect. For a first scan, read the [README](README.md). For making changes, also read [AGENTS.md](AGENTS.md).

- [The idea](#the-idea)
- [Map of the repo](#map-of-the-repo)
- [What happens during a scan](#what-happens-during-a-scan)
- [Scope files](#scope-files)
- [The gate](#the-gate)
- [Profiles and add-ons](#profiles-and-add-ons)
- [The container](#the-container)
- [Results and comparison](#results-and-comparison)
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

1. **Permission.** A scan can't start without a scope file that says who allowed it, until when, and how intrusive it may be.
2. **Repeatability.** A pinned BBOT version and named profiles, so two scans can be compared.
3. **Change.** Each scan is compared with the previous one.

It deliberately contains no scanning code, database or dashboard.

## Map of the repo

| Path | Role | Used by |
|---|---|---|
| `bbot.sh` | Entry point. Starts the container; contains no scan logic | You, cron, systemd |
| `.bbot-version` | The one place the BBOT version is set | `bbot.sh`, `Makefile`, `tests/lab.sh` |
| `kit/__main__.py` | Command line: `scan`, `check`, `keys`, `diff` | `bbot.sh` |
| `kit/scope.py` | Loads and validates scope files | gate, `check` |
| `kit/gate.py` | Resolves BBOT's real settings and compares them with the scope | `scan`, `check`, `keys` |
| `kit/diff.py` | Reads `output.json` and compares scans | `scan`, `diff`, notebook |
| `kit/check.py` | Validates all presets and scope files | `check`, tests |
| `kit/keys.py` | Reports which API keys are set | `keys`, tests |
| `presets/*.yml` | Profiles: what a scan does | `scan` |
| `presets/addons/*.yml` | Outputs added on top of a profile | `scan` |
| `targets/*.yml` | Scope files; git-ignored except `example` and `lab` | `scan`, `check` |
| `secrets.example.yml` | Template for keys and destinations | You copy it |
| `custom_bbot/` | Keys and results; git-ignored, created on first run | container |
| `server/compose.yml` | Optional BBOT Server | `--server` |
| `examples/` | cron and systemd schedules | You copy them |
| `notebooks/` | Loading results into pandas | You |
| `tests/` | Unit tests, `lab.sh` end-to-end test, recorded lab scan | `make`, CI |

```mermaid
flowchart TD
    main["__main__.py<br/>command line"] --> scope["scope.py<br/>what is permitted"]
    main --> gate["gate.py<br/>may this scan start?"]
    main --> diff["diff.py<br/>what changed?"]
    main --> check["check.py"]
    main --> keys["keys.py"]
    gate --> scope
    check --> gate
    check --> scope
    keys --> gate
    gate --> bbot[["BBOT's own preset parser"]]
```

`scope.py` and `diff.py` don't import BBOT, so their tests need no scanner.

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

In detail, `cmd_scan` in `kit/__main__.py`:

1. Loads the scope file and finds `presets/<profile>.yml`.
2. Names the scan `<target>.<profile>.<YYYYMMDD-HHMMSS>` (UTC). Comparisons depend on this format.
3. Writes the part of the scope BBOT understands to a temporary preset.
4. Builds one argument list: profile, `reports` add-on, optional add-ons, scope preset, your extra options.
5. Passes that list through the gate, then to BBOT unchanged.
6. Reads `output.json` to see if the scan really finished. BBOT can exit with 0 after a failed start, so its exit code alone isn't trusted.
7. Compares with the previous finished scan of the same target and profile.

Exit codes: 0 success, 1 refused or failed, 2 wrong usage, 130 stopped with Ctrl+C.

At a terminal, the kit asks you to press Enter before BBOT starts. Without one, as in cron, or with `-- -y`, it starts straight away. BBOT itself runs detached from the keyboard, because its own prompt can stay invisible and look like a hang. Ctrl+C still stops a scan.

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
| `strict_scope` | no | `true` limits the scan to the exact names listed |
| `description` | no | For you |

Unknown keys are errors, so a typo such as `blacklst` can't silently drop an exclusion. Networks wider than /16 (IPv4) or /48 (IPv6) are refused, as are wildcards, URLs and bare names such as `com`.

BBOT rejects unknown preset keys, so `authorization` never reaches it. `Scope.as_preset()` passes on only targets, blacklist and strictness, which BBOT enforces during the scan.

## The gate

`gate.authorize()` compares the **resolved** configuration with the scope file. It uses BBOT's own parser to resolve the arguments, so it sees what BBOT will do however the setting got there: an abbreviated option, a profile with its own targets, or a `-c` override.

A scan is refused if:

- the authorization has expired
- the targets differ from the scope file, or there are extra seeds
- a blacklist entry from the scope file is missing
- `scope.search_distance` is above 0
- `strict_scope` is set but turned off
- its intensity is above `max_intensity`
- invasive modules (nuclei) are enabled and nobody is at the terminal
- the scan name was changed

![Three refused scans](docs/images/refusals.png)

**Intensity** comes from BBOT's module flags: any `loud` or `invasive` module makes a scan `full`; otherwise any `active` module makes it `standard`; otherwise it is `passive`.

## Profiles and add-ons

| Profile | Built from | Modules in 3.1.1 |
|---|---|---|
| `passive` | `subdomain-enum`, passive modules only, minus loud | 38 |
| `standard` | `subdomain-enum`, `web`, `web-screenshots`, minus loud and invasive | 58 |
| `full` | `standard`'s presets without the filter, plus `nuclei` and `portscan` | 65 |
| `lab` | `http`, `git`, `gowitness`; works offline | 4 |
| `subdomain-web-nuclei` | Original preset, repaired for BBOT 3 | 63 |
| `subdomain-screenshot-portscan` | Original preset | 50 |

`check` verifies that `passive`, `standard` and `full` still have the intensity they are named after. If a BBOT release re-flags a module, the check fails instead of the profile quietly getting louder.

![Output of bbot.sh check](docs/images/check.png)

| Add-on | When | Effect |
|---|---|---|
| `addons/reports` | always | Subdomain list, asset spreadsheet, web report, SQLite |
| `addons/alerts` | `--alerts` | Slack message per finding, medium severity and up |
| `addons/server` | `--server` | Every event to BBOT Server |

## The container

`bbot.sh` runs `blacklanternsecurity/bbot:<version>-full` and mounts:

| On your machine | In the container | |
|---|---|---|
| `custom_bbot/.bbot/scans` | `/root/.bbot/scans` | results |
| `custom_bbot/.config` | `/root/.config/bbot` | keys and settings |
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
| `preset.yml`, `scan.log`, `debug.log` | What ran, and what happened |

![A BBOT web report from the test lab](docs/images/web-report.png)

`diff.py` compares in-scope hosts (`DNS_NAME`), open ports (`OPEN_TCP_PORT`) and findings (`FINDING`), under two rules:

- **Only finished scans count.** Otherwise everything an interrupted scan missed would look as if it had vanished.
- **Only the same profile is compared.** A standard scan sees more than a passive one, and that isn't a change in the target.

"Gone" means not seen this time. Third-party sources come and go, so check before you conclude that a host was removed.

Scans are kept until you delete them. BBOT's own cleanup only removes scans with its random `word_word` names.

## API keys and secrets

Copy `secrets.example.yml` to `custom_bbot/.config/secrets.yml`. It lists all 22 modules in the `full` profile that accept a key; a test keeps that list in step with the pinned BBOT. `./bbot.sh keys` prints `set`, `missing` or `placeholder` for each, never the value.

Git ignores `custom_bbot/`, `secrets.yml`, `.env` and your scope files.

## Alerts and scheduling

For Slack, set `modules.slack.webhook_url` in `secrets.yml` and add `--alerts`. BBOT alerts on every finding of every scan, not only on new ones; use `changes.md` for what is new. Discord and Teams work the same way: copy `addons/alerts.yml` and change the module name.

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

![The lab test passing nine checks](docs/images/lab-test.png)

`.github/workflows/check.yml` runs both on every pull request. Every Monday it also runs `make verify` against the **newest** BBOT. A failure there means the next upgrade needs work; the pinned version is unaffected.

## Common changes

**Upgrade BBOT.** Change `.bbot-version`, then run `make setup verify lab`. If `check` fails, read BBOT's migration notes. If the key template test fails, update `secrets.example.yml`. Update the module counts in the README, here, and in `docs/images/profiles.png`.

**Add a profile.** Create `presets/<name>.yml` in [BBOT's preset format](https://www.blacklanternsecurity.com/bbot/Stable/scanning/presets/). It is available at once as `scan <target> <name>`. Leave out `targets`: the gate would refuse it.

**Add an add-on.** Create `presets/addons/<name>.yml`, then add a flag in `parser()` and its name in `cmd_scan`. If it needs a setting, extend `_require_destinations`.

**Add a gate rule.** Add it to `authorize()` and add the refused case to `tests/test_gate.py`.

**Compare something new.** Add the event type in `diff.load()`, a field on `Results`, and its name in `KINDS`.

## Troubleshooting

| Message | Meaning |
|---|---|
| `no scope file at targets/x.yml` | Copy `targets/example.yml` and fill it in |
| `authorization ... expired` | Renew the permission, then change `expires` |
| `this scan is 'full' intensity but ...` | Use a quieter profile, or raise `max_intensity` if your permission covers it |
| `invasive modules ... need a person` | Run it at a terminal, not from a schedule or a pipe |
| `-p was given more than once` | Presets can't be added after `--`; make a profile that includes both |
| `scan ... did not finish` | See `scan.log` in the scan folder. A module that needs the internet may have failed to start |
| `network recon-server not found` | Start BBOT Server before using `--server` |

## Upgrading from the first version

- `./bbot.sh -t example.com -p ...` is replaced by a scope file and `./bbot.sh scan <target>`.
- The two original presets still exist as profiles: `subdomain-web-nuclei` and `subdomain-screenshot-portscan`. Both need `max_intensity: full`.
- There is no image to build. BBOT's published image is used, at the version in `.bbot-version`.
- Your `custom_bbot/` folder, keys and old results stay where they are. You can delete the old `tools`, `cache`, `lib` and `temp` folders inside `custom_bbot/.bbot/`.

## Known limits

- The gate prevents mistakes; it is not a security boundary. Anyone who can edit the scope file or run BBOT directly can go around it.
- It checks module flags and scope settings, not every BBOT option. For example, `-c` can still raise request rates.
- Slack delivery and scans over the public internet have not been tested as part of this repo. The lab covers the rest offline.
- There is no license yet, so others have no stated right to reuse the code.
