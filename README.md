# recon-recursion

[![check](https://github.com/iukea1/recon-recursion/actions/workflows/check.yml/badge.svg)](https://github.com/iukea1/recon-recursion/actions/workflows/check.yml)

**See everything your company exposes to the internet, where it came from, and how to close it.**

![A tour of the interface: opening an exposure, checking that it is fixed, comparing a website before and after, browsing assets and reading the report](docs/images/tour.gif)

Give it a domain you're allowed to test. It finds the servers, websites and services behind that domain, the way an attacker would. Then it ranks what to fix first and remembers every exposure until a new scan proves that it's gone.

It runs on your own machine, and your results stay there.

## Try it in one minute

You need [Docker](https://docs.docker.com/get-docker/). This opens a made-up company, so nothing gets scanned. The first start downloads about 1.1 GB.

```bash
git clone https://github.com/iukea1/recon-recursion.git
cd recon-recursion
./bbot.sh demo
```

Open the link it prints.

## Features

Click a picture for details.

### Know what you have

| | |
|---|---|
| [![Asset inventory](docs/images/ui-assets.png)](docs/asset-inventory.md)<br>**[Asset inventory](docs/asset-inventory.md)**<br>Every system as a screenshot, and which ones you could shut down | [![Confirm and tag assets](docs/images/ui-asset.png)](docs/confirm-assets.md)<br>**[Confirm and tag assets](docs/confirm-assets.md)**<br>Say what is yours, tag it, and scan it again every time |
| [![Companies and acquisitions](docs/images/ui-companies.png)](docs/companies.md)<br>**[Companies and acquisitions](docs/companies.md)**<br>What you own, what you bought, and the domains nobody watches | [![Cloud match](docs/images/ui-cloud.png)](docs/cloud-match.md)<br>**[Cloud match](docs/cloud-match.md)**<br>Systems that are in none of your cloud accounts |

### Fix what matters

| | |
|---|---|
| [![Exposure map and priorities](docs/images/ui-map.png)](docs/exposure-map.md)<br>**[Exposure map and priorities](docs/exposure-map.md)**<br>Where each exposure came from, and what to fix first | [![Fix it and prove it](docs/images/ui-fixed.png)](docs/fix-and-prove.md)<br>**[Fix it and prove it](docs/fix-and-prove.md)**<br>Steps to close it, and a check that proves the fix |
| [![Are we affected?](docs/images/ui-affected.png)](docs/affected.md)<br>**[Are we affected?](docs/affected.md)**<br>Search your systems for a CVE or product | [![Your own rules](docs/images/ui-rule.png)](docs/exposure-rules.md)<br>**[Your own rules](docs/exposure-rules.md)**<br>Say what must never be on the internet |
| [![Worse together](docs/images/ui-paths.png)](docs/attack-paths.md)<br>**[Worse together](docs/attack-paths.md)**<br>Small problems that add up to a big one | [![Owners and tickets](docs/images/ui-owner.png)](docs/owners-and-tickets.md)<br>**[Owners and tickets](docs/owners-and-tickets.md)**<br>Each problem to its team, in Jira, ServiceNow or GitHub |

### Stay on top of it

| | |
|---|---|
| [![Changes between scans](docs/images/ui-changes.png)](docs/changes.md)<br>**[Changes between scans](docs/changes.md)**<br>What appeared, vanished or looks different | [![Reports and exports](docs/images/ui-report.png)](docs/reports.md)<br>**[Reports and exports](docs/reports.md)**<br>One page for management, and CSV or JSON for the rest |
| [![Audit evidence](docs/images/ui-audit.png)](docs/audit-evidence.md)<br>**[Audit evidence](docs/audit-evidence.md)**<br>What you found and closed, for PCI DSS, ISO 27001 and SOC 2 | [![Scan safely](docs/images/ui-scan.png)](docs/scanning.md)<br>**[Scan safely](docs/scanning.md)**<br>Permission, hours, speed and an emergency stop |
| **[Alerts, feeds and schedules](docs/alerts.md)**<br>Slack, Splunk, Elastic and cron<br><br>**[API keys](docs/api-keys.md)**<br>Find more with keys for public sources<br><br>**[GitHub Action](docs/github-action.md)**<br>Scan every night, with results in the Security tab || [![Ask your results](docs/images/ui-ask.png)](docs/analyst.md)<br>**[Ask your results](docs/analyst.md)**<br>A model on your own computer answers |

It also works in dark mode and [on a phone-sized screen](docs/images/ui-phone.png).

## What it finds

| | Examples | From profile |
|---|---|---|
| **Forgotten systems** | Subdomains from certificate logs, DNS and over 20 public sources | `passive` |
| **Email and brand risks** | Missing protection against fake mail, lookalike domains | `passive` |
| **Websites** | Screenshots, technologies, expiring certificates | `standard` |
| **Exposed data** | Public cloud storage, open `.git` folders | `standard` |
| **Weak spots** | Subdomain takeovers, outdated JavaScript libraries, known keys | `standard` |
| **Leaked secrets** | API keys and passwords in pages and code | `full` |
| **Open ports** | The 100 most common ports on each host | `full` |
| **Known vulnerabilities** | Checked with [nuclei](https://github.com/projectdiscovery/nuclei) templates | `full` |

It works without any API keys, and finds more with them.

## Scan your own systems

**1. Write down your permission.** The scope file says who allowed the scan, until when, and what is off limits.

```bash
cp targets/example.yml targets/mycorp.yml    # then edit it
```

**2. Open the app** and press **Scan**.

```bash
./bbot.sh ui
```

![Choosing how loud a scan is](docs/images/ui-scan.png)

**3. Scan again later** to see what changed. You can [schedule it](docs/alerts.md#scan-on-a-schedule), or let [GitHub run it](docs/github-action.md).

> [!IMPORTANT]
> Only scan systems you own or have written permission to test. The scope file records that permission. It does not replace it.

### Choose how loud to be

![Modules per profile: passive 38, standard 59, full 67, colored by how intrusive they are](docs/images/profiles.png)

A full scan can cause side effects. It needs `max_intensity: full` in the scope file and a person who confirms it. [More about profiles](docs/scanning.md#profiles-and-add-ons)

### Stay in control

- **Set hours and speed.** Scan only at night, at a speed your servers can handle.
- **Stop at any time.** One button, or `./bbot.sh stop`, ends the scan and blocks new ones.
- **Watch your suppliers.** Mark a scope file as `kind: supplier`, and only public sources are used.
- **Know the blind spots.** If a source fails, the app tells you what the scan may have missed.

## How it works

![Scope file, safety gate, BBOT scan and register, used through a web page, the command line, reports and Slack](docs/images/how-it-works.png)

Scanning is done by [BBOT](https://github.com/blacklanternsecurity/bbot), an open-source scanner in which each discovery becomes a new lead. This project adds permission checks, memory, priorities, proof of fixes and the app.

## Commands

Everything also works without the app.

| Command | What it does |
|---|---|
| `./bbot.sh ui` | Open the app |
| `./bbot.sh scan mycorp standard` | Scan. Add `--dry-run` to only check whether it's allowed |
| `./bbot.sh issues mycorp` | [List what to fix](docs/exposure-map.md), most urgent first |
| `./bbot.sh ask mycorp "What changed?"` | [Ask a model on your computer](docs/analyst.md) about the results |
| `./bbot.sh verify mycorp <issue>` | [Check whether one issue is fixed](docs/fix-and-prove.md) |
| `./bbot.sh affected mycorp CVE-2021-41773` | [Search saved scans](docs/affected.md) for a CVE or product |
| `./bbot.sh family mycorp "My Company"` | [List the companies](docs/companies.md) yours owns, and domains that may be yours |
| `./bbot.sh family mycorp --import < list.csv` | [Enter your own acquisitions](docs/companies.md). `--enter` adds a single one |
| `./bbot.sh assets mycorp <host> --confirm --tag Berlin` | [Confirm and tag an asset](docs/confirm-assets.md). Without a host, list them all |
| `... \| ./bbot.sh cloud mycorp --add` | [Compare what is exposed](docs/cloud-match.md) with your cloud accounts |
| `./bbot.sh report mycorp` | [Write the one-page report](docs/reports.md) |
| `./bbot.sh feed mycorp` | [Send issue changes](docs/alerts.md) to Splunk or Elastic. Add `--print` for JSON |
| `./bbot.sh paths mycorp` | [Show problems that are worse together](docs/attack-paths.md) |
| `./bbot.sh owners mycorp "*.shop.mycorp.com" "Payments"` | [Say who closes what](docs/owners-and-tickets.md) |
| `./bbot.sh tickets mycorp --min 60 --update` | [Open and update tickets](docs/owners-and-tickets.md) in Jira, ServiceNow or GitHub |
| `./bbot.sh evidence mycorp --csv` | [Write audit evidence](docs/audit-evidence.md) |
| `./bbot.sh diff mycorp` | [Compare the last two scans](docs/changes.md) |
| `./bbot.sh stop` and `resume` | [Block all scans](docs/scanning.md), and allow them again |
| `./bbot.sh check` and `keys` | Check your scope files and rules, and see which [API keys](docs/api-keys.md) are set |

## Learn more

- **[docs/](docs/README.md)**: one page per feature
- **[DOCUMENTATION.md](DOCUMENTATION.md)**: how the parts connect, and [troubleshooting](DOCUMENTATION.md#troubleshooting)
- **[AGENTS.md](AGENTS.md)**: rules and commands for AI coding agents
- **Contributing**: run `make setup` once and `make verify` before each commit

## License

[MIT](LICENSE). BBOT is a separate project with its own license. The app's font, Archivo, is under the [SIL Open Font License](kit/ui/fonts/LICENSE).
