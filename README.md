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

## What you can do with it

### Fix the right thing first

The map puts your domain in the center. Each band outward is one more step an attacker takes to find something, and each diamond is an exposure. The list beside it gives every exposure a score from 0 to 100, based on how bad it is and whether attackers already use it.

![The exposure map with a ranked list of what to fix first](docs/images/ui-map.png)

### See where it came from and how to close it

Open an exposure to draw the route that led to it. The card gives you the risk in one line and the steps to close it. Assign it, accept the risk until a date, or copy it as a ticket.

![An open exposure: its path on the map, its risk and the steps to close it](docs/images/ui-issue.png)

### Prove that it's fixed

**Check if fixed** scans only that one spot again. An exposure counts as fixed when the place answered and the problem was gone. A server that doesn't answer is not proof.

![An exposure marked as proven fixed after a new check](docs/images/ui-fixed.png)

### Notice what changed

Every scan is compared with the one before. Drag across a website to see it before and after. New login pages and possible defacements are flagged.

![Websites before and after, with new and missing hosts below](docs/images/ui-changes.png)

### Find what you forgot

Browse everything you own as screenshots. Parked, broken and abandoned systems are listed as things you could shut down.

![A wall of website screenshots with scores and technologies](docs/images/ui-assets.png)

### Answer "are we affected?"

A new vulnerability is in the news. Type its CVE number or a product name, and see which of your systems may have it. It searches saved scans, so nothing is scanned.

![Search results for a CVE: likely affected systems and ones worth checking](docs/images/ui-affected.png)

### Find companies and domains you forgot

Enter your acquisitions, import them from a spreadsheet, or name your company once and let the kit look them up. It lists what you own, what it sold, and the domains that may be yours but no scan covers. The lookup reads a public list as a whole, so nobody learns who you are looking at. Nothing is scanned until you give permission.

![Domains that may belong to subsidiaries, with the evidence, above the tree of companies](docs/images/ui-companies.png)

![A form for a company's name, domains, dates and owner](docs/images/ui-company.png)

[How it decides](DOCUMENTATION.md#companies-you-own)

### Confirm what is yours

Tag assets and confirm the ones you own. Clear cases are verified for you, with the evidence. The next scan starts at all of them, so a known system isn't lost when a public source forgets it.

![An asset with its tags, the question whether it is yours, and how sure the app is](docs/images/ui-asset.png)

Only assets inside your scope file are scanned. The rest are tracked until you have permission. [How it scores](DOCUMENTATION.md#your-assets)

### Compare with your cloud

Systems that run at a cloud provider but in none of your accounts, and systems in your accounts that no scan has seen. Works with AWS, Azure, Google Cloud and Cloudflare. The kit never gets a key: you run a read-only command and pipe in its output.

![A staging shop that runs at AWS, but not in the exported accounts](docs/images/ui-cloud.png)

[Export commands](DOCUMENTATION.md#cloud-match)

### Set your own rules

Say what must never be on the internet, such as databases, remote desktops or admin tools. Six rules are included, and a new one is a few lines of text. A broken rule becomes an exposure with your own steps to close it.

![An admin tool that breaks a rule, with its route on the map and the steps to close it](docs/images/ui-rule.png)

```yaml
test-system:
  title: Hide the test system
  risk: Test systems are often unpatched and hold copies of real data.
  severity: LOW
  when: {host: '^(dev|test|staging)[.-]'}
  steps:
    - Allow access only through the VPN.
```

[How rules work](DOCUMENTATION.md#exposure-rules)

### Show progress to management

See the trend, the time it takes to fix things and what was proven fixed. Export a one-page report, or the data as CSV or JSON.

| In the app | The one-page report |
|---|---|
| ![Report view with a trend chart and key figures](docs/images/ui-report.png) | ![Printable one-page executive report](docs/images/report.png) |

### Feed your security tools

Get new exposures in Slack. Send every change, from found to fixed, to Splunk or Elastic, or print it as JSON for anything else. Leaked secrets are masked first. [Set it up](DOCUMENTATION.md#alerts-and-scheduling)

### Use it your way

| Dark mode | On a phone-sized screen |
|---|---|
| ![The same map in dark mode](docs/images/ui-dark.png) | ![The map and fix list on a small screen](docs/images/ui-phone.png) |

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

**3. Scan again later** to see what changed. You can [schedule it](DOCUMENTATION.md#alerts-and-scheduling).

> [!IMPORTANT]
> Only scan systems you own or have written permission to test. The scope file records that permission. It does not replace it.

### Choose how loud to be

![Modules per profile: passive 38, standard 59, full 67, colored by how intrusive they are](docs/images/profiles.png)

A full scan can cause side effects. It needs `max_intensity: full` in the scope file and a person who confirms it.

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
| `./bbot.sh issues mycorp` | List what to fix, most urgent first |
| `./bbot.sh verify mycorp <issue>` | Check whether one issue is fixed |
| `./bbot.sh affected mycorp CVE-2021-41773` | Search saved scans for a CVE or product |
| `./bbot.sh family mycorp "My Company"` | List the companies yours owns, and domains that may be yours |
| `./bbot.sh family mycorp --import < list.csv` | Enter your own acquisitions. `--enter` adds a single one |
| `./bbot.sh assets mycorp <host> --confirm --tag Berlin` | Confirm and tag an asset. Without a host, list them all |
| `... \| ./bbot.sh cloud mycorp --add` | Compare what is exposed with your cloud accounts |
| `./bbot.sh report mycorp` | Write the one-page report |
| `./bbot.sh feed mycorp` | Send issue changes to Splunk or Elastic. Add `--print` for JSON |
| `./bbot.sh diff mycorp` | Compare the last two scans |
| `./bbot.sh stop` and `resume` | Block all scans, and allow them again |
| `./bbot.sh check` and `keys` | Check your scope files and rules, and see which [API keys](DOCUMENTATION.md#api-keys-and-secrets) are set |

## Learn more

- **[DOCUMENTATION.md](DOCUMENTATION.md)**: how every part works, [scheduling](DOCUMENTATION.md#alerts-and-scheduling) and [troubleshooting](DOCUMENTATION.md#troubleshooting)
- **[AGENTS.md](AGENTS.md)**: rules and commands for AI coding agents
- **Contributing**: run `make setup` once and `make verify` before each commit

## License

[MIT](LICENSE). BBOT is a separate project with its own license. The app's font, Archivo, is under the [SIL Open Font License](kit/ui/fonts/LICENSE).
