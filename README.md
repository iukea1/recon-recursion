![recon-recursion: give it one domain and it finds subdomains, open ports, websites, exposed data, takeover risks and vulnerabilities, then shows what changed on the next scan](docs/images/hero.png)

[![check](https://github.com/iukea1/recon-recursion/actions/workflows/check.yml/badge.svg)](https://github.com/iukea1/recon-recursion/actions/workflows/check.yml)

**recon-recursion maps an organization's attack surface from the outside, the way an attacker would see it.** Start with a domain you're allowed to test. It finds the hosts, websites and services behind it, points out what looks risky, and tells you what is new each time you scan again.

Use it to:

- **Find what you forgot.** Old staging servers, stray subdomains and storage buckets nobody remembers.
- **Watch for changes.** Scan every night and read a short list of differences, not a full report.
- **Start a penetration test or bug bounty** with a full map, inside a written scope.

It runs on [BBOT](https://github.com/blacklanternsecurity/bbot), an open-source scanner that works recursively: each thing it finds becomes a new lead to follow. This project adds safe scan profiles, scope enforcement and change tracking, all in Docker.

## What it finds

| | Examples | From profile |
|---|---|---|
| 🌐 **Subdomains** | From certificate logs, DNS records and over 20 public sources | `passive` |
| 📇 **Public traces** | Email addresses, code repositories, Postman workspaces, archived URLs | `passive` |
| 🖥️ **Live websites** | Screenshots, page titles, technologies in use | `standard` |
| 🪣 **Exposed data** | Amazon, Google, Azure and Firebase storage, open `.git` folders | `standard` |
| ⚠️ **Weak spots** | Subdomain takeovers, DNS zone transfers, known or weak secrets | `standard` |
| 🔌 **Open ports** | The 100 most common ports on each host | `full` |
| 🐞 **Known vulnerabilities** | Checked with [nuclei](https://github.com/projectdiscovery/nuclei) templates | `full` |

Some sources need a free or paid API key. It works without any, and finds more with them.

## What you get

This is a real second scan of the built-in test lab, after a "forgotten" staging server was added:

![Scan output listing a new host, a new port and an exposed .git folder on staging.lab.test](docs/images/changes.png)

Every scan also saves a subdomain list, a spreadsheet of all assets, a web report and a SQLite database. From `standard` up, you also get page screenshots.

## Quick start

You need [Docker](https://docs.docker.com/get-docker/). The first run downloads about 1.1 GB.

**1. Get the project and describe your target.** The scope file says who gave permission, until when, and what is off limits.

```bash
git clone https://github.com/iukea1/recon-recursion.git
cd recon-recursion
cp targets/example.yml targets/mycorp.yml    # then edit it
```

**2. Scan.**

```bash
./bbot.sh scan mycorp            # quiet: public sources and DNS only
./bbot.sh scan mycorp standard   # adds websites, screenshots and exposed data
```

**3. Scan again later** to see what changed. Results are in `custom_bbot/.bbot/scans/`.

> [!IMPORTANT]
> Only scan systems you own or have written permission to test. The scope file records that permission. It does not replace it.

## Choose how loud to be

![Modules per profile: passive 38, standard 58, full 65, colored by how intrusive they are](docs/images/profiles.png)

| Profile | Good for |
|---|---|
| `passive` (default) | Nightly runs, and a first look at a target |
| `standard` | Regular checks of your own systems |
| `full` | Penetration tests. Needs `max_intensity: full` in the scope file and a person at the terminal |

## How it works

![Four steps: scope file, safety gate, BBOT scan, comparison. Results go to CSV, SQLite, a web report, screenshots, and optionally Slack and BBOT Server](docs/images/how-it-works.png)

The safety gate reads the settings BBOT will really use. An expired permission, an extra target or a module that is too loud stops the scan before any traffic is sent.

## More commands

| Command | What it does |
|---|---|
| `./bbot.sh diff mycorp` | Compare the last two scans |
| `./bbot.sh scan mycorp --dry-run` | Check whether a scan is allowed, without scanning |
| `./bbot.sh scan mycorp --alerts` | Send findings to Slack |
| `./bbot.sh scan mycorp --server` | Send results to [BBOT Server](DOCUMENTATION.md#bbot-server) |
| `./bbot.sh check` | Validate all profiles and scope files |
| `./bbot.sh keys` | Show which [API keys](DOCUMENTATION.md#api-keys-and-secrets) are set, never their values |

## Learn more

- **[DOCUMENTATION.md](DOCUMENTATION.md)**: how every part works, [scheduling](DOCUMENTATION.md#alerts-and-scheduling), [troubleshooting](DOCUMENTATION.md#troubleshooting) and [upgrading from the first version](DOCUMENTATION.md#upgrading-from-the-first-version)
- **[AGENTS.md](AGENTS.md)**: rules and commands for AI coding agents
- **Contributing**: run `make setup` once and `make verify` before each commit

## License

[MIT](LICENSE). BBOT is a separate project with its own license.
