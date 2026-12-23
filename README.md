# recon-recursion

Scoped, repeatable external reconnaissance with [BBOT](https://github.com/blacklanternsecurity/bbot) in Docker. Write down what you may scan, pick how loud to be, and see what changed since last time.

[![check](https://github.com/iukea1/recon-recursion/actions/workflows/check.yml/badge.svg)](https://github.com/iukea1/recon-recursion/actions/workflows/check.yml)

> **Only scan domains you own or have written permission to test.** The scope file records that permission. It does not replace it.

![Before: the README command failed with a preset error. After: a second scan of the test lab reports a new host, port and finding.](docs/images/before-after.png)

## Quick start

You need Docker. The first run downloads the BBOT image (about 1.1 GB).

```bash
cp targets/example.yml targets/mycorp.yml   # who allowed it, until when, what is in and out of scope
./bbot.sh check                             # validate it; never scans
./bbot.sh scan mycorp                       # passive scan
./bbot.sh scan mycorp standard              # adds web checks and screenshots
```

Results land in `custom_bbot/.bbot/scans/<target>.<profile>.<time>/`. From the second scan on, you also get a list of what is new and what is gone.

**API keys (optional, but they find more subdomains):** copy `secrets.example.yml` to `custom_bbot/.config/secrets.yml`, fill in what you have, then run `./bbot.sh keys`. It never prints a key.

## Commands

| Command | What it does |
|---|---|
| `./bbot.sh scan <target> [profile]` | Checks the scope file, scans, then compares with the previous scan |
| `./bbot.sh scan ... --dry-run` | Runs the scope check only |
| `./bbot.sh scan ... --alerts` | Also sends findings to Slack |
| `./bbot.sh scan ... --server` | Also sends results to [BBOT Server](DOCUMENTATION.md#bbot-server) |
| `./bbot.sh scan ... -- <options>` | Passes options to BBOT; the scope check still applies |
| `./bbot.sh check` | Validates every preset and scope file |
| `./bbot.sh keys` | Shows which API keys are configured |
| `./bbot.sh diff <target> [profile]` | Compares the last two finished scans |

`check`, `keys` and `diff` accept `--json`.

## Profiles

![Modules per profile: passive 38, standard 58, full 65, colored by how intrusive they are](docs/images/profiles.png)

- **passive** (the default) relies on third-party sources and DNS lookups. Fine to schedule nightly.
- **standard** adds web checks and screenshots, and nothing BBOT marks loud or invasive.
- **full** adds DNS brute force, port scanning and nuclei. It needs `max_intensity: full` in the scope file and a person at the terminal.

## How it fits together

```mermaid
flowchart LR
    you([You, cron or systemd]) --> sh[bbot.sh]
    sh -->|docker run| gate
    scope[/"targets/*.yml<br/>permission and scope"/] --> gate
    presets[/"presets/*.yml<br/>profiles and add-ons"/] --> gate
    subgraph container [BBOT container, pinned version]
        gate{Scope gate} -->|allowed| bbot[BBOT scan]
        bbot --> diff[Compare with<br/>previous scan]
    end
    gate -->|refused| stop([Error, no traffic sent])
    bbot --> out[(custom_bbot/<br/>scans)]
    diff --> changes[/changes.md/]
    bbot -.->|--alerts| slack[Slack]
    bbot -.->|--server| server[(BBOT Server)]
```

The gate checks the settings BBOT will actually use, not only what you typed, so extra options can't widen a scan:

![Three refused scans: an expired authorization, an extra target, and a module louder than the scope file allows](docs/images/refusals.png)

[DOCUMENTATION.md](DOCUMENTATION.md) explains every file and how the parts connect.

## Scheduling

Ready-made examples: [`examples/recon.cron`](examples/recon.cron) and [`examples/systemd/`](examples/systemd). Failed or refused scans exit with an error, so your scheduler notices.

## Upgrading from the first version

- `./bbot.sh -t example.com -p ...` is replaced by a scope file and `./bbot.sh scan <target>`.
- The two original presets still exist as profiles: `subdomain-web-nuclei` and `subdomain-screenshot-portscan`. Both need `max_intensity: full`.
- There is no image to build. BBOT's published image is used, at the version in `.bbot-version`.
- Your `custom_bbot/` folder, keys and old results stay where they are. You can delete the old `tools`, `cache`, `lib` and `temp` folders inside `custom_bbot/.bbot/`.

## Development

```bash
make setup    # once: .venv with the pinned BBOT and the test tools
make verify   # lint, validate and test, without Docker or scanning
make lab      # end-to-end scan of a private, offline test lab (needs Docker)
```

![The lab test passing nine checks](docs/images/lab-test.png)

Working with an AI coding agent? It should start from [AGENTS.md](AGENTS.md).
