# recon-recursion

Automated external reconnaissance with [bbot](https://github.com/blacklanternsecurity/bbot) in Docker: subdomain enumeration, web screenshots, port scans and nuclei, driven by reusable presets.

> **Only scan domains you own or have written permission to test.**

## What's here

| Path | What it does |
|---|---|
| `Dockerfile` | bbot image with every module's dependencies pre-installed, so scans don't stall installing tools |
| `bbot.sh` | Runs that image with config, API keys and output persisted in `./custom_bbot/` |
| `presets/subdomain-web-nuclei.yml` | Subdomain enum + basic web scan + nuclei |
| `presets/subdomain-screenshot-portscan.yml` | Subdomain enum + gowitness screenshots + port scan |
| `secrets.example.yml` | Template for SecurityTrails / VirusTotal API keys |
| `notebooks/bbot_python_api.ipynb` | Driving bbot from Python with `Scanner` |

## Quick start

```bash
docker build -t bbot-alldeps:latest .

# optional: API keys for passive sources
mkdir -p custom_bbot/.config && cp secrets.example.yml custom_bbot/.config/secrets.yml

./bbot.sh -t example.com -p /presets/subdomain-web-nuclei.yml -n first_scan
```

Results land in `custom_bbot/.bbot/scans/<scan name>/`.

## Notes

- `custom_bbot/` is git-ignored: keep API keys and scan output out of the repo.
- See the [bbot docs](https://www.blacklanternsecurity.com/bbot/) for all modules, flags and presets.
