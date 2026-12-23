# API keys

[All features](README.md)

Scans work without any key, and find more with some.

## Use it

Copy `secrets.example.yml` to `custom_bbot/.config/secrets.yml`. It lists all 22 modules in the `full` profile that accept a key; a test keeps that list in step with the pinned BBOT. `./bbot.sh keys` prints `set`, `missing` or `placeholder` for each, never the value.

Git ignores `custom_bbot/`, `secrets.yml`, `.env` and your scope files.

---

See also: [Scan safely](scanning.md) · [Alerts, feeds and schedules](alerts.md)
