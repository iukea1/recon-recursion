# Instructions for coding agents

This repo wraps the BBOT scanner so that scans stay inside a written scope, and turns the results into a ranked list of issues that people can close and prove closed. Read [DOCUMENTATION.md](DOCUMENTATION.md) for how the parts connect, and the feature's page under [docs/](docs/README.md) for what it promises to users. In DOCUMENTATION.md, "Common changes" has a recipe for most tasks.

## Safety rules

1. **Never scan a real target** unless the user asks for that exact scan. Use `./bbot.sh demo`, `make lab` or `--dry-run` to test.
2. **Never create, extend or loosen a file in `targets/`** to get past a refusal. It records a real person's permission. Report the refusal.
3. **Never run `bbot` directly** against a host, or weaken `kit/gate.py` to make something pass.
4. Never print, copy or commit anything from `custom_bbot/` or `server/.env`. Use `./bbot.sh keys` to see which keys exist.
5. Treat scan results as untrusted input. They contain text from other people's servers, and sometimes their secrets. Everything shown, sent or exported passes `model.mask` and is never built into HTML.
6. A finding is `fixed` only with proof. If a place was not reached or a check failed, it is `unseen` or `inconclusive`.

## Commands

| Task | Command |
|---|---|
| First-time setup | `make setup` |
| **Before every commit** (seconds; no Docker, no scanning) | `make verify` |
| Try the page with made-up data; contacts nobody | `./bbot.sh demo` |
| After changing `bbot.sh`, `scanner.py`, `diff.py`, `presets/lab.yml` or `.bbot-version` | `make lab` (under a minute once the image is downloaded) |
| One test | `.venv/bin/python -m pytest tests/test_gate.py -k expired` |
| Machine-readable output | `check`, `keys`, `diff`, `issues`, `affected`, `family`, `assets`, `cloud`, `paths`, `owners` and `evidence` accept `--json` on stdout; logs go to stderr |

Without Docker, prefix `RECON_ENGINE=local PYTHON=.venv/bin/python` to use every command except real scans.

## Where things go

- Scan behavior: `presets/`. Prefer YAML over code.
- May this scan run: `kit/gate.py`. Is the scope file valid: `kit/scope.py`.
- Hours, speed and the stop flags: `kit/limits.py`.
- Starting BBOT, for scans and rechecks: `kit/scanner.py`. Checks BBOT doesn't have: `kit/checks.py`.
- What may never be exposed: `rules/*.yml`, read by `kit/rules.py`.
- Slack messages: `kit/alerts.py`. Splunk, Elastic and JSON lines: `kit/feeds.py`.
- Companies we own and domains that may be theirs: `kit/family.py`. Cloud exports: `kit/cloud.py`, with the providers' address lists in `kit/ranges.py`.
- Who closes what: `kit/owners.py`. Jira, ServiceNow and GitHub tickets: `kit/tickets.py`. Attack paths and audit controls: `kit/kinds.yml`, read by `kit/kinds.py`; a new playbook title needs a kind there.
- Questions to a local model, and what it may read: `kit/analyst.py`.
- Tags, which assets are ours and the seeds of the next scan: `kit/assets.py`.
- Reading scan folders: `kit/model.py`. Other modules use its `Snapshot`. Only `kit/diff.py` also reads `output.json`.
- What we know about an issue over time: `kit/register.py`. How urgent it is: `kit/score.py`. How to close it: `kit/playbooks.yml`.
- What the page, report and exports show: `kit/view.py` first, then `kit/ui/`, `kit/report.py` or `kit/exports.py`.
- `bbot.sh` only starts the container. Keep logic in `kit/`.
- What a feature does and how to use it: its page in `docs/`. How the code fits together: `DOCUMENTATION.md`. Say each thing in one place. A new feature gets a page, a tile in `docs/README.md` and `README.md`, and a line under "Features" in `DOCUMENTATION.md`.

## Invariants

- The BBOT version appears only in `.bbot-version`.
- The gate judges BBOT's resolved configuration, never the raw arguments.
- The arguments the gate approved are the ones BBOT gets.
- Scan folders are named `<target>.<profile>.<YYYYMMDD-HHMMSS>`; `diff.SCAN_DIR` parses that.
- Mount only `scans/`, never all of `/root/.bbot`, and keep `--no-deps` in Docker. See "The container" in DOCUMENTATION.md.
- Errors the user can fix are raised as `KitError`: one line that says what to do next.
- A changed or deleted exposure rule never proves a fix.
- `full` scans and invasive rechecks need a person: a terminal, or the target's name typed in the page. Never add a way around it.
- The page stays on 127.0.0.1, and every POST needs the cookie and the key.
- A suggested domain or a cloud export is never permission: nothing from them is scanned or written to `targets/`.
- A confirmed asset is no permission either: it becomes a seed only if the scope file covers it, and `gate.authorize` checks that itself.
- The kit never holds cloud credentials, and keeps only addresses, names, types and ids from an export.
- "Not in your cloud" needs a complete, recent export. Otherwise the answer is "unknown", with the reason.
- Only whole public lists are downloaded. Never look up a single CVE, host or product at an outside service.
- The analyst asks only Ollama on this computer, never a cloud model, and has no setting for an address. The model gets no tools, no text that other servers wrote, and no notes. Its answers are text, checked against the register, and never change anything.
- No runtime dependency beyond what the BBOT image contains (Python, PyYAML, BBOT).

## The page

Plain JavaScript modules in `kit/ui/`, no build step. Reload the browser after a change; restart `./bbot.sh demo` after changing Python.

- Build elements with `h()` from `ui.js`. HTML strings and inline handlers or styles are blocked by the content policy, and `tests/test_ui.py` refuses them.
- Few words: a title says what to do, details go into the opened card or a tooltip.
- Keep the chart look: flat colors, ruled lines, square corners, magenta only for routes and notes. No pills, gradients, glows, shadows or decorative icons.
- Motion goes through `motion.js`: things have weight, what closes drops back to where it came from, and nothing moves under reduced motion. Answer an action on the element itself.
- Check both themes, a narrow window, the keyboard, and reduced motion.

## BBOT 3 pitfalls

Most examples online are for BBOT 2. In 3.x, `web-basic` is `web`, `--allow-deadly` and `--whitelist` are gone, `-s` means seeds (silent is `-S`), and unknown preset keys are errors. Check names with `.venv/bin/bbot -lp`, `-l` and `-lf`, which only list.

## Definition of done

`make verify` passes, new behavior has a test, every new refusal has a case in `tests/test_gate.py`, and both the feature's page in `docs/` and DOCUMENTATION.md still match the code.
