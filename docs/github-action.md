# GitHub Action

[All features](README.md)

Scan every night on GitHub's machines, and see open exposures in the Security tab.

## Use it

1. Create a **private** repository. In a public one everybody could read the results, so the action refuses it.
2. Under *Settings > Secrets and variables > Actions*, save the text of your [scope file](scanning.md#scope-files) as `RECON_SCOPE`. Optionally save your API keys as `RECON_SECRETS`.
3. Copy `examples/github-action.yml` to `.github/workflows/recon.yml` there, and change the target's name.
4. Start it once by hand under *Actions*. Set `dry-run: "true"` first to only check the permission.

The scan comes from GitHub's addresses, so your permission has to cover that. `full` scans need a person and are refused.

## What you see

Each open exposure becomes an alert with its priority, risk and steps. GitHub closes an alert once the exposure is proven fixed or its risk was accepted. One that a scan couldn't reach stays open.

The Security tab of a private repository needs GitHub Code Security. Without it, set `upload: "false"`: the run's summary still shows the numbers, and `./bbot.sh issues mycorp --sarif` writes the same file on your machine.

Earlier results are kept in the repository's Actions cache. GitHub deletes a cache that nobody used for a week, and then the history starts again, so scan at least weekly. Everyone who can read the repository can read the logs.

---

See also: [Alerts, feeds and schedules](alerts.md) · [Scan safely](scanning.md)
