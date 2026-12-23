# Reports and exports

[All features](README.md)

Show management the trend, how long fixes take, and what was proven fixed.

![Report view with a trend chart and key figures](images/ui-report.png)

## Use it

`./bbot.sh report mycorp` writes a single HTML file without scripts, which prints on one page. The page offers the same report, plus `issues.csv`, `assets.csv`, `issues.json` and [`evidence.csv`](audit-evidence.md). Cells that a spreadsheet would run as a formula are made harmless.

![Printable one-page executive report](images/report.png)

---

See also: [Alerts, feeds and schedules](alerts.md) · [Fix it and prove it](fix-and-prove.md)
