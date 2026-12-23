# Exposure map and priorities

[All features](README.md)

See every exposure, how an attacker gets to it, and which one to fix first.

![The exposure map with a ranked list of what to fix first](images/ui-map.png)

## Use it

1. Open the app with `./bbot.sh ui`. The map is the first thing you see.
2. Your domain is in the center. Each band outward is one more step of discovery, and each diamond is an exposure.
3. Start at the top of **Fix first**. Hover over a score to see where its points come from.
4. Open an exposure to draw the route that led to it.

![An open exposure: its path on the map, its risk and the steps to close it](images/ui-issue.png)

On the command line, `./bbot.sh issues mycorp` prints the same ranking.

## How the score works

`score.py` gives each issue 0 to 100 points and lists every point with its reason; the page shows them when you hover over the number. Severity sets the base, from 4 for informational to 70 for critical. Points are added for exploitation in practice, the likelihood of an attack, leaked secrets and source code, takeovers, open databases and exposed login or admin pages. Unconfirmed findings keep 60%.

`./bbot.sh intel` downloads two public lists: [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (vulnerabilities that attackers use) and [EPSS](https://www.first.org/epss/) (the chance of an attack in the next 30 days). Scans and the page refresh them once a day. The lists are always fetched whole, so nobody outside learns which CVEs you look up. Without them the score still works, with less to go on.

| Score | Level |
|---|---|
| 80 and up | Urgent. Confirmed bugs that attackers use start at 82 |
| 60 to 79 | High |
| 35 to 59 | Medium |
| below 35 | Low |

---

See also: [Worse together](attack-paths.md) · [Fix it and prove it](fix-and-prove.md) · [Are we affected?](affected.md) · [Your own rules](exposure-rules.md)
