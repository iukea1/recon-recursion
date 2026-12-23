# Are we affected?

[All features](README.md)

A new vulnerability is in the news. Find out in seconds which of your systems may have it.

![Search results for a CVE: likely affected systems and ones worth checking](images/ui-affected.png)

## Use it

Search for a CVE or a product in the page, or run `./bbot.sh affected mycorp CVE-2024-3400`. The answer comes from saved scans; nothing is contacted. *Likely* means a scan saw it. *Worth checking* means that it fits, but the version is unknown or only the product matches. No match is not proof of safety: a scan sees only what is visible from outside.

---

See also: [Exposure map and priorities](exposure-map.md) · [Asset inventory](asset-inventory.md)
