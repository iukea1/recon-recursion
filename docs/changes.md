# Changes between scans

[All features](README.md)

See what is new, what is gone, and which websites look different.

![Websites before and after, with new and missing hosts below](images/ui-changes.png)

## Use it

Scan the same target twice with the same profile, then open **Changes**. Drag across a picture to compare before and after. `./bbot.sh diff mycorp` prints what is new and gone.

"Gone" means not seen this time. Public sources come and go, so check before you conclude that a system was removed. [How scans are compared](../DOCUMENTATION.md#results-and-comparison)

## Changed looks

`visual.py` reduces each screenshot to the brightness and contrast of a 32×32 grid and compares it with the scan before, together with title and status. It reports three things: possibly defaced, a new login page, or clearly different. Clocks, banners and cookie notices stay below the threshold. BBOT's image has no imaging library, so `jpeg.py` reads the coarse part of a JPEG in plain Python.

---

See also: [Asset inventory](asset-inventory.md) · [Alerts, feeds and schedules](alerts.md) · [Scan safely](scanning.md)
