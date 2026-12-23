# Audit evidence

[All features](README.md)

Show an auditor which weaknesses you found, when you closed them, and how that was proven.

![Open exposures per team, and per control of PCI DSS, ISO 27001 and SOC 2](images/ui-audit.png)

## Use it

**Report** lists the controls that your exposures touch. **Audit evidence (CSV)** has one row per exposure and control, with dates, owner, ticket and proof.

```bash
./bbot.sh evidence mycorp
./bbot.sh evidence mycorp --csv > evidence.csv
```

It covers PCI DSS 4.0.1, ISO/IEC 27001:2022 Annex A and the SOC 2 trust services criteria. The names of the controls are shortened. Which kind of problem touches which control is in `kit/kinds.yml`; adjust it with your auditor.

## What it is not

It's evidence, not a certificate. "Clear" means that nothing found from outside is open for this control, not that you meet it. For PCI DSS, you also need quarterly scans by an approved scanning vendor (ASV), which this isn't.

---

See also: [Reports and exports](reports.md) · [Fix it and prove it](fix-and-prove.md)
