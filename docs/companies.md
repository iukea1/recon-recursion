# Companies and acquisitions

[All features](README.md)

Find the companies yours owns and the domains nobody is scanning yet. Enter your own acquisitions, or let the kit look them up.

![Domains that may belong to subsidiaries, with the evidence, above the tree of companies](images/ui-companies.png)

## Enter your acquisitions

![A form for a company's name, domains, dates and owner](images/ui-company.png)

You know your acquisitions better than any public list. Press *Add company* on the page, or use the command. What you enter wins over the public list and survives every update, and the public list isn't needed at all.

```bash
./bbot.sh family mycorp "Tinkerfox" --enter --domains tinkerfox.com,tinkerfox.io --acquired 2025-04-01
./bbot.sh family mycorp "Tinkerfox" --remove
./bbot.sh family mycorp --import < acquisitions.csv
```

The first line of the CSV file names the columns. Only `company` is required; other columns are ignored:

```csv
company,domains,acquired,sold,owner
Tinkerfox,tinkerfox.com tinkerfox.io,2025-04-01,,
Bramble Labs,bramblelabs.com,2023,,Tinkerfox
Oldmill Drives,,2016,2024-06-30,
```

A company with a name that is already there is changed. If one line is wrong, nothing is saved and the message says which company it is. On the page, press a company's name to change it.

## Look up the rest

`./bbot.sh family mycorp "My Company"` lists the companies yours owns and domains that may be yours. The name is needed once; later runs refresh the answer. If several companies share the name, the kit shows their Wikidata numbers, and you use yours: `family mycorp Q95`.

The whole ownership graph of [Wikidata](https://www.wikidata.org) (CC0, about 7 MB, once a week) is downloaded and searched on your computer. Neither your company nor any domain is sent anywhere. The certificate check of `standard` and `full` scans also records which domains share a certificate and whom it was issued to.

| Shown as | Because |
|---|---|
| Yours | You entered or confirmed it, but no scope file covers it |
| Likely yours | It is the website of a company you own, or on a certificate issued to one and shared with a domain in your scope |
| Possibly yours | It shares a certificate with you, or a company you own has only a page there, or another company uses it too |
| Not shown | It is in a scope file, on the blacklist, set aside with "Not ours", a hosting service, or on a certificate with more than ten domains |

A sold company stays in the list, crossed out, but its domains are not suggested. A dissolved one still counts, because its domains can outlive it. Similar names are never evidence.

## A suggestion is not permission

Nothing is scanned and no scope file changes until you do it. Wikidata is written by volunteers: small companies are often missing, and a missing company says nothing. The result is kept in `state/<target>/family.json`.

---

See also: [Confirm and tag assets](confirm-assets.md) · [Scan safely](scanning.md)
