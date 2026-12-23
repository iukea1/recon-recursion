# Worse together

[All features](README.md)

Two small problems can add up to a big one. See which exposures an attacker could combine, and close one of them to break the path.

![An open exposure with the four others that make it worse](images/ui-paths.png)

## Use it

Under **Exposure**, choose **Worse together**. An open exposure lists the others that make it worse; hover over one to read why. The printable report names the first ones too, and `./bbot.sh paths mycorp` lists them all.

## What it looks for

| Start | Together with | How close |
|---|---|---|
| A leaked secret | A login or admin tool | Same scope target |
| A lookalike domain | Weak protection against fake mail | Same scope target |
| An open setup page, default password or unprotected service | An admin tool | Same host or address |
| A server that runs an attacker's commands | Secrets, source code or admin tools | Same host or address |
| Public source code | A login, an open service or a flaw in the code | Same host or address |
| A subdomain that somebody else could take over | Your sign-in service | Same scope target |

"Same scope target" means both are below one domain in your scope file.

A path says that the pieces are there. Nobody tried them, and no path doesn't mean you're safe. It doesn't change the priority score either. The list is in `kit/kinds.yml`.

---

See also: [Exposure map and priorities](exposure-map.md) · [Fix it and prove it](fix-and-prove.md)
