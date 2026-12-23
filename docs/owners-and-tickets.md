# Owners and tickets

[All features](README.md)

Send each exposure to the team that can close it, in the tool they already use.

![Assigning everything on one host to a team](images/ui-owner.png)

## Say who closes what

Press **Assign** on an exposure and name a team. Choose **Everything on** a host or below a domain to make it a rule, which also counts for later finds. **Report** shows what each team has open, and your rules.

```bash
./bbot.sh owners mycorp "*.shop.mycorp.com" "Payments team"
./bbot.sh owners mycorp tag:Berlin "Berlin IT"       # every asset with this tag
./bbot.sh owners mycorp tag:Berlin --remove
```

A name given to a single exposure always wins. After that come the exact host, the longest pattern, and last a tag. `*.shop.mycorp.com` doesn't include `shop.mycorp.com` itself.

## Set up tickets

Copy `tickets.example.yml` to `custom_bbot/.config/tickets.yml` and fill in Jira Cloud, ServiceNow or GitHub. Git ignores that folder. Use an account that may only open tickets in this one project.

## Open and update tickets

Press **Open ticket** on an exposure. After a fix, press **Update ticket**. Or use the command, also on a schedule:

```bash
./bbot.sh tickets mycorp <issue id>
./bbot.sh tickets mycorp --min 60 --update     # one for everything from priority 60, and news for the old ones
./bbot.sh tickets mycorp                       # lists them
```

- Each exposure gets one ticket. One run opens at most 25.
- A ticket says where the problem is, how to close it and how it was found. Leaked secrets are masked, and text from a scan can't act as a link, picture or mention.
- An update is a comment: fixed and how that was proven, accepted, or open again. GitHub issues are also closed and reopened. In Jira and ServiceNow, your team closes the ticket.
- Closing a ticket doesn't close the exposure. Only a [new check](fix-and-prove.md) does.
- A public GitHub repository is refused, because tickets describe open weaknesses.

Everything is kept in `state/<target>/owners.json` and `tickets.json`.

---

See also: [Fix it and prove it](fix-and-prove.md) · [Alerts, feeds and schedules](alerts.md) · [Reports and exports](reports.md)
