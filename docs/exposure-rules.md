# Your own rules

[All features](README.md)

Say what must never be on the internet. A broken rule becomes an exposure, with your own steps to close it.

![An admin tool that breaks a rule, with its route on the map and the steps to close it](images/ui-rule.png)

## Use it

A rule says what may never be reachable from the internet. Every scan is checked against all files in `rules/`. That contacts nothing extra, because rules only look at what the scan already found. A broken rule becomes an issue like any other: it gets a score, shows your steps, triggers alerts, and stays open until it is proven fixed.

`rules/common.yml` comes with six: public databases, remote desktop, file shares, container control ports, unencrypted logins and admin tools. Edit them, or add a file:

```yaml
test-system:
  title: Hide the test system
  risk: Test systems are often unpatched and hold copies of real data.
  severity: LOW
  when: {host: '^(dev|test|staging)[.-]'}
  steps:
    - Allow access only through the VPN.
```

## Conditions

| Condition | Compared with |
|---|---|
| `port` | An open port, or a list of them |
| `host` | The host name, as a regular expression |
| `title` | The website's title, as a regular expression |
| `tech` | The website's software and version, such as `Jenkins 2.426`, as a regular expression |

All conditions in one `when` must match. A list of conditions means that any of them is enough. `./bbot.sh check` finds mistakes, and a scan refuses to start with one.

## Good to know

- **Ports** need a source that sees them: the `full` profile, or Shodan's public data in `passive`. **Titles and software** need `standard` or `full`.
- A website that answers with a login (401, 403 or 407) does not break a rule.
- **Check if fixed** connects to a port once. Closed is proof. No answer is not, because the server may just be down. If you blocked the port in a firewall, close the issue by hand.
- If you change a rule's condition, its old issues become *unseen* rather than fixed, until a scan finds them again. If you delete a rule, they are hidden, and return with the rule.
- To allow an exception, accept the issue with a reason and a date.

---

See also: [Fix it and prove it](fix-and-prove.md) · [Alerts, feeds and schedules](alerts.md)
