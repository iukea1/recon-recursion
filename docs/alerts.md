# Alerts, feeds and schedules

[All features](README.md)

Hear about new exposures without opening the app. Leaked secrets are masked before anything is sent.

## Slack

Set `modules.slack.webhook_url` in `secrets.yml` and add `--alerts`. After the scan, the kit sends one message with the issues that are new or came back, medium severity and up. If there are none, it sends nothing. The kit does this itself, because BBOT's own Slack module would post leaked secrets in full.

## Splunk, Elastic and others

Fill in `modules.splunk` or `modules.elastic` in `secrets.yml`, and add `--feed` to a scan. Or run `./bbot.sh feed mycorp` at any time, for example after scans started from the page. It sends what happened to each issue: found, fixed, came back, accepted and so on.

- Each event is sent once per destination. If a server is down, the next feed sends the rest. The first feed sends the whole history.
- Addresses must start with `https://`, and the certificate is always verified. For a certificate from your own CA, mount it with `RECON_DOCKER_ARGS` and set `SSL_CERT_FILE` there.
- For Elastic, use the document address, such as `https://es.example.com:9200/recon-issues/_doc`.
- For any other tool, `./bbot.sh feed mycorp --print` writes all events as JSON lines. Each has an `event_id` to recognize repeats.

BBOT has outputs for these tools too, but they send every raw event, leaked secrets included.

## Scan on a schedule

Copy a schedule from `examples/` and adjust the path and target name. Schedule `passive` or `standard`. The gate refuses nuclei without a person present.

---

See also: [API keys](api-keys.md) · [Reports and exports](reports.md) · [Scan safely](scanning.md)
