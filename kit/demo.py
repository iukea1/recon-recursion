"""Write a fictional company to try the platform with, without scanning anyone.

`demo_story.yml` says what was there in which scan. This module turns it into scan folders
in BBOT's own format, so the normal pipeline reads them like any other scan.
"""

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import uuid
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import yaml

from . import KitError, model, rules

STORY = Path(__file__).with_name("demo_story.yml")
SHOTS = Path(__file__).with_name("demo_shots")
BROKE = "Setting error state: Setting error state due to "  # BBOT says it twice
MARK = ".recon-demo"
UTC = dt.timezone.utc
SOURCES = {"crt": "crt.sh", "certspotter": "Certspotter", "otx": "OTX", "rapiddns": "RapidDNS", "anubisdb": "AnubisDB"}


def _digest(text, size=40):
    return hashlib.sha256(text.encode()).hexdigest()[:size]


def _between(spec, number):
    """Is scan `number` in "1-3,6-"? Nothing means every scan."""
    for part in str(spec or "1-").split(","):
        first, dash, last = part.strip().partition("-")
        if int(first) <= number <= (int(last) if last else 10**6 if dash else int(first)):
            return True
    return False


def _parts(url):
    parts = urlsplit(url)
    return parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)


class Scan:
    """One scan folder. Events are kept in the order BBOT would have found them."""

    def __init__(self, company, number, name, started, profile):
        self.company, self.number, self.name = company, number, name
        self.started, self.clock = started, started.timestamp()
        self.profile = profile
        self.modules = sorted({*company["modules"][profile], *company["no_key"]})
        self.scan_id = "SCAN:" + _digest(name)
        self.root = {"uuid": self._uuid("SCAN", name), "id": self.scan_id, "discovery_path": [], "parent_chain": []}
        self.events, self.hosts, self.ports, self.sites = [], {}, {}, {}

    def _uuid(self, kind, key):
        return f"{kind}:{uuid.uuid5(uuid.NAMESPACE_URL, f'{self.name}/{kind}/{key}')}"

    def add(self, kind, value, parent, module, text, *, host="", port=None, tags=(), ips=(), write=True):
        """One event. `value` is a string or a dict, as in BBOT."""
        key = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
        self.clock += 0.3 + int(_digest(kind + key, 4), 16) / 65536
        event = {
            "type": kind,
            "id": f"{kind}:{_digest(key)}",
            "uuid": self._uuid(kind, f"{key}/{parent['uuid']}"),
            "scope_description": "in-scope",
            "netloc": f"{host}:{port}" if port else host,
            "data" if isinstance(value, str) else "data_json": value,
            "host": host,
            "resolved_hosts": list(ips),
            "dns_children": {"A" if "a-record" in tags else "CNAME": list(ips)} if kind == "DNS_NAME" and ips else {},
            "scope_distance": 0,
            "scan": self.scan_id,
            "timestamp": round(self.clock, 6),
            "parent": parent["id"],
            "parent_uuid": parent["uuid"],
            "tags": sorted({"in-scope", *tags}),
            "module": module,
            "module_sequence": module,
            "discovery_context": text,
            "discovery_path": [*parent["discovery_path"], text],
        }
        event["parent_chain"] = [*parent["parent_chain"], event["uuid"]]
        if port:
            event |= {"port": port, "web_spider_distance": 0}
        if write:  # BBOT leaves raw responses and unvisited URLs out of output.json
            self.events.append(event)
        return event

    def host(self, name):
        """The DNS_NAME event of a host, added with everything that led to it. None if not in this scan."""
        if name in self.hosts:
            return self.hosts[name]
        about = self.company["hosts"].get(name)
        if about is None:
            raise ValueError(f"demo story: unknown host {name}")
        if not _between(about.get("scans"), self.number):
            return None
        via = about.get("via")
        kind = next((k for k in ("ip", "alias") if about.get(k)), None)
        ips = [about[kind]] if kind else []
        tags = ["subdomain" if via else "domain", {"ip": "a-record", "alias": "cname-record"}.get(kind, "unresolved")]
        parent, module, text = self._source(name, about, via)
        if parent is None:
            return None
        event = self.add("DNS_NAME", name, parent, module, text, host=name, ips=ips, tags=tags)
        self.hosts[name] = event
        return event

    def _source(self, name, about, via):
        found = f"found DNS_NAME: {name}"
        if not via:
            return self.root, "SEED", f"Scan {self.name} seeded with DNS_NAME: {name}"
        where = about["from"]
        if via in ("link", "robots"):
            page = self.site(where)
            return (None, "", "") if page is None else self._from_page(name, page, via)
        parent = self.host(where)
        if parent is None:
            return None, "", ""
        if via == "sslcert":
            text = f"sslcert parsed TLS certificate at {where}:443 and {found}"
            return self.port(where, 443), "sslcert", text
        if via in ("CNAME", "MX", "NS", "SRV", "TXT"):
            return parent, via, f"{via} record for {where} contains DNS_NAME: {name}"
        if via == "wayback":
            url = f"https://{name}/"
            text = f'wayback queried archive.org for "{where}" and found URL_UNVERIFIED: {url}'
            seen = self.add("URL_UNVERIFIED", {"url": url}, parent, "wayback", text, host=name, port=443, write=False)
            return seen, "host", f"URL_UNVERIFIED has host DNS_NAME: {name}"
        if via == "shodan_idb":
            asked = f"{where} ({self.company['hosts'][where]['ip']})"
            return parent, via, f'shodan_idb queried Shodan\'s InternetDB API for "{asked}" and {found}'
        return parent, via, f'{via} searched {SOURCES.get(via, via)} for "{where}" and {found}'

    def _from_page(self, name, page, via):
        url, source = f"https://{name}/", page["data_json"]["url"]
        if via == "robots":
            text = f"robots found robots.txt at {source}robots.txt and extracted URL_UNVERIFIED: {url}"
            seen = self.add("URL_UNVERIFIED", {"url": url}, page, "robots", text, host=name, port=443, write=False)
            return seen, "host", f"URL_UNVERIFIED has host DNS_NAME: {name}"
        text = (
            f"Excavate's HostnameExtractor emitted DNS_NAME {name}, because HTTP response (body) "
            "matches DNS hostname pattern derived from target(s)"
        )
        return self.response(page), "excavate", text

    def response(self, page):
        size = 4000 + int(_digest(page["id"], 4), 16)
        text = f"HTTP_RESPONSE was {size / 1000:.1f}KB with text/html content type"
        value = {"url": page["data_json"]["url"]}
        return self.add("HTTP_RESPONSE", value, page, "http", text, host=page["host"], port=page["port"], write=False)

    def port(self, name, number):
        key = f"{name}:{number}"
        if key not in self.ports:
            parent = self.host(name)
            if parent is None:
                return None
            module, text = "speculate", f"speculated OPEN_TCP_PORT: {key}"
            if number not in (80, 443):
                module = "portscan" if "portscan" in self.modules else "shodan_idb"
                text = f"{module} executed a SYN scan against {name} and found: OPEN_TCP_PORT: {key}"
            if module == "shodan_idb" or self.profile == "passive":
                module, ips = "shodan_idb", ", ".join(parent["resolved_hosts"])
                asked = f"{name} ({ips})"
                text = f'shodan_idb queried Shodan\'s InternetDB API for "{asked}" and found OPEN_TCP_PORT: {key}'
            ips = parent["resolved_hosts"]
            self.ports[key] = self.add("OPEN_TCP_PORT", key, parent, module, text, host=name, port=number, ips=ips)
        return self.ports[key]

    def site(self, url):
        """The URL event of a site, with its screenshot and technologies."""
        if url in self.sites:
            return self.sites[url]
        about = self.company["sites"].get(url)
        if about is None:
            raise ValueError(f"demo story: unknown site {url}")
        for change in about.get("changes", []):
            if _between(change["scans"], self.number):
                about = {**about, **change}
        if not _between(about.get("scans"), self.number):
            return None
        host, port = _parts(url)
        parent = self.port(host, port)
        if parent is None:
            return None
        status, title = about.get("status", 200), about.get("title", "")
        body = _digest(f"{title}/{about.get('shot')}/{about.get('body')}/{url}", 64)
        mmh3 = int(body[:8], 16) - 2**31
        page = self.add(
            "URL",
            {"url": url, "http_title": title, "hash": {"body_mmh3": mmh3, "body_sha256": body}},
            parent,
            "http",
            f"http visited {host}:{port} and got status code {status} at {url}",
            host=host,
            port=port,
            tags=["dir", f"status-{status}"],
            ips=parent["resolved_hosts"],
        )
        self.sites[url] = page
        self._picture(url, page, about.get("shot"))
        for tech in about.get("tech", []):
            text = f"gowitness visited {url} and found TECHNOLOGY: {tech}"
            value = {"host": host, "technology": tech.lower(), "url": url}
            self.add("TECHNOLOGY", value, page, "gowitness", text, host=host, port=port)
        return page

    def _picture(self, url, page, shot):
        if not shot:
            return
        name = re.sub(r"[^A-Za-z0-9.]", "-", f"{url.split('/')[0]}//{page['netloc']}/")
        file = f"gowitness/screenshots/{name}.jpeg"
        text = f"gowitness visited {url} and saved WEBSCREENSHOT to {file}"
        value = {"path": file, "url": url}
        where = {"host": page["host"], "port": page["port"]}
        event = self.add("WEBSCREENSHOT", value, page, "gowitness", text, tags=["file"], **where)
        event["_shot"] = SHOTS / f"{shot}.jpg"

    def issue(self, about, gone=False):
        """A FINDING event, unless the module that finds it did not run or its place is not in this scan.

        With `gone` only the way to its place is added: the module looked and found nothing.
        """
        if about["module"] not in self.modules or not _between(about.get("scans"), self.number):
            return
        url, name, port = about.get("url", ""), about.get("host"), about.get("port")
        if url:
            name, port = _parts(url)
            home = next((s for s in self.company["sites"] if model.origin(s) == model.origin(url)), None)
            parent = self.site(home) if home else self.host(name)
        else:
            parent = self.port(name, port) if port else self.host(name)
        if parent is None or gone:
            return
        data = {"host": name, "severity": about["severity"], "name": about["name"]}
        data |= {"description": self._fill(about["description"]), "confidence": about.get("confidence", "HIGH")}
        data |= {"url": url} if url else {"port": port} if port else {}
        data |= {"cves": about["cves"]} if about.get("cves") else {}
        if about["module"] in ("trufflehog", "retirejs", "excavate", "js_unpacker"):
            parent = self.response(parent)
        text = self._fill(about.get("text") or f"{about['module']} detected FINDING: {about['name']}")
        tags = [f"severity-{about['severity'].lower()}", f"confidence-{data['confidence'].lower()}"]
        self.add("FINDING", data, parent, about["module"], text, host=name, port=port, tags=tags)

    def check(self, about):
        """A finding of the kit's own checks (kit.json), or None."""
        if not _between(about.get("scans"), self.number):
            return None
        keys = ("module", "severity", "confidence", "host", "port", "url")
        known = {"confidence": "CONFIRMED", **{key: about[key] for key in keys if key in about}}
        host = self.hosts.get(about.get("from") or about.get("host"))
        path = model._path(host, {e["uuid"]: e for e in self.events}) if host else []
        text = self._fill(about.get("text") or about["name"])
        path.append({"type": "FINDING", "value": about["name"], "module": about["module"], "text": text})
        return model.finding(about["name"], description=self._fill(about["description"]), path=path, **known)

    def _fill(self, text):
        """{day+9} becomes the date nine days after the newest scan."""
        newest = self.company["newest"]
        return re.sub(r"\{day([+-]\d+)\}", lambda m: f"{newest + dt.timedelta(days=int(m[1])):%Y-%m-%d}", text)

    def run(self):
        for name in self.company["hosts"]:
            event = self.host(name)
            for number in self.company["hosts"][name].get("ports", []) if event else []:
                self.port(name, number)
        if self.profile != "passive":
            for url in self.company["sites"]:
                self.site(url)
        for about in self.company.get("issues", []):
            self.issue(about)

    def write(self, root):
        folder = root / self.name
        folder.mkdir(parents=True)
        self.clock += 41
        events = [self._status("RUNNING"), *self.events, self._status("FINISHED")]
        for event in events:
            shot = event.pop("_shot", None)
            if shot:
                file = folder / event["data_json"]["path"]
                file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(shot, file)
        (folder / "output.json").write_text("".join(json.dumps(e) + "\n" for e in events))
        (folder / "subdomains.txt").write_text("\n".join(sorted(self.hosts)) + "\n")
        failed = {
            name: reason
            for entry in self.company.get("failed", [])
            if _between(entry["scans"], self.number)
            for name, reason in entry["modules"].items()
        }
        self._log(folder, failed)
        found = [self.check(about) for about in self.company.get("checks", [])]
        checks = self.company["checks_run"][self.profile]
        own = rules.load()
        extra = {"modules": sorted({*self.modules, *checks, *own}), "failed": {}, "rules": rules.marks(own)}
        extra["findings"] = [f for f in found if f] + rules.findings(own, model.load(folder))
        if "certificate" in checks:
            extra["certificates"] = self.company.get("certificates", [])
        (folder / model.EXTRA).write_text(json.dumps(extra, indent=2) + "\n")
        os.utime(folder, (self.clock, self.clock))
        return folder

    def _status(self, status):
        started, took = self.started.timestamp(), round(self.clock - self.started.timestamp(), 3)
        done = status == "FINISHED"
        data = {
            "id": self.scan_id,
            "name": self.name,
            "target": {"target": self.company["targets"], "blacklist": [], "strict_scope": False},
            "preset": {"description": self.name, "modules": self.modules, "scan_name": self.name},
            "started_at": started,
            "status": status,
            "status_code": 6 if done else 3,
        }
        if done:
            data |= {"finished_at": self.clock, "duration_seconds": took, "duration": f"{took:.0f} seconds"}
        text = f"Scan {self.name} " + (f"completed in {took:.0f} seconds" if done else f"started at {self.started}")
        own = {"parent": self.scan_id, "parent_uuid": self.root["uuid"], "tags": [], "module": "SEED"}
        event = {"type": "SCAN", **self.root, "scope_description": "in-scope", "data_json": data, "scope_distance": 0}
        event |= {"scan": self.scan_id, "timestamp": self.clock if done else started, "module_sequence": "SEED"}
        return event | own | {"discovery_context": text}

    def _log(self, folder, failed):
        """scan.log and error.log lines as BBOT writes them for sources without a key and sources that broke."""

        def line(seconds, level, logger, place, message):
            at = self.started + dt.timedelta(seconds=seconds)
            return f"{at:%Y-%m-%d %H:%M:%S},{at.microsecond // 1000:03d} [{level}] {logger} {place} {message}\n"

        lines = [line(1, "INFO", "bbot.scanner", "scanner.py:300", f"Starting scan {self.name}")]
        for module in self.company.get("no_key", []):
            message = f"Setup soft-failed for {module}: No API key set"
            lines.append(line(2, "INFO", "bbot.scanner", "scanner.py:661", message))
        errors = [
            line(60, "ERROR", f"bbot.modules.{module}", "base.py:1165", BROKE + reason)
            for module, reason in failed.items()
        ]
        if failed:
            message = f"{self.name}: Modules errored: {len(failed)} ({', '.join(failed)})"
            lines += [*errors, line(75, "VERBOSE", "bbot.scanner", "scanner.py:867", message)]
        took = self.clock - self.started.timestamp()
        message = f"Scan {self.name} completed in {took:.0f} seconds with status FINISHED"
        lines.append(line(took, "SUCCESS", "bbot.scanner", "scanner.py:500", message))
        (folder / "scan.log").write_text("".join(lines))
        (folder / "error.log").write_text("".join(errors))


def _expand(company, modules):
    """Turn the short names of the story into full ones."""
    domain = company["targets"][0]

    def full(name):
        return name if name.endswith(".example") else f"{name}.{domain}"

    def link(url):
        scheme, slashes, rest = url.partition("://")
        host, slash, path = rest.partition("/")
        name, colon, port = host.partition(":")
        return f"{scheme}{slashes}{full(name)}{colon}{port}/{path}"

    def tidy(item):
        item = dict(item)
        for key in ("host", "from"):
            if key in item:
                item[key] = link(item[key]) if "://" in item[key] else full(item[key])
        if "url" in item:
            item["url"] = link(item["url"])
        return item

    company["hosts"] = {full(name): tidy(about or {}) for name, about in company["hosts"].items()}
    company["sites"] = {link(url): about for url, about in (company.get("sites") or {}).items()}
    for key in ("issues", "checks", "decisions"):
        company[key] = [tidy(item) for item in company.get(key) or []]
    company |= {key: modules[key] for key in ("modules", "checks_run", "no_key")}
    return company


def _write_scope(company, directory, today):
    scope = dict(company["scope"], targets=company["targets"])
    scope["authorization"] = dict(scope["authorization"])
    scope["authorization"]["expires"] = today + dt.timedelta(days=scope["authorization"].pop("days"))
    text = f"# Fictional. Made by the demo; nothing here is a real company.\n{yaml.safe_dump(scope, sort_keys=False)}"
    (directory / f"{company['name']}.yml").write_text(text)


def _write_intel(entries):
    """A few real entries of the public lists, so that known exploited bugs show up without a download."""
    from . import intel

    fields = ("cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "knownRansomwareCampaignUse")
    rows = [dict(zip(fields, map(str, row))) for row in entries["exploited"]]
    folder = model.STATE / "_intel"
    folder.mkdir()
    intel._write_kev(folder / intel.KEV_FILE, intel._parse_kev(json.dumps({"vulnerabilities": rows})))
    likelihood = [(intel._key(cve), score) for cve, score in entries["likelihood"].items()]
    intel._write_epss(folder / intel.EPSS_FILE, likelihood)


def _write_family(company):
    """The companies of the story, through the same code that reads the public list."""
    from . import family, intel

    about = company.get("family")
    if not about:
        return
    rows = [(row["id"], row["name"], family._key(row["name"]), row.get("site", ""), row.get("dissolved", "")) for row in about]
    links = [(row["owner"], row["id"], row.get("since", ""), row.get("until", "")) for row in about if "owner" in row]
    intel._replace(family.FILE, family.write, (links, rows))
    family.update(company["name"], f"Q{rows[0][0]}")


def _write_cloud(company, now):
    """What the company's cloud command would have printed, and who owns the documentation addresses."""
    from . import cloud, ranges

    about = company.get("cloud")
    if not about:
        return
    for provider, rows in about["ranges"].items():
        ranges.save(provider, rows)
    known = {h["ip"] for name, h in company["hosts"].items() if h.get("ip") and name.split(".")[0] not in about["unknown"]}
    ips = sorted(ip for ip in known if ip.startswith("192.0.2.")) + about["unseen"]
    addresses = [{"PublicIp": ip, "AllocationId": f"eipalloc-{_digest(ip, 8)}", "NetworkInterfaceOwnerId": about["account"],
                  "NetworkBorderGroup": about["region"]} for ip in ips]  # fmt: skip
    records = [{"Name": f"{name}.", "Type": kind, "ResourceRecords": [{"Value": value}]} for name, kind, value in about["records"]]
    text = json.dumps({"Addresses": addresses}) + json.dumps({"ResourceRecordSets": records})
    cloud.add(company["name"], text, emit=lambda line: None, now=now)


def _write_assets(company):
    from . import assets

    allowed = SimpleNamespace(name=company["name"], kind="owned")
    for row in company.get("tracked", []):
        assets.mark(allowed, row["hosts"], mine=row.get("mine"), tags=row.get("tags", []))


def _write_owners(company):
    """Which team closes what, and two tickets that were opened before the last scan."""
    from . import owners, register, tickets

    for what, owner in (company.get("owners") or {}).items():
        owners.save(company["name"], what, owner)
    issues = register.sync(company["name"])["issues"].values()
    for row in company.get("tickets", []):
        issue = next(i for i in issues if i["host"].startswith(f"{row['host']}.") and i["module"] == row["module"])
        shown = {**issue, "status": row.get("told", issue["status"])}
        tickets.open_ticket(company["name"], shown, demo=True)


def _decide(company, number, decision, at):
    """Something a person did after scan `number`: a decision, or a proof-of-fix scan."""
    from . import register

    target, name = company["name"], decision["name"]
    register._now = lambda: at
    issues = register.sync(target)["issues"].values()
    issue = next(i for i in issues if i["host"] == decision["host"] and i["name"] == name)
    if "action" in decision:
        fields = {key: decision[key] for key in ("owner", "reason", "text") if key in decision}
        if "days_valid" in decision:
            fields["until"] = (at + dt.timedelta(days=decision["days_valid"])).date().isoformat()
        register.act(target, issue["id"], decision["action"], **fields)
        return
    about = next(a for a in company["issues"] if a["name"] == name and _host(a) == decision["host"])
    started = at - dt.timedelta(minutes=2)
    scan = Scan(company, number, f"{target}.{model.VERIFY}full.{started:%Y%m%d-%H%M%S}", started, "full")
    scan.issue(about, gone=decision["check"] == "gone")
    scan.write(model.SCANS)
    register.record_check(target, issue["id"], decision["check"], decision["detail"], scan.name)


def _host(about):
    return _parts(about["url"])[0] if about.get("url") else about.get("host")


def _live(company, now):
    """Let the weeks pass: scan, record, decide, scan again."""
    from . import register

    decisions = company.get("decisions", [])
    times = [now - dt.timedelta(days=run["ago"], hours=3, minutes=7 * i) for i, run in enumerate(company["scans"])]
    company["newest"] = times[-1]
    for number, (run, at) in enumerate(zip(company["scans"], times), 1):
        scan = Scan(company, number, f"{company['name']}.{run['profile']}.{at:%Y%m%d-%H%M%S}", at, run["profile"])
        scan.run()
        scan.write(model.SCANS)
        register._now = lambda at=at: at
        register.sync(company["name"])
        for decision in decisions:
            if decision["after"] == number:
                _decide(company, number, decision, at + dt.timedelta(days=decision["days"], hours=2))


def create(directory, now=None):
    """Write scans/, state/ and targets/ of the fictional companies into `directory`. Earlier demo data is replaced."""
    from . import register

    directory = Path(directory)
    now = (now or dt.datetime.now(UTC)).replace(microsecond=0)
    parts = [directory / name for name in ("scans", "state", "targets")]
    if not (directory / MARK).is_file() and any(part.is_dir() and any(part.iterdir()) for part in parts):
        raise KitError(f"{directory} already holds real data. Choose an empty folder for the demo.")
    directory.mkdir(parents=True, exist_ok=True)
    (directory / MARK).write_text("Demo data. This folder is overwritten the next time the demo starts.\n")
    for part in parts:
        shutil.rmtree(part, ignore_errors=True)
        part.mkdir()
    story = yaml.safe_load(STORY.read_text())
    saved = model.SCANS, model.STATE, register._now
    try:
        model.SCANS, model.STATE = parts[:2]
        _write_intel(story["intel"])
        for company in story["companies"]:
            company = _expand(company, story)
            _write_scope(company, parts[2], now.date())
            _live(company, now)
            _write_family(company)
            _write_cloud(company, now)
            _write_assets(company)
            _write_owners(company)
    finally:
        model.SCANS, model.STATE, register._now = saved
