"""What a scan could not see, read from BBOT's own log lines.

A source that broke looks exactly like a source that found nothing, so without this an
outage would read as good news.
"""

import gzip
import json
import re
from pathlib import Path

from . import model

CONSOLE = "console.log"  # BBOT's terminal messages, saved by the scanner: scan.log starts too late for setup errors
ANSI = re.compile(r"\x1b\[[0-9;]*m")
# "[ERRR] crt: Setting error state" on the terminal, and in the log files
# "2027-01-01 00:00:00,000 [ERROR] bbot.modules.crt base.py:1165 Setting error state"
LINE = re.compile(r"\[[A-Z]{4}\] (?:([a-z0-9_.]+): )?(.*)|\S+ \S+ \[[A-Z]+\] (\S+) \S+:\d+ (.*)")
SETUP = re.compile(r"Setup (hard|soft)-failed for ([a-z0-9_]+): (.*)")
BROKEN = re.compile(r"Setting error state(?:: (.*))?|Critical failure in module [a-z0-9_]+: (.*)")
ABSENT = re.compile(r"Failed to (?:install dependencies for|load) [\d,]+ (?:[a-z]+ )?modules: ([a-z0-9_,]+)")
ERROR = re.compile(r"Error in ([A-Za-z0-9_]+)\.[a-z_]+\(.*")
# A handler that ran too long, a tool that did not start, and nuclei giving up.
GAVE_UP = re.compile(
    r".*(?:Cancelling event handler task|Error (?:running|executing) command|missing executable|FTL).*"
)

BLIND = {
    "Subdomains from certificate logs may be missing": "crt crt_db certspotter myssl",
    "Subdomains from public sources may be missing": (
        "anubisdb bevigil bufferoverrun builtwith c99 censys_dns chaos dnsdumpster fullhunt hackertarget leakix otilabs"
        " otx rapiddns securitytrails shodan_dns subdomaincenter subdomainradar trickest urlscan virustotal wayback"
    ),
    "Subdomains found by guessing may be missing": "dnsbrute dnsbrute_mutations dnscommonsrv",
    "Websites may be missing": "http",
    "Open ports may be missing": "portscan shodan_idb fingerprintx",
    "Known vulnerabilities may be missing": "nuclei",
    "Screenshots may be missing": "gowitness",
    "Subdomain takeover risks may be missing": "baddns baddns_direct baddns_zone",
    "Leaked secrets may be missing": "badsecrets git trufflehog",
    "Public code may be missing": "github_codesearch github_org postman postman_download gitlab_com gitlab_onprem",
    "Open cloud storage may be missing": (
        "bucket_amazon bucket_digitalocean bucket_firebase bucket_google bucket_hetzner bucket_microsoft"
    ),
    "Outdated JavaScript may be missing": "retirejs",
    "Mail security problems may be missing": "email",
    "Lookalike domains may be missing": "lookalike",
    "Certificate problems may be missing": "certificate",
}
PHRASES = {module: phrase for phrase, modules in BLIND.items() for module in modules.split()}


def _messages(scan_dir):
    """(module or "", message) for each log line. error.log is a subset of scan.log, but may be all there is."""
    for path in sorted(Path(scan_dir).glob("*.log*")):
        if path.name.split(".log")[0] not in ("console", "scan", "error"):
            continue
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as lines:
            for line in lines:
                match = LINE.fullmatch(ANSI.sub("", line).rstrip())
                if match:
                    logger = match[1] or match[3] or ""
                    module = logger.split(".")[-1] if match[1] or logger.startswith("bbot.modules.") else ""
                    yield module, match[2] or match[4] or ""


def _short(reason):
    return model.mask(reason)[:200]


def report(scan_dir):
    """{ok, failed: {module: reason}, skipped: {module: reason}, blind: [phrases]}"""
    failed, skipped = {}, {}
    for module, text in _messages(scan_dir):
        if match := SETUP.fullmatch(text):
            (failed if match[1] == "hard" else skipped).setdefault(match[2], _short(match[3]))
        elif (match := BROKEN.fullmatch(text)) and module:
            failed.setdefault(module, _short(match[1] or match[2] or "stopped after an error"))
        elif match := ABSENT.match(text):
            failed.update({m: "could not be loaded" for m in match[1].split(",") if m and m not in failed})
    failed.update({check: _short(reason) for check, reason in _kit_failures(scan_dir).items()})
    skipped = {m: reason for m, reason in skipped.items() if m not in failed}
    blind = [PHRASES.get(m, f"Results from {m} may be missing") for m in sorted(failed)]
    if any("key" in reason.lower() for reason in skipped.values()):
        blind.append("Sources that need an API key were not asked")
    return {"ok": not failed, "failed": failed, "skipped": skipped, "blind": list(dict.fromkeys(blind))}


def errors(scan_dir):
    """{module: first error} for modules that hit an error but kept going. Too common to call a scan
    unhealthy, but too much for a proof. The key is "" when BBOT does not say which module it was."""
    found = {}
    for module, text in _messages(scan_dir):
        if match := ERROR.fullmatch(text):
            found.setdefault(match[1] if match[1].islower() else "", _short(text))
        elif GAVE_UP.fullmatch(text):
            found.setdefault(module, _short(text))
    return found


def _kit_failures(scan_dir):
    path = Path(scan_dir) / model.EXTRA
    try:
        return {str(k): str(v) for k, v in (json.loads(path.read_text()).get("failed") or {}).items()}
    except (OSError, ValueError, AttributeError):
        return {}
