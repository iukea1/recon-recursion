"""Every finding gets instructions, and the right ones."""

import re

import pytest

from kit import PRESETS, checks, gate, playbook
from kit.model import SEVERITIES, finding

BADDNS = "Dangling. Confidence: [HIGH] Signature: [X] Indicator: [Y] Trigger: [Z] baddns Module: [{}]"
CASES = [
    # module, name, description, title. Names are the ones in the BBOT 3.1.1 sources.
    ("email", "Multiple SPF records", "", "Merge the SPF records"),
    ("lookalike", "Lookalike domain examp1e.com", "", "Respond to the lookalike domain"),
    ("certificate", checks.EXPIRY, "The certificate expired on 2030-01-01.", "Replace the expired certificate"),
    ("certificate", checks.EXPIRY, "The certificate expires on 2030-01-01.", "Renew the certificate now"),
    ("certificate", "Certificate name mismatch", "", "Fix the certificate name"),
    ("certificate", "Self-signed certificate", "", "Install a trusted certificate"),
    ("git", "Exposed .git config", "", "Block the exposed .git folder"),
    ("baddns", "BadDNS Github Pages", BADDNS.format("CNAME"), "Close the subdomain takeover"),
    ("baddns", "BadDNS GENERIC", BADDNS.format("MX"), "Remove the dangling mail record"),
    ("baddns", "BadDNS GENERIC", BADDNS.format("TXT"), "Remove the stale TXT entry"),
    ("baddns", "BadDNS GENERIC", BADDNS.format("DELEGATION"), "Remove the dangling helper record"),
    ("baddns", "BadDNS Azure DNS", BADDNS.format("NS"), "Remove the dangling delegation"),
    ("baddns_direct", "BadDNS AWS Bucket Takeover Detection", BADDNS.format("CNAME"), "Close the subdomain takeover"),
    ("baddns_zone", "BadDNS NSEC", BADDNS.format("NSEC"), "Limit DNSSEC zone walking"),
    ("baddns_zone", "BadDNS Zone Transfer", BADDNS.format("zonetransfer"), "Block public zone transfers"),
    ("bucket_amazon", "Open Storage Bucket", "", "Close the open storage bucket"),
    ("bucket_google", "Open Storage Bucket", "", "Close the open storage bucket"),
    ("bucket_microsoft", "Open Storage Bucket", "", "Close the open storage bucket"),
    ("bucket_firebase", "Open Storage Bucket", "", "Lock the open Firebase database"),
    ("badsecrets", "BadSecrets - Known Secret", "", "Replace the publicly known key"),
    ("badsecrets", "BadSecrets - Cryptographic Product", "", "Confirm the signing key"),
    ("graphql_introspection", "GraphQL Schema", "", "Restrict the GraphQL schema"),
    ("ntlm", "NTLM Authentication", "", "Turn off public NTLM login"),
    ("js_unpacker", "Exposed source map", "", "Stop publishing source maps"),
    ("oauth", "OpenID Connect Endpoint", "", "Confirm the public login service"),
    ("oauth", "Potentially Sprayable OAUTH Endpoint", "", "Protect the login from guessing"),
    ("wayback", "Interesting Archived File", "", "Check the archived file"),
    ("retirejs", "Vulnerable JavaScript Library", "", "Update the JavaScript library"),
    ("trufflehog", "TruffleHog - AWS", "", "Revoke the leaked secret"),
    ("trufflehog", "TruffleHog - PrivateKey", "", "Replace the leaked private key"),
    ("shodan_idb", "Shodan - Possible Vulnerabilities", "", "Confirm the reported CVEs"),
    ("azure_tenant", "Azure AD Desktop SSO Enabled", "", "Review Microsoft Entra seamless SSO"),
    ("azure_tenant", "Certificate-Based Authentication Enabled", "", "Review certificate-based login"),
    ("azure_tenant", "Azure Government Cloud Tenant", "", "Confirm the public tenant details"),
    ("azure_tenant", "Directory Synchronization Enabled", "", "Protect the hybrid identity servers"),
    ("azure_tenant", "Federated Authentication Detected", "", "Protect the hybrid identity servers"),
    ("iis_shortnames", "IIS Shortnames", "", "Disable IIS short names"),
    ("iis_shortnames", "Possible backup file (zip) in web root", "", "Remove the public backup file"),
    ("dnsresolve", "Loopback DNS Record", "", "Remove the loopback DNS record"),
    ("excavate", "HTTP response (body) contains a directory listing", "", "Turn off directory listing"),
    ("excavate", "HTTP response (body) contains JSON Web Token (JWT)", "", "Check the token in the page"),
    ("excavate", "HTTP response (body) contains file upload functionality", "", "Check the file upload"),
    ("excavate", "HTTP response (body) contains a web service WSDL URL", "", "Review the public API description"),
    ("excavate", "Possible Verbose Error Message", "", "Hide debug and error details"),
    ("excavate", "Possible Serialized Object", "", "Check the serialized data"),
    ("excavate", "Non-HTTP URI", "", "Review the exposed service address"),
    ("excavate", "Long Redirection Response", "", "Stop output after the redirect"),
]
NUCLEI = [
    ("CVE-2021-1 - Unauthenticated Remote Code Execution", "Stop the remote code execution"),
    ("Backup Plugin < 1.2 - SQL Injection CVE-2024-1234", "Fix the SQL injection"),
    ("Some Login Page Bug CVE-2024-1234", "Patch the vulnerable software"),
    ("Grafana Default Login", "Change the default password"),
    ("Redis - Unauthenticated Access", "Close the unprotected service"),
    ("Codeigniter .env File Exposure", "Remove the exposed configuration"),
    ("Git Configuration - Detect", "Block the exposed .git folder"),
    ("PHPinfo Page - Detect", "Hide debug and error details"),
    ("Swagger API - Detect", "Review the public API description"),
    ("Expired SSL Certificate", "Replace the expired certificate"),
    ("Self Signed SSL Certificate", "Install a trusted certificate"),
    ("Mismatched SSL Certificate", "Fix the certificate name"),
    ("Deprecated TLS Detection", "Turn off old TLS versions"),
    ("HTTP Missing Security Headers", "Add the missing browser protections"),
    ("Jenkins Login Panel", "Hide the admin login"),
    ("AWS S3 Bucket Takeover Detection", "Close the subdomain takeover"),
    ("Open Redirect in Login", "Fix the open redirect"),
]


@pytest.mark.parametrize("module, name, description, title", CASES)
def test_bbot_and_kit_findings(module, name, description, title):
    assert playbook.guide(finding(name, module=module, description=description))["title"] == title


@pytest.mark.parametrize(
    "txt, dmarc, titles",
    [
        (["v=spf1 mx +all"], ["v=DMARC1; p=reject"], ["Stop SPF from allowing everyone"]),
        (["v=spf1 mx ~all"] * 2, ["v=DMARC1; p=reject"], ["Merge the SPF records"]),
        ([], [], ["Publish an SPF record", "Publish a DMARC record"]),
        (["v=spf1 mx ~all"], ["v=DMARC1; p=none"], ["Enforce the DMARC policy"]),
        (["v=spf1 mx ~all"], ["v=DMARC1; p=none"] * 2, ["Keep one DMARC record"]),
        (["v=spf1 -all"], [], ["Lock the unused mail domain"]),
    ],
)
def test_one_mail_problem_gets_the_steps_for_its_present_state(txt, dmarc, titles):
    mx = ["0 ."] if txt == ["v=spf1 -all"] else ["10 mx.example.com."]
    found = [finding(name, module="email", description=text) for name, _, text in checks.judge_mail(txt, dmarc, mx)]
    assert [playbook.guide(f)["title"] for f in found] == titles


@pytest.mark.parametrize("name, title", NUCLEI)
def test_nuclei_findings(name, title):
    assert playbook.guide(finding(f"Nuclei Vuln - {name}", module="nuclei"))["title"] == title


def test_the_nuclei_template_id_counts_but_extracted_data_does_not():
    def title(description):
        return playbook.guide(finding("Nuclei Vuln - Thing", module="nuclei", description=description))["title"]

    assert title("template: [redis-default-logins], name: [Thing]") == "Change the default password"
    assert title("template: [x], name: [Thing] Extracted Data: [default-login]") == "Check that this is intended"


@pytest.mark.parametrize("severity", SEVERITIES)
def test_unknown_findings_fall_back_by_severity(severity):
    guide = playbook.guide(finding("Something new", module="brand_new", severity=severity))
    assert guide["title"] == playbook._book()["fallback"][severity]["title"]


def test_a_bare_issue_still_gets_a_guide():
    assert playbook.guide({})["steps"]


def test_every_finding_module_of_the_full_profile_has_an_entry():
    baked = gate.resolve(["-p", str(PRESETS / "full.yml")])
    emits = {m for m in baked.scan_modules if "FINDING" in baked.preloaded_module(m).get("produced_events", [])}
    rules = [rule["module"] for entry in playbook._book()["playbooks"] for rule in entry["match"]]
    assert emits >= {"git", "nuclei", "trufflehog"}
    assert not {m for m in emits if not any(m == r or r.endswith("*") and m.startswith(r[:-1]) for r in rules)}


def test_entries_are_complete_and_short():
    book = playbook._book()
    assert set(book["fallback"]) == set(SEVERITIES)
    for entry in [*book["playbooks"], *book["fallback"].values()]:
        assert set(entry) <= {"match", "title", "risk", "steps", "effort", "owner", "reference"}, entry["title"]
        assert len(entry["title"].split()) <= 6, entry["title"]
        assert 2 <= len(entry["steps"]) <= 5, entry["title"]
        for step in entry["steps"]:
            assert isinstance(step, str) and step[0].isupper() and step.endswith("."), step
        assert entry["effort"] in ("minutes", "hours", "days")
        assert entry["risk"].endswith(".") and entry["owner"]
        assert "—" not in str(entry)
        for rule in entry.get("match", ()):
            assert set(rule) <= {"module", "name", "text", "cve"}
            for key in ("name", "text"):
                re.compile(rule.get(key, ""))


def test_guides_do_not_share_state():
    issue = finding("Exposed .git config", module="git")
    playbook.guide(issue)["steps"].clear()
    assert playbook.guide(issue)["steps"]
