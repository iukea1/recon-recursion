import json

from kit import gate, health

LOG = "2027-01-01 00:00:00,000 [{}] {} base.py:1165 {}\n"


def test_a_clean_scan(tmp_path):
    (tmp_path / "scan.log").write_text(LOG.format("INFO", "bbot.scanner", "Starting scan x"))
    assert health.report(tmp_path) == {"ok": True, "failed": {}, "skipped": {}, "blind": []}
    assert health.report(tmp_path / "gone")["ok"]


def test_missing_keys_do_not_make_a_scan_unhealthy(tmp_path):
    (tmp_path / "console.log").write_text("[INFO] Setup soft-failed for virustotal: No API key set\n")
    found = health.report(tmp_path)
    assert found["ok"] and found["skipped"] == {"virustotal": "No API key set"}
    assert found["blind"] == ["Sources that need an API key were not asked"]


def test_broken_modules(tmp_path):
    (tmp_path / "console.log").write_text(
        "[ERRR] Setup hard-failed for nuclei: no templates\n"
        "[ERRR] nuclei: Setting error state\n"
        "\x1b[1;38;5;196m[ERRR]\x1b[0m crt: Setting error state: Setting error state due to 5 failed HTTP requests\n"
        "[ERRR] Failed to install dependencies for 2 modules: gowitness,strange (--force to run module anyway)\n"
        "[INFO] Setup soft-failed for crt: slow\n"
    )
    (tmp_path / "scan.log").write_text(
        LOG.format("ERROR", "bbot.modules.crt", "Setting error state: again")
        + LOG.format("ERROR", "bbot.modules.certspotter", "Setting error state: Setting error state due to 5 failed")
        + LOG.format("ERROR", "bbot.modules.portscan", "Critical failure in module portscan: boom")
    )
    found = health.report(tmp_path)
    assert not found["ok"] and not found["skipped"]
    assert set(found["failed"]) == {"nuclei", "crt", "gowitness", "strange", "certspotter", "portscan"}
    assert found["failed"]["nuclei"] == "no templates"
    assert found["blind"] == [
        "Subdomains from certificate logs may be missing",
        "Screenshots may be missing",
        "Known vulnerabilities may be missing",
        "Open ports may be missing",
        "Results from strange may be missing",
    ]


def test_failed_checks_of_the_kit_count(tmp_path):
    (tmp_path / "kit.json").write_text(json.dumps({"failed": {"email": "no DNS answer for example.com"}}))
    found = health.report(tmp_path)
    assert found["failed"] == {"email": "no DNS answer for example.com"}
    assert found["blind"] == ["Mail security problems may be missing"]
    (tmp_path / "kit.json").write_text("[broken")
    assert health.report(tmp_path)["ok"]


def test_text_from_servers_cannot_hide_or_invent_much(tmp_path):
    (tmp_path / "console.log").write_text(
        "[URL]  http://x/ - [Setup hard-failed for nuclei: x]\n[INFO] excavate: found Setup hard-failed for nuclei: x\n"
    )
    assert health.report(tmp_path)["ok"]


def test_errors_that_a_module_survived(tmp_path):
    (tmp_path / "console.log").write_text(
        '[ERRR] Error in git.handle_event(URL("http://x/")): git.py:20:handle_event(): boom\n'
        "[CRIT] Error in BaseModule._worker(): base.py:1:x(): boom\n"
        "[WARN] http: http Cancelling event handler task http.handle_batch() because it's been running for 9s\n"
        "[INFO] nuclei: [FTL] Could not run nuclei: no templates provided\n"
    )
    assert health.report(tmp_path)["ok"]
    assert set(health.errors(tmp_path)) == {"git", "", "http", "nuclei"}


def test_phrases_name_real_modules():
    modules = set(gate.resolve(["-m", "http"]).module_loader.preloaded())
    assert set(health.PHRASES) - modules <= {"email", "lookalike", "certificate"}
