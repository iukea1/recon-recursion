"""Keeps presets, the secrets template and the CLI in step with the pinned BBOT."""

import json
import os
import shutil
import subprocess
import sys

import pytest
import yaml

from kit import ROOT, KitError, check, keys, limits, model, register, scanner
from kit import __main__ as command_line
from kit.__main__ import main


def cli(*args, **env):
    return subprocess.run(
        [str(ROOT / "bbot.sh"), *args],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        env={**os.environ, "RECON_ENGINE": "local", "PYTHON": sys.executable, **env},
    )


def test_all_presets_and_scope_files_load():
    failed = [row for row in check.presets() + check.targets() + check.rules() if not row[1]]
    assert not failed


def test_secrets_template_matches_bbot():
    template = yaml.safe_load((ROOT / "secrets.example.yml").read_text())["modules"]
    listed = {name for name, options in template.items() if "api_key" in options}
    assert listed == set(keys.report())


def test_key_states():
    assert keys.state("") == keys.state(None) == keys.state([]) == "missing"
    assert keys.state(["YOUR_VIRUSTOTAL_KEY"]) == "placeholder"
    assert keys.state(["abc", "def"]) == "set"


def test_keys_are_never_printed(tmp_path):
    config = tmp_path / ".config/bbot"
    config.mkdir(parents=True)
    (config / "secrets.yml").write_text("modules: {virustotal: {api_key: s3cr3t-value}}")
    out = cli("keys", "--json", HOME=str(tmp_path))
    assert json.loads(out.stdout)["virustotal"] == "set"
    assert "s3cr3t-value" not in out.stdout + out.stderr


def test_dry_run_is_allowed_for_the_lab():
    out = cli("scan", "lab", "passive", "--dry-run")
    assert out.returncode == 0, out.stderr
    assert "nothing was scanned" in out.stdout


@pytest.mark.parametrize("flag, setting", [("--alerts", "webhook_url"), ("--server", "headers")])
def test_missing_destination_is_caught_early(tmp_path, flag, setting):
    out = cli("scan", "lab", "passive", "--dry-run", flag, HOME=str(tmp_path))
    assert out.returncode == 1
    assert setting in out.stderr


def test_refusals_exit_nonzero(capsys):
    assert main(["scan", "example"]) == 1
    assert "expired" in capsys.readouterr().err
    assert main(["scan", "lab", "../targets/lab"]) == 1
    assert "no profile" in capsys.readouterr().err


def test_old_style_call_explains_itself():
    out = cli("-t", "example.com")
    assert out.returncode == 2
    assert "scope file" in out.stderr


@pytest.mark.parametrize("answer", [EOFError, KeyboardInterrupt])
def test_a_scan_can_be_cancelled_at_the_prompt(monkeypatch, answer):
    def interrupted(_):
        raise answer

    monkeypatch.setattr("builtins.input", interrupted)
    with pytest.raises(KitError, match="nothing was scanned"):
        command_line._confirm()


@pytest.fixture
def bbot(monkeypatch, tmp_path):
    """Records how BBOT would be started. Nothing starts."""
    calls = []

    def popen(command, **options):
        calls.append((command, options))
        raise KitError("no BBOT in this test")

    monkeypatch.setattr(model, "SCANS", tmp_path / "scans")
    monkeypatch.setattr(model, "STATE", tmp_path / "state")
    monkeypatch.setattr(scanner.subprocess, "Popen", popen)
    return calls


def at_terminal(monkeypatch, yes):
    monkeypatch.setattr("sys.stdin", type("In", (), {"isatty": lambda self: yes})())


@pytest.mark.parametrize("terminal, extra, asked", [(True, [], 1), (True, ["--", "-y"], 0), (False, [], 0)])
def test_the_prompt_is_only_for_people(monkeypatch, bbot, capsys, terminal, extra, asked):
    prompts = []
    at_terminal(monkeypatch, terminal)
    monkeypatch.setattr(command_line, "_confirm", lambda: prompts.append(len(bbot)))
    assert main(["scan", "lab", "lab", *extra]) == 1  # the fake BBOT writes no results
    assert prompts == [0] * asked  # before BBOT starts
    ((command, options),) = bbot
    assert options["stdin"] is subprocess.DEVNULL  # BBOT must never wait on its own prompt
    assert "--yes" not in command  # it would also trust custom module folders
    shown = capsys.readouterr().out
    assert shown.count("Authorized:") == 1 and "nothing was scanned" not in shown


def test_a_cancelled_scan_never_starts(monkeypatch, bbot, capsys):
    at_terminal(monkeypatch, True)
    monkeypatch.setattr("builtins.input", lambda _: (_ for _ in ()).throw(KeyboardInterrupt))
    assert main(["scan", "lab", "lab"]) == 1
    assert "nothing was scanned" in capsys.readouterr().err and not bbot


def test_ctrl_c_during_a_scan_exits_cleanly(monkeypatch, bbot, capsys):
    def interrupted(*_, **__):
        raise KeyboardInterrupt

    at_terminal(monkeypatch, False)
    monkeypatch.setattr(scanner.subprocess, "Popen", interrupted)
    assert main(["scan", "lab", "lab"]) == 130
    assert "stopped" in capsys.readouterr().err


# Reading results on the command line


@pytest.fixture
def results(monkeypatch, tmp_path):
    """The recorded lab scan as the only one of the lab."""
    scan = next((ROOT / "tests/fixtures").glob("lab.lab.*"))
    shutil.copytree(scan, tmp_path / "scans" / scan.name)
    monkeypatch.setattr(model, "SCANS", tmp_path / "scans")
    monkeypatch.setattr(model, "STATE", tmp_path / "state")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_issues_are_listed(results, capsys):
    assert main(["issues", "lab"]) == 0
    assert "Exposed .git config" in capsys.readouterr().out
    assert main(["issues", "lab", "--json"]) == 0
    (issue,) = json.loads(capsys.readouterr().out)
    register.act("lab", issue["id"], "close", reason="shut down")
    assert main(["issues", "lab"]) == 0
    assert "0 open" in capsys.readouterr().out
    assert main(["issues", "lab", "--all"]) == 0
    assert "fixed" in capsys.readouterr().out


def test_scan_text_can_not_drive_the_terminal():
    assert command_line._plain("a\x1b[2Jb\nc\u202e") == "a [2Jb c "


def test_affected_systems_are_listed(results, capsys):
    assert main(["affected", "lab", "python"]) == 0
    assert "staging.lab.test" in capsys.readouterr().out
    assert main(["affected", "nobody", "python"]) == 1


def test_the_report_is_written(results, capsys, monkeypatch):
    assert main(["report", "lab"]) == 0
    assert "<title>" in (results / "lab-report.html").read_text()
    assert main(["report", "lab", "-o", "-"]) == 0
    assert "</html>" in capsys.readouterr().out
    monkeypatch.setenv("RECON_OUT", str(results))
    assert main(["report", "lab", "-o", "/tmp/x.html"]) == 1  # would vanish with the container
    assert main(["report", "lab", "-o", "../x.html"]) == 1
    assert main(["report", "lab", "-o", "y.html"]) == 0
    assert (results / "y.html").is_file()


def test_stop_and_resume(results, capsys):
    assert main(["stop", "lab"]) == 0
    assert limits.stopped("lab")
    assert main(["scan", "lab", "lab", "--dry-run"]) == 1
    assert main(["resume", "lab"]) == 0
    assert not limits.stopped("lab")
    assert main(["stop"]) == 0 and limits.stopped("lab")
    assert main(["stop", "nobody"]) == 1


def test_the_page_is_never_published_beyond_this_machine():
    script = (ROOT / "bbot.sh").read_text()
    published = [line for line in script.splitlines() if "(-p " in line or "--publish" in line]
    assert published and all('"127.0.0.1:$port:' in line for line in published)


def test_a_feed_without_settings_says_what_to_do(tmp_path):
    for args in (("feed", "lab"), ("scan", "lab", "passive", "--feed", "--dry-run")):
        out = cli(*args, HOME=str(tmp_path))
        assert out.returncode == 1 and "modules.splunk" in out.stderr, out.stderr
    out = cli("feed", "lab", "--print", HOME=str(tmp_path))
    assert (out.returncode, out.stdout) == (0, "")


def test_the_action_never_mixes_input_into_a_script():
    """Text pasted into a script by GitHub would run as code, so inputs only travel as environment variables."""
    steps = yaml.safe_load((ROOT / "action.yml").read_text())["runs"]["steps"]
    scripts = [step["run"] for step in steps if "run" in step]
    assert scripts and not any("${{" in script for script in scripts)
    for script in scripts:
        assert subprocess.run(["bash", "-n"], input=script, text=True).returncode == 0
    assert yaml.safe_load((ROOT / "examples/github-action.yml").read_text())["jobs"]


def test_the_ticket_template_is_complete():
    from kit import tickets

    template = yaml.safe_load((ROOT / "tickets.example.yml").read_text())
    for system, needed in tickets.NEEDED.items():
        assert set(needed) <= set(template[system])


def test_the_analyst_template_is_valid(monkeypatch):
    from kit import analyst

    monkeypatch.setattr(analyst, "_settings_file", lambda: ROOT / "analyst.example.yml")
    assert analyst.settings()["port"] == 11434
