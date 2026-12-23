"""Keeps presets, the secrets template and the CLI in step with the pinned BBOT."""

import json
import os
import subprocess
import sys

import pytest
import yaml

from kit import ROOT, KitError, check, keys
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
    failed = [row for row in check.presets() + check.targets() if not row[1]]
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


@pytest.mark.parametrize("terminal, extra, asked", [(True, [], 1), (True, ["--", "-y"], 0), (False, [], 0)])
def test_the_prompt_is_only_for_people(monkeypatch, tmp_path, terminal, extra, asked):
    prompts, commands = [], []
    monkeypatch.setattr(command_line, "SCANS", tmp_path)
    monkeypatch.setattr(command_line, "_confirm", lambda: prompts.append(1))
    monkeypatch.setattr("sys.stdin", type("In", (), {"isatty": lambda self: terminal})())
    monkeypatch.setattr(command_line.subprocess, "run", lambda cmd, **options: commands.append((cmd, options)) or type("R", (), {"returncode": 1}))
    assert main(["scan", "lab", "lab", *extra]) == 1  # the fake BBOT writes no results
    assert len(prompts) == asked
    cmd, options = commands[0]
    assert options["stdin"] is subprocess.DEVNULL  # BBOT must never wait on its own prompt
    assert "--yes" not in cmd  # it would also trust custom module folders


def test_ctrl_c_during_a_scan_exits_cleanly(monkeypatch, tmp_path, capsys):
    def interrupted(*_, **__):
        raise KeyboardInterrupt

    monkeypatch.setattr(command_line, "SCANS", tmp_path)
    monkeypatch.setattr("sys.stdin", type("In", (), {"isatty": lambda self: False})())
    monkeypatch.setattr(command_line.subprocess, "run", interrupted)
    assert main(["scan", "lab", "lab"]) == 130
    assert "stopped" in capsys.readouterr().err
