"""Tests that bugpilot_cli.py forwards the right flags to main.py for each
subcommand, without actually spawning main.py as a subprocess."""

import sys

import bugpilot_cli


def _patch_subprocess_call(monkeypatch):
    captured = {}

    def fake_call(cmd):
        captured["cmd"] = cmd
        return 0

    monkeypatch.setattr(bugpilot_cli.subprocess, "call", fake_call)
    return captured


def _patch_argv(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["bugpilot", *args])


def test_test_command_forwards_revalidate_flag(monkeypatch):
    captured = _patch_subprocess_call(monkeypatch)
    _patch_argv(monkeypatch, "test", "http://127.0.0.1:1/")

    bugpilot_cli.cli()

    assert "--revalidate" in captured["cmd"]
    assert "--validate-findings" in captured["cmd"]
    assert "none" in captured["cmd"]


def test_exploit_command_forwards_revalidate_and_lab_validation(monkeypatch):
    captured = _patch_subprocess_call(monkeypatch)
    _patch_argv(monkeypatch, "exploit", "http://127.0.0.1:1/")

    bugpilot_cli.cli()

    assert "--revalidate" in captured["cmd"]
    validate_idx = captured["cmd"].index("--validate-findings")
    assert captured["cmd"][validate_idx + 1] == "all"


def test_scan_command_does_not_forward_revalidate_flag(monkeypatch):
    captured = _patch_subprocess_call(monkeypatch)
    _patch_argv(monkeypatch, "scan", "http://127.0.0.1:1/")

    bugpilot_cli.cli()

    assert "--revalidate" not in captured["cmd"]


def test_list_modules_command_forwards_list_modules_flag(monkeypatch):
    captured = _patch_subprocess_call(monkeypatch)
    _patch_argv(monkeypatch, "list-modules")

    bugpilot_cli.cli()

    assert "--list-modules" in captured["cmd"]
