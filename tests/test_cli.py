from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from conftest import MakeRoot
from hardwatch import __version__
from hardwatch.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main


def test_version_flag_prints_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"hardwatch {__version__}"


def test_no_command_prints_help_and_returns_usage_code(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main([]) == EXIT_USAGE
    out = capsys.readouterr().out
    assert "usage: hardwatch" in out
    assert "never changes the system" in out


def test_unknown_option_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--definitely-not-a-flag"])
    assert exc.value.code == EXIT_USAGE


def test_runs_as_module() -> None:
    # Fixed argv list, no shell: the same rule the tool itself follows.
    result = subprocess.run(
        [sys.executable, "-m", "hardwatch", "--version"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0
    assert __version__ in result.stdout


# ------------------------------------------------------------------ audit


def test_audit_offline_root_reports_failure(
    make_root: MakeRoot, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_root({"/etc/ssh/sshd_config": "PermitRootLogin yes\n"})
    assert main(["audit", "--root", str(root)]) == EXIT_OK  # no --fail-on: never fails the run
    captured = capsys.readouterr()
    assert "FAIL   HW-SSH-001" in captured.out
    assert "commands are disabled" in captured.err


def test_audit_fail_on_sets_exit_code(make_root: MakeRoot) -> None:
    root = make_root({"/etc/ssh/sshd_config": "PermitRootLogin yes\n"})
    assert main(["audit", "--root", str(root), "--fail-on", "high"]) == EXIT_FINDINGS
    assert main(["audit", "--root", str(root), "--fail-on", "critical"]) == EXIT_OK


def test_audit_passing_host(make_root: MakeRoot, capsys: pytest.CaptureFixture[str]) -> None:
    root = make_root({"/etc/ssh/sshd_config": "PermitRootLogin no\n"})
    assert main(["audit", "--root", str(root), "--only", "ssh", "--fail-on", "info"]) == EXIT_OK
    assert "PASS   HW-SSH-001" in capsys.readouterr().out


def test_audit_unknown_category_is_usage_error(
    make_root: MakeRoot, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_root({})
    assert main(["audit", "--root", str(root), "--only", "dns"]) == EXIT_USAGE
    assert "unknown categories: dns" in capsys.readouterr().err


def test_audit_missing_root_is_usage_error(tmp_path: Path) -> None:
    assert main(["audit", "--root", str(tmp_path / "nope")]) == EXIT_USAGE


def test_audit_refuses_live_audit_on_non_linux(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    assert main(["audit"]) == EXIT_USAGE
    assert "audits Linux hosts" in capsys.readouterr().err
