from __future__ import annotations

import pytest

from conftest import MakeRoot
from fakes import FakeRunner
from hardwatch.checks.ssh import ROOT_LOGIN, root_login_disabled
from hardwatch.context import AuditContext
from hardwatch.models import Status
from hardwatch.system import SystemView


def _run(make_root: MakeRoot, files: dict[str, str]) -> tuple[Status, str, str | None]:
    ctx = AuditContext(SystemView(make_root(files), FakeRunner()), is_root=False)
    finding = root_login_disabled(ctx)
    assert finding.check is ROOT_LOGIN
    return finding.status, finding.message, finding.remediation


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("no", Status.PASS),
        ("yes", Status.FAIL),
        ("prohibit-password", Status.FAIL),  # policy: matches CIS, see the check's docstring
        ("without-password", Status.FAIL),  # old name for prohibit-password
        ("forced-commands-only", Status.FAIL),
        ("NO", Status.PASS),  # values are case-insensitive
        ("maybe", Status.WARN),  # unknown values need a human
    ],
)
def test_root_login_values(make_root: MakeRoot, value: str, expected: Status) -> None:
    status, _, _ = _run(make_root, {"/etc/ssh/sshd_config": f"PermitRootLogin {value}\n"})
    assert status is expected


def test_unset_means_openssh_default_which_fails(make_root: MakeRoot) -> None:
    status, message, fix = _run(make_root, {"/etc/ssh/sshd_config": "UsePAM yes\n"})
    assert status is Status.FAIL
    assert "prohibit-password" in message
    assert fix is not None and "/etc/ssh/sshd_config" in fix


def test_fix_points_at_the_drop_in_that_sets_it(make_root: MakeRoot) -> None:
    files = {
        "/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n",
        "/etc/ssh/sshd_config.d/50-cloud-init.conf": "PermitRootLogin yes\n",
    }
    status, _, fix = _run(make_root, files)
    assert status is Status.FAIL
    assert fix is not None
    assert "/etc/ssh/sshd_config.d/50-cloud-init.conf" in fix
    assert "lock yourself out" in fix  # the fix warns before it can hurt


def test_match_block_override_is_a_warning(make_root: MakeRoot) -> None:
    config = "PermitRootLogin no\nMatch Address 192.168.1.0/24\n  PermitRootLogin yes\n"
    status, message, _ = _run(make_root, {"/etc/ssh/sshd_config": config})
    assert status is Status.WARN
    assert "Match block" in message


def test_not_installed_is_skipped(make_root: MakeRoot) -> None:
    status, message, _ = _run(make_root, {})
    assert status is Status.SKIP
    assert "not installed" in message


def test_sshd_t_old_name_is_reported_as_current_name(make_root: MakeRoot) -> None:
    # Found on a real Debian 13 VM: with no PermitRootLogin set anywhere, sshd -T
    # prints the default as "without-password", the old name for prohibit-password.
    runner = FakeRunner()
    runner.add("sshd-effective-config", stdout="port 22\npermitrootlogin without-password\n")
    view = SystemView(make_root({"/etc/ssh/sshd_config": "UsePAM yes\n"}), runner)

    finding = root_login_disabled(AuditContext(view, is_root=True))

    assert finding.status is Status.FAIL
    assert "(PermitRootLogin prohibit-password)" in finding.message
    assert finding.evidence["PermitRootLogin"] == "prohibit-password"
    assert finding.evidence["reported_as"] == "without-password"
