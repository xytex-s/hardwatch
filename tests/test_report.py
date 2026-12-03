from __future__ import annotations

import pytest

from hardwatch.models import CheckMeta, Finding, Severity, Status
from hardwatch.report.sanitize import clean
from hardwatch.report.text import render

META = CheckMeta(
    id="HW-SSH-001", title="Root login disabled", category="ssh", severity=Severity.HIGH
)
ROOT_META = CheckMeta(
    id="HW-SSH-009", title="Root only", category="ssh", severity=Severity.LOW, requires_root=True
)


@pytest.mark.parametrize(
    ("raw", "safe"),
    [
        ("plain text", "plain text"),
        ("\x1b]0;pwned\x07", "\\x1b]0;pwned\\x07"),  # retitles the terminal if printed raw
        ("\x1b[2J", "\\x1b[2J"),  # clears the screen
        ("line1\nFAKE PASS", "line1\\x0aFAKE PASS"),  # would forge a report line
        ("abc‮dcba", "abc\\u202edcba"),  # right-to-left override ("Trojan Source")
        ("café", "café"),  # ordinary non-ASCII text is left alone
    ],
)
def test_clean(raw: str, safe: str) -> None:
    assert clean(raw) == safe


def test_render_fail_shows_severity_source_and_fix() -> None:
    finding = Finding(
        META,
        Status.FAIL,
        "Root can log in over SSH with a key (PermitRootLogin prohibit-password)",
        evidence={"PermitRootLogin": "prohibit-password", "source": "/etc/ssh/sshd_config"},
        remediation="Set 'PermitRootLogin no'.",
    )
    out = render([finding], ran_as_root=True)
    assert "HIGH      FAIL   HW-SSH-001  Root login disabled" in out
    assert "Source: /etc/ssh/sshd_config" in out
    assert "Fix: Set 'PermitRootLogin no'." in out
    assert out.endswith("1 check: 0 pass, 1 fail, 0 warn, 0 skip, 0 error")


def test_render_puts_failures_first() -> None:
    passed = Finding(META, Status.PASS, "fine")
    failed = Finding(META, Status.FAIL, "bad", remediation="fix")
    out = render([passed, failed], ran_as_root=True)
    assert out.index("FAIL") < out.index("PASS")


def test_render_explains_root_skips_for_normal_user() -> None:
    skipped = Finding(ROOT_META, Status.SKIP, "Needs root")
    assert "1 check needs root" in render([skipped], ran_as_root=False)
    assert "needs root" not in render([skipped], ran_as_root=True).split("\n")[0]


def test_render_sanitises_attacker_controlled_text() -> None:
    hostile = Finding(
        META,
        Status.FAIL,
        "Value \x1b[31mPWNED\x1b[0m",
        evidence={"source": "/etc/ssh/\x1b]0;x\x07"},
        remediation="fix",
    )
    out = render([hostile], ran_as_root=True)
    assert "\x1b" not in out
    assert "\\x1b[31mPWNED" in out
