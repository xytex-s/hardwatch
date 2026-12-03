"""SSH server checks."""

from __future__ import annotations

from hardwatch.collectors.ssh import SSHD_CONFIG, SshdConfig
from hardwatch.context import AuditContext
from hardwatch.models import CheckMeta, Finding, Severity, Status
from hardwatch.registry import check

NOT_INSTALLED = "OpenSSH server is not installed (no /etc/ssh/sshd_config)"

ROOT_LOGIN = CheckMeta(
    id="HW-SSH-001",
    title="Direct root login over SSH is disabled",
    category="ssh",
    severity=Severity.HIGH,
    references=(
        "sshd_config(5): PermitRootLogin",
        "CIS Debian Linux Benchmark: ensure sshd PermitRootLogin is disabled",
    ),
)

_ROOT_LOGIN_RISK = {
    "yes": "Root can log in over SSH with a password or a key",
    "prohibit-password": "Root can log in over SSH with a key",
    "forced-commands-only": "Root can log in over SSH with a key restricted to forced commands",
}

# Old names that OpenSSH still accepts. sshd -T prints "without-password" even
# when the config says "prohibit-password", so reports use the current name.
_ROOT_LOGIN_ALIASES = {"without-password": "prohibit-password"}


@check(ROOT_LOGIN)
def root_login_disabled(ctx: AuditContext) -> Finding:
    """Policy (matches CIS): anything other than ``no`` fails.

    Admins should log in as themselves and use sudo, so every privileged action
    is tied to a person in the logs. A shared root login, even key-only, loses
    that, and gives an attacker with any root key a direct way in.
    """
    sshd = ctx.sshd
    if sshd is None:
        return Finding(ROOT_LOGIN, Status.SKIP, NOT_INSTALLED)

    raw = (sshd.get("PermitRootLogin") or "").lower()
    value = _ROOT_LOGIN_ALIASES.get(raw, raw)
    evidence = {"PermitRootLogin": value, "source": sshd.origin("PermitRootLogin")}
    if raw != value:
        evidence["reported_as"] = raw

    if value == "no":
        if "permitrootlogin" in sshd.match_keywords:
            return Finding(
                ROOT_LOGIN,
                Status.WARN,
                "Root login is disabled globally, but a Match block sets PermitRootLogin "
                "and may allow it for some users or addresses",
                evidence=evidence,
            )
        return Finding(ROOT_LOGIN, Status.PASS, "Root cannot log in over SSH", evidence=evidence)

    if value in _ROOT_LOGIN_RISK:
        return Finding(
            ROOT_LOGIN,
            Status.FAIL,
            f"{_ROOT_LOGIN_RISK[value]} (PermitRootLogin {value})",
            evidence=evidence,
            remediation=_root_login_fix(sshd),
        )

    return Finding(
        ROOT_LOGIN,
        Status.WARN,
        f"Unrecognised PermitRootLogin value {value!r}; check it by hand",
        evidence=evidence,
    )


def _root_login_fix(sshd: SshdConfig) -> str:
    # Point at the file that actually sets it: on Debian that is often a drop-in
    # in /etc/ssh/sshd_config.d/, and editing the main file would change nothing.
    where = sshd.file_for("PermitRootLogin") or SSHD_CONFIG
    return (
        f"Set 'PermitRootLogin no' in {where}. First make sure a non-root account with "
        "sudo can log in over SSH, or you will lock yourself out. Then check the config "
        "with 'sudo sshd -t' and apply it with 'sudo systemctl reload ssh'."
    )
