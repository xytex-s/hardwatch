"""Runs checks and turns every outcome, including crashes, into a Finding."""

from __future__ import annotations

from collections.abc import Iterable

from hardwatch.context import AuditContext
from hardwatch.models import Finding, Severity, Status
from hardwatch.registry import Check
from hardwatch.system import SystemAccessError


def run_checks(ctx: AuditContext, checks: Iterable[Check]) -> list[Finding]:
    """Run each check once. One broken check never stops the rest of the audit."""
    findings: list[Finding] = []
    for chk in checks:
        if chk.meta.requires_root and not ctx.is_root:
            findings.append(Finding(chk.meta, Status.SKIP, "Needs root; run with sudo to include"))
            continue
        try:
            findings.append(chk.func(ctx))
        except PermissionError:
            findings.append(
                Finding(chk.meta, Status.SKIP, "Permission denied; run with sudo to include")
            )
        except (OSError, SystemAccessError) as exc:
            findings.append(Finding(chk.meta, Status.ERROR, f"Could not collect data: {exc}"))
        except Exception as exc:  # a bug in one check must not hide every other result
            findings.append(
                Finding(chk.meta, Status.ERROR, f"Internal error ({type(exc).__name__}): {exc}")
            )
    return findings


def exceeds_threshold(findings: Iterable[Finding], fail_on: Severity | None) -> bool:
    """True if any failed finding is at or above ``fail_on``. None means never fail."""
    if fail_on is None:
        return False
    return any(f.failed and f.severity.at_least(fail_on) for f in findings)
