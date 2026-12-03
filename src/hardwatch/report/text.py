"""Plain-text report for a person at a terminal."""

from __future__ import annotations

import textwrap
from collections import Counter
from collections.abc import Sequence

from hardwatch.models import Finding, Status
from hardwatch.report.sanitize import clean

WIDTH = 100
_INDENT = " " * 17  # detail lines start under the check ID

# Most urgent first.
_STATUS_ORDER = {Status.FAIL: 0, Status.ERROR: 1, Status.WARN: 2, Status.SKIP: 3, Status.PASS: 4}


def _sort_key(f: Finding) -> tuple[int, int, str]:
    return (_STATUS_ORDER[f.status], -f.severity.rank, f.check.id)


def _wrap(label: str, text: str) -> list[str]:
    return textwrap.wrap(
        f"{label}{clean(text)}",
        width=WIDTH,
        initial_indent=_INDENT,
        subsequent_indent=_INDENT + " " * len(label),
        break_on_hyphens=False,
    )


def render(findings: Sequence[Finding], *, ran_as_root: bool) -> str:
    lines: list[str] = []

    needs_root = sum(1 for f in findings if f.check.requires_root and f.status is Status.SKIP)
    if needs_root and not ran_as_root:
        noun = "check needs" if needs_root == 1 else "checks need"
        lines += [f"[!] Running as a normal user: {needs_root} {noun} root and were skipped.", ""]

    for f in sorted(findings, key=_sort_key):
        severity = f.severity.value.upper() if f.status in (Status.FAIL, Status.WARN) else ""
        lines.append(f"{severity:<8}  {f.status.value.upper():<5}  {f.check.id}  {f.check.title}")
        lines += _wrap("", f.message)
        if f.status is not Status.PASS and "source" in f.evidence:
            lines += _wrap("Source: ", f.evidence["source"])
        if f.remediation:
            lines += _wrap("Fix: ", f.remediation)
        lines.append("")

    counts = Counter(f.status for f in findings)
    noun = "check" if len(findings) == 1 else "checks"
    summary = ", ".join(f"{counts[s]} {s.value}" for s in Status)
    lines.append(f"{len(findings)} {noun}: {summary}")
    return "\n".join(lines)
