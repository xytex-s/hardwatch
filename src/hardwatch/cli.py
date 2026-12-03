"""Command-line entry point.

Exit codes (documented in the README and kept stable):
    0  ran successfully, nothing at or above --fail-on
    1  ran successfully, findings at or above --fail-on
    2  usage error
    3  internal error
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from hardwatch import __version__
from hardwatch.audit import exceeds_threshold, run_checks
from hardwatch.context import AuditContext
from hardwatch.models import Severity
from hardwatch.privileges import ROOT_NOTICE, is_root
from hardwatch.registry import all_checks, select
from hardwatch.report.text import render
from hardwatch.system import SystemView

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_INTERNAL = 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hardwatch",
        description=(
            "Read-only hardening and detection-readiness auditor for Debian and Ubuntu. "
            "It never changes the system it runs on."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    audit = sub.add_parser(
        "audit",
        help="check this host's security configuration",
        description="Check this host's security configuration. Read-only.",
    )
    audit.add_argument(
        "--root",
        default="/",
        metavar="PATH",
        help=(
            "audit a Linux filesystem mounted at PATH instead of this host "
            "(commands are disabled, only files are read)"
        ),
    )
    audit.add_argument(
        "--only",
        metavar="CATEGORIES",
        help="comma-separated check categories to run, e.g. 'ssh'",
    )
    audit.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        metavar="SEVERITY",
        help="exit with code 1 if any check fails at this severity or above "
        "(info, low, medium, high, critical)",
    )
    return parser


def _error(message: str) -> int:
    print(f"hardwatch: error: {message}", file=sys.stderr)
    return EXIT_USAGE


def _audit(args: argparse.Namespace) -> int:
    if args.root == "/" and not sys.platform.startswith("linux"):
        return _error(
            "hardwatch audits Linux hosts. On this system, use --root to point at a "
            "Linux filesystem (for example a mounted VM disk)."
        )
    try:
        root_path = Path(args.root).resolve(strict=True)
        # Commands describe the machine running hardwatch, so they only make sense
        # when auditing that same machine.
        live_host = root_path == Path(root_path.anchor)
        view = SystemView(root_path, allow_commands=live_host)
    except (FileNotFoundError, NotADirectoryError):
        return _error(f"--root {args.root!r} is not an existing directory")

    checks = all_checks()
    if args.only:
        wanted = {c.strip().lower() for c in args.only.split(",") if c.strip()}
        known = {c.meta.category for c in checks}
        unknown = wanted - known
        if unknown:
            return _error(
                f"unknown categories: {', '.join(sorted(unknown))} "
                f"(known: {', '.join(sorted(known))})"
            )
        checks = select(checks, wanted)

    running_as_root = is_root()
    if running_as_root:
        print(ROOT_NOTICE, file=sys.stderr)
    if not live_host:
        print(f"Auditing files under {root_path}; commands are disabled.", file=sys.stderr)

    findings = run_checks(AuditContext(view, is_root=running_as_root), checks)
    print(render(findings, ran_as_root=running_as_root))

    fail_on = Severity(args.fail_on) if args.fail_on else None
    return EXIT_FINDINGS if exceeds_threshold(findings, fail_on) else EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return an exit code. ``argv`` defaults to ``sys.argv[1:]``."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return EXIT_USAGE
    if args.command == "audit":
        return _audit(args)

    # Not reachable: argparse rejects unknown commands. parser.error() exits with EXIT_USAGE.
    parser.error(f"unknown command: {args.command}")  # pragma: no cover
