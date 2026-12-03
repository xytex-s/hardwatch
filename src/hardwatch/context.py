"""Per-audit context: one SystemView plus collectors that run at most once."""

from __future__ import annotations

from functools import cached_property

from hardwatch.collectors.ssh import SshdConfig, collect_sshd
from hardwatch.system import SystemView


class AuditContext:
    """What checks receive. Each collector runs the first time a check asks for
    its facts, and the result is reused by every other check in the same audit."""

    def __init__(self, view: SystemView, *, is_root: bool) -> None:
        self.view = view
        self.is_root = is_root

    @cached_property
    def sshd(self) -> SshdConfig | None:
        return collect_sshd(self.view)
