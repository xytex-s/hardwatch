"""Check registration and lookup.

A check is a function decorated with ``@check(meta)``. The decorator records it
here; ``all_checks()`` imports the check modules and returns them in ID order,
so output is the same on every run.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable
from dataclasses import dataclass

from hardwatch.context import AuditContext
from hardwatch.models import CheckMeta, Finding

CheckFunc = Callable[[AuditContext], Finding]

# Modules that define checks. Listed explicitly, not discovered from the
# filesystem, so nothing dropped into the package directory gets run.
CHECK_MODULES = ("hardwatch.checks.ssh",)


@dataclass(frozen=True)
class Check:
    meta: CheckMeta
    func: CheckFunc


_REGISTRY: dict[str, Check] = {}


def check(meta: CheckMeta) -> Callable[[CheckFunc], CheckFunc]:
    def register(func: CheckFunc) -> CheckFunc:
        if meta.id in _REGISTRY:
            raise ValueError(f"duplicate check id {meta.id}")
        _REGISTRY[meta.id] = Check(meta, func)
        return func

    return register


def all_checks() -> list[Check]:
    for module in CHECK_MODULES:
        importlib.import_module(module)
    return [_REGISTRY[check_id] for check_id in sorted(_REGISTRY)]


def select(checks: list[Check], categories: set[str] | None = None) -> list[Check]:
    if not categories:
        return checks
    return [c for c in checks if c.meta.category in categories]
