from __future__ import annotations

from conftest import MakeRoot
from fakes import FakeRunner
from hardwatch.audit import exceeds_threshold, run_checks
from hardwatch.context import AuditContext
from hardwatch.models import CheckMeta, Finding, Severity, Status
from hardwatch.registry import Check, all_checks, select
from hardwatch.system import PathOutsideRootError, SystemView

META = CheckMeta(id="HW-TST-001", title="Test check", category="test", severity=Severity.MEDIUM)
ROOT_META = CheckMeta(
    id="HW-TST-002",
    title="Root-only test check",
    category="test",
    severity=Severity.LOW,
    requires_root=True,
)


def _ctx(make_root: MakeRoot, *, is_root: bool = False) -> AuditContext:
    return AuditContext(SystemView(make_root({}), FakeRunner()), is_root=is_root)


def _passing(_: AuditContext) -> Finding:
    return Finding(META, Status.PASS, "fine")


def _crashing(_: AuditContext) -> Finding:
    raise KeyError("bug in a check")


def _denied(_: AuditContext) -> Finding:
    raise PermissionError("no")


def _escaping(_: AuditContext) -> Finding:
    raise PathOutsideRootError("outside")


def test_root_only_check_is_skipped_for_normal_user(make_root: MakeRoot) -> None:
    [finding] = run_checks(_ctx(make_root), [Check(ROOT_META, _passing)])
    assert finding.status is Status.SKIP
    assert finding.check is ROOT_META


def test_root_only_check_runs_as_root(make_root: MakeRoot) -> None:
    [finding] = run_checks(_ctx(make_root, is_root=True), [Check(ROOT_META, _passing)])
    assert finding.status is Status.PASS


def test_one_crashing_check_does_not_stop_the_audit(make_root: MakeRoot) -> None:
    findings = run_checks(_ctx(make_root), [Check(META, _crashing), Check(META, _passing)])
    assert [f.status for f in findings] == [Status.ERROR, Status.PASS]
    assert "KeyError" in findings[0].message


def test_permission_denied_becomes_skip(make_root: MakeRoot) -> None:
    [finding] = run_checks(_ctx(make_root), [Check(META, _denied)])
    assert finding.status is Status.SKIP


def test_system_refusal_becomes_error(make_root: MakeRoot) -> None:
    [finding] = run_checks(_ctx(make_root), [Check(META, _escaping)])
    assert finding.status is Status.ERROR


def _fail(severity: Severity) -> Finding:
    meta = CheckMeta(id="HW-TST-003", title="t", category="test", severity=severity)
    return Finding(meta, Status.FAIL, "bad", remediation="fix it")


def test_threshold() -> None:
    findings = [_fail(Severity.MEDIUM)]
    assert not exceeds_threshold(findings, None)  # default: never fail the run
    assert exceeds_threshold(findings, Severity.LOW)
    assert exceeds_threshold(findings, Severity.MEDIUM)
    assert not exceeds_threshold(findings, Severity.HIGH)


def test_registry_has_ssh_root_login_and_ids_are_sorted() -> None:
    checks = all_checks()
    ids = [c.meta.id for c in checks]
    assert "HW-SSH-001" in ids
    assert ids == sorted(ids)
    assert select(checks, {"no-such-category"}) == []
