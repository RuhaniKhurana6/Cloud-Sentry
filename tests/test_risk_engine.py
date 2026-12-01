"""Tests for the misconfiguration risk engine and posture scoring."""

from __future__ import annotations

from core.models import AccessPolicy, Role, Sensitivity
from core.risk_engine import analyse_all, analyse_object, apply_fix, posture_score, posture_status
from tests.conftest import MISCONFIGS, misconfigure


def _obj(objects, name):
    return next(o for o in objects if o.name == name)


def test_baseline_has_no_critical_or_high(seed):
    users, objects = seed
    findings = analyse_all(objects, users)
    assert posture_status(findings) == "SECURE"
    assert all(f.severity in ("LOW", "MEDIUM") for f in findings)


def test_restricted_public_read_is_critical(seed):
    users, objects = seed
    obj = _obj(objects, "student_records.csv").with_changes(policy=AccessPolicy.PUBLIC_READ)
    findings = analyse_object(obj, users)
    assert findings[0].rule == "R01" and findings[0].severity == "CRITICAL" and findings[0].score == 100


def test_confidential_public_read_is_critical(seed):
    users, objects = seed
    obj = _obj(objects, "salary_data.csv").with_changes(policy=AccessPolicy.PUBLIC_READ)
    assert any(f.rule == "R02" and f.severity == "CRITICAL" for f in analyse_object(obj, users))


def test_guest_on_confidential_is_high(seed):
    users, objects = seed
    obj = _obj(objects, "employee_records.csv").with_changes(allowed_roles=(Role.ADMIN, Role.MANAGER, Role.GUEST))
    assert any(f.rule == "R04" and f.severity == "HIGH" for f in analyse_object(obj, users))


def test_every_lab_scenario_creates_a_finding_and_fix_resolves_it(seed):
    users, objects = seed
    for key in MISCONFIGS:
        _, broken, _ = misconfigure(objects, key)
        findings = [f for f in analyse_object(broken, users) if f.severity in ("CRITICAL", "HIGH", "MEDIUM")]
        assert findings, key
        fixed = apply_fix(broken, findings[0])
        remaining = [f for f in analyse_object(fixed, users) if f.rule == findings[0].rule]
        assert not remaining, key


def test_posture_drops_with_misconfiguration(seed):
    users, objects = seed
    baseline = posture_score(analyse_all(objects, users))
    broken = [o.with_changes(policy=AccessPolicy.PUBLIC_READ) if o.sensitivity == Sensitivity.RESTRICTED else o for o in objects]
    findings = analyse_all(broken, users)
    assert posture_status(findings) == "CRITICAL"
    assert posture_score(findings) < baseline


def test_orphaned_owner_detected(seed):
    users, objects = seed
    obj = _obj(objects, "salary_data.csv").with_changes(owner="U999")
    assert any(f.rule == "R10" for f in analyse_object(obj, users))
