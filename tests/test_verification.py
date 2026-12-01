"""Tests for the expected-vs-actual verification, unauthorized tests and least privilege."""

from __future__ import annotations

from core.models import AccessPolicy, Decision, Role
from tests.conftest import misconfigure
from core.verification import (
    analyse_least_privilege,
    build_verification,
    featured_unauthorized_tests,
    load_security_test_cases,
    mutant_engine_ignores_allowed_roles,
    run_security_tests,
    summarise,
    unauthorized_rows,
)


def _with(objects, changed):
    return [changed if o.id == changed.id else o for o in objects]


def test_baseline_matrix_fully_passes(seed):
    users, objects = seed
    rows = build_verification(users, objects)
    summary = summarise(rows)
    assert summary.total == len(users) * len(objects) * 3
    assert summary.failed == 0 and summary.percent == 100.0


def test_unauthorized_requests_are_denied_on_baseline(seed):
    users, objects = seed
    negatives = unauthorized_rows(build_verification(users, objects))
    assert negatives and all(r.actual == Decision.DENY for r in negatives)


def test_featured_unauthorized_tests_found_and_pass(seed):
    users, objects = seed
    rows = build_verification(users, objects)
    featured = featured_unauthorized_tests(users, objects, rows)
    assert len(featured) == 4
    assert all(f.row is not None and f.row.result == "PASS" for f in featured)


def test_public_exposure_is_detected_as_unexpected_allow(seed):
    users, objects = seed
    target, _, broken_objects = misconfigure(objects, "restricted_public")
    rows = build_verification(users, broken_objects)
    fails = [r for r in rows if r.result == "FAIL"]
    assert fails and all(r.actual == Decision.ALLOW and r.object == target.name for r in fails)
    assert any(r.role == Role.GUEST for r in fails)


def test_over_restriction_is_unexpected_deny(seed):
    users, objects = seed
    policy_doc = next(o for o in objects if o.name == "company_policy.md")
    rows = build_verification(users, _with(objects, policy_doc.with_changes(policy=AccessPolicy.PRIVATE)))
    fails = [r for r in rows if r.result == "FAIL"]
    assert fails and all(r.actual == Decision.DENY for r in fails)


def test_least_privilege_violation_for_employee_on_salary(seed):
    users, objects = seed
    _, _, broken_objects = misconfigure(objects, "employee_on_salary")
    report = analyse_least_privilege(users, broken_objects)
    assert report.score < 100
    assert any(v.user == "Charlie" and v.object == "salary_data.csv" for v in report.violations)
    assert analyse_least_privilege(users, objects).score == 100


def test_mutation_self_check_detects_faulty_engine():
    cases, _ = load_security_test_cases()
    results = run_security_tests(cases, engine=mutant_engine_ignores_allowed_roles)
    assert any(r.result == "FAIL" for r in results)
