"""Unit tests for the policy evaluation engine (core.access_control)."""

from __future__ import annotations

import itertools

import pytest

from core.access_control import evaluate_access, normalise_action
from core.models import (
    ALL_ACTIONS,
    ALL_ROLES,
    AccessPolicy,
    AccountStatus,
    Action,
    Decision,
    Role,
    Sensitivity,
    StorageObject,
    User,
)
from core.policy import ROLE_PERMISSIONS
from core.verification import load_security_test_cases, run_security_tests


def make_user(role: Role, uid: str = "U1", status: AccountStatus = AccountStatus.ACTIVE) -> User:
    return User(uid, f"user_{uid}", role, "Test", status)


def make_obj(policy: AccessPolicy, roles=(), owner: str = "OWNER", sens=Sensitivity.CONFIDENTIAL) -> StorageObject:
    return StorageObject("O1", "obj.txt", owner, sens, policy, tuple(roles))


# --- Assignment examples on the real seed data -----------------------------
@pytest.mark.parametrize(
    "user, obj, action, expected",
    [
        ("David", "public_notice.txt", "READ", "ALLOW"),
        ("David", "public_notice.txt", "DELETE", "DENY"),
        ("Alice", "public_notice.txt", "WRITE", "ALLOW"),
        ("Alice", "database_backup.sql", "READ", "ALLOW"),
        ("Charlie", "database_backup.sql", "READ", "DENY"),
        ("Bob", "database_backup.sql", "READ", "DENY"),
        ("David", "student_records.csv", "READ", "DENY"),
        ("Bob", "financial_records.csv", "READ", "ALLOW"),
        ("Bob", "financial_records.csv", "WRITE", "ALLOW"),
        ("Bob", "financial_records.csv", "DELETE", "DENY"),
        ("Charlie", "financial_records.csv", "READ", "DENY"),
        ("David", "financial_records.csv", "READ", "DENY"),
        ("Charlie", "company_policy.md", "READ", "ALLOW"),
        ("Charlie", "company_policy.md", "WRITE", "DENY"),
        ("Charlie", "project_roadmap.md", "WRITE", "ALLOW"),   # owner
        ("Charlie", "project_roadmap.md", "DELETE", "DENY"),   # Employees never delete
        ("Bob", "board_meeting_minutes.md", "DELETE", "ALLOW"),  # Manager owner
        ("Eve", "public_notice.txt", "READ", "DENY"),            # suspended
    ],
)
def test_seed_examples(by_name, user, obj, action, expected):
    users, objects = by_name
    assert evaluate_access(users[user], objects[obj], action).decision.value == expected


def test_trace_explains_role_restricted_denial(by_name):
    users, objects = by_name
    d = evaluate_access(users["Charlie"], objects["financial_records.csv"], Action.READ)
    titles = [s.title for s in d.steps]
    assert d.decision == Decision.DENY and d.rule == "ROLE_NOT_LISTED"
    assert titles[:3] == ["Request received", "Identity check", "Role permission check"]
    assert "Allowed roles" in titles and titles[-1] == "Request DENY"


def test_action_normalisation():
    assert normalise_action(" read ") == Action.READ
    with pytest.raises(ValueError):
        normalise_action("EXECUTE")


# --- Invariants over every combination --------------------------------------
COMBOS = list(
    itertools.product(
        ALL_ROLES,
        list(AccessPolicy),
        [(), (Role.ADMIN, Role.MANAGER), tuple(ALL_ROLES)],
        [True, False],
        ALL_ACTIONS,
    )
)


@pytest.mark.parametrize("role, policy, roles, owner, action", COMBOS)
def test_invariants(role, policy, roles, owner, action):
    user = make_user(role)
    obj = make_obj(policy, roles, owner="U1" if owner else "OTHER")
    d = evaluate_access(user, obj, action)
    # Role ceiling is never exceeded.
    if action not in ROLE_PERMISSIONS[role]:
        assert d.decision == Decision.DENY
    # Admin can always do everything.
    if role == Role.ADMIN:
        assert d.allowed
    # Only Admin or owner can DELETE.
    if action == Action.DELETE and d.allowed:
        assert role == Role.ADMIN or owner
    # Private objects are owner/Admin only.
    if policy == AccessPolicy.PRIVATE and d.allowed:
        assert role == Role.ADMIN or owner
    # Every decision ends with a DENY/ALLOW trace step.
    assert d.steps[-1].outcome in ("allow", "deny")


@pytest.mark.parametrize("role", ALL_ROLES)
@pytest.mark.parametrize("action", ALL_ACTIONS)
def test_suspended_accounts_always_denied(role, action):
    user = make_user(role, status=AccountStatus.SUSPENDED)
    for policy in AccessPolicy:
        assert not evaluate_access(user, make_obj(policy, ALL_ROLES, owner="U1"), action).allowed


def test_hand_written_suite_passes():
    cases, errors = load_security_test_cases()
    assert not errors
    assert len(cases) >= 30
    failures = [r.to_dict() for r in run_security_tests(cases) if r.result != "PASS"]
    assert failures == []
