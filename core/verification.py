"""AccessForge — Independent Verification Engine.

Two independent sources are compared:

* **Expected** — derived ONLY from the security requirements baseline
  (``core.policy.ACCESS_REQUIREMENTS``: data sensitivity × role, plus the
  ownership and account-status rules). It never looks at an object's configured
  policy or allowed_roles and never calls the decision engine.
* **Actual** — whatever ``core.access_control.evaluate_access`` returns for the
  object's *current* configuration.

PASS  → Expected == Actual.
FAIL  → either an *unexpected ALLOW* (exposure / possible vulnerability) or an
        *unexpected DENY* (over-restriction — availability issue).

This module also provides:
* the hand-written **Security Test Suite** (``data/test_cases.json``) which
  checks the engine against explicit expected outcomes on synthetic fixtures;
* **unauthorized-access tests** (every request the requirements say must be denied);
* **least-privilege analysis** (permissions granted beyond the requirement);
* a **mutation self-check** that runs the suite against a deliberately broken
  engine to prove the verification can actually detect faults.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.access_control import EngineFn, evaluate_access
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
    ValidationError,
)
from core.policy import ACCESS_REQUIREMENTS, RECOMMENDED_CONFIG, ROLE_PERMISSIONS, actions_label

TEST_CASES_PATH: Path = Path(__file__).resolve().parent.parent / "data" / "test_cases.json"

PASS, FAIL = "PASS", "FAIL"
UNEXPECTED_ALLOW = "Unexpected ALLOW (exposure)"
UNEXPECTED_DENY = "Unexpected DENY (over-restriction)"

SENSITIVITY_SEVERITY: dict[Sensitivity, str] = {
    Sensitivity.RESTRICTED: "CRITICAL",
    Sensitivity.CONFIDENTIAL: "HIGH",
    Sensitivity.INTERNAL: "MEDIUM",
    Sensitivity.PUBLIC: "LOW",
}


# ---------------------------------------------------------------------------
# Expected-access oracle (requirements based)
# ---------------------------------------------------------------------------
def expected_actions(user: User, obj: StorageObject) -> frozenset[Action]:
    """Actions ``user`` SHOULD be able to perform on ``obj`` per the requirements."""
    if user.status != AccountStatus.ACTIVE:
        return frozenset()
    required = set(ACCESS_REQUIREMENTS[obj.sensitivity][user.role])
    if user.id == obj.owner:
        required |= ROLE_PERMISSIONS[user.role]
    return frozenset(required)


def expected_decision(user: User, obj: StorageObject, action: Action) -> Decision:
    return Decision.ALLOW if action in expected_actions(user, obj) else Decision.DENY


# ---------------------------------------------------------------------------
# Expected vs Actual matrix
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class VerificationRow:
    user_id: str
    user: str
    role: Role
    status: AccountStatus
    object_id: str
    object: str
    sensitivity: Sensitivity
    policy: AccessPolicy
    is_owner: bool
    action: Action
    expected: Decision
    actual: Decision
    reason: str

    @property
    def result(self) -> str:
        return PASS if self.expected == self.actual else FAIL

    @property
    def deviation(self) -> str:
        if self.result == PASS:
            return "—"
        return UNEXPECTED_ALLOW if self.actual == Decision.ALLOW else UNEXPECTED_DENY

    @property
    def is_unauthorized_request(self) -> bool:
        """True when the requirements say this request must be denied."""
        return self.expected == Decision.DENY

    @property
    def security_meaning(self) -> str:
        if self.expected == Decision.DENY:
            if self.actual == Decision.DENY:
                return "Unauthorized request correctly denied."
            return "Potential access-control vulnerability detected — unauthorized request succeeded."
        if self.actual == Decision.ALLOW:
            return "Authorized request correctly allowed."
        return "Legitimate access blocked — configuration is stricter than required."

    def to_dict(self) -> dict[str, Any]:
        return {
            "User": self.user,
            "Role": self.role.value,
            "Object": self.object,
            "Sensitivity": self.sensitivity.value,
            "Policy": self.policy.value,
            "Action": self.action.value,
            "Expected": self.expected.value,
            "Actual": self.actual.value,
            "Result": self.result,
            "Deviation": self.deviation,
            "Engine Reason": self.reason,
        }


def build_verification(
    users: list[User],
    objects: list[StorageObject],
    engine: EngineFn = evaluate_access,
) -> list[VerificationRow]:
    """Evaluate every user × object × action and compare with the expected oracle."""
    rows: list[VerificationRow] = []
    for obj in objects:
        for user in users:
            for action in ALL_ACTIONS:
                actual = engine(user, obj, action)
                rows.append(
                    VerificationRow(
                        user_id=user.id,
                        user=user.name,
                        role=user.role,
                        status=user.status,
                        object_id=obj.id,
                        object=obj.name,
                        sensitivity=obj.sensitivity,
                        policy=obj.policy,
                        is_owner=user.id == obj.owner,
                        action=action,
                        expected=expected_decision(user, obj, action),
                        actual=actual.decision,
                        reason=actual.reason,
                    )
                )
    return rows


@dataclass(frozen=True)
class VerificationSummary:
    total: int
    passed: int
    failed: int
    unexpected_allow: int
    unexpected_deny: int

    @property
    def percent(self) -> float:
        return round(100.0 * self.passed / self.total, 1) if self.total else 100.0


def summarise(rows: list[VerificationRow]) -> VerificationSummary:
    failed = [r for r in rows if r.result == FAIL]
    return VerificationSummary(
        total=len(rows),
        passed=len(rows) - len(failed),
        failed=len(failed),
        unexpected_allow=sum(1 for r in failed if r.actual == Decision.ALLOW),
        unexpected_deny=sum(1 for r in failed if r.actual == Decision.DENY),
    )


def unauthorized_rows(rows: list[VerificationRow]) -> list[VerificationRow]:
    """Negative security tests: every request the requirements say must be DENIED."""
    return [r for r in rows if r.is_unauthorized_request]


# ---------------------------------------------------------------------------
# Featured negative tests (the scenarios named in the assignment brief)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class FeaturedTest:
    test_id: str
    title: str
    row: VerificationRow | None
    missing_reason: str = ""


def featured_unauthorized_tests(
    users: list[User],
    objects: list[StorageObject],
    rows: list[VerificationRow],
) -> list[FeaturedTest]:
    """Locate the four headline negative tests in the live data (if possible)."""
    index = {(r.user_id, r.object_id, r.action): r for r in rows}
    active = [u for u in users if u.is_active]

    def first_user(role: Role, exclude_owner_of: StorageObject | None = None) -> User | None:
        return next(
            (u for u in active if u.role == role and (exclude_owner_of is None or u.id != exclude_owner_of.owner)),
            None,
        )

    def pick(test_id: str, title: str, role: Role, action: Action, predicate) -> FeaturedTest:
        for obj in objects:
            if not predicate(obj):
                continue
            user = first_user(role, obj)
            if user is not None:
                return FeaturedTest(test_id, title, index.get((user.id, obj.id, action)))
        return FeaturedTest(test_id, title, None, "No matching active user/object in the current dataset.")

    admin_ids = {u.id for u in users if u.role == Role.ADMIN}
    return [
        pick("UT-01", "Guest → Restricted object → READ", Role.GUEST, Action.READ,
             lambda o: o.sensitivity == Sensitivity.RESTRICTED),
        pick("UT-02", "Employee → private object owned by Admin → DELETE", Role.EMPLOYEE, Action.DELETE,
             lambda o: o.policy == AccessPolicy.PRIVATE and o.owner in admin_ids),
        pick("UT-03", "Guest → Confidential role-restricted object → WRITE", Role.GUEST, Action.WRITE,
             lambda o: o.sensitivity == Sensitivity.CONFIDENTIAL and o.policy == AccessPolicy.ROLE_RESTRICTED),
        pick("UT-04", "Manager → Admin-only (Restricted, Admin-owned) object → DELETE", Role.MANAGER, Action.DELETE,
             lambda o: o.sensitivity == Sensitivity.RESTRICTED and o.owner in admin_ids),
    ]


# ---------------------------------------------------------------------------
# Least privilege
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PrivilegeViolation:
    user: str
    role: Role
    object: str
    sensitivity: Sensitivity
    policy: AccessPolicy
    current: frozenset[Action]
    recommended: frozenset[Action]
    excess: frozenset[Action]
    severity: str
    explanation: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "Severity": self.severity,
            "User": self.user,
            "Role": self.role.value,
            "Object": self.object,
            "Sensitivity": self.sensitivity.value,
            "Policy": self.policy.value,
            "Current Permission": actions_label(self.current),
            "Recommended Permission": actions_label(self.recommended),
            "Excess": actions_label(self.excess),
            "Why It Matters": self.explanation,
            "Remediation": self.remediation,
        }


@dataclass(frozen=True)
class LeastPrivilegeReport:
    violations: list[PrivilegeViolation]
    granted: int
    justified: int
    excess: int

    @property
    def score(self) -> int:
        """% of currently granted permissions that are justified by requirements."""
        return 100 if self.granted == 0 else round(100 * self.justified / self.granted)


def recommended_fix_text(obj: StorageObject) -> str:
    policy, roles = RECOMMENDED_CONFIG[obj.sensitivity]
    roles_txt = f" with allowed_roles [{', '.join(r.value for r in roles)}]" if roles else ""
    return f"Set '{obj.name}' to '{policy.value}'{roles_txt} (least-privilege baseline for {obj.sensitivity.value} data)."


def analyse_least_privilege(
    users: list[User],
    objects: list[StorageObject],
    rows: list[VerificationRow] | None = None,
) -> LeastPrivilegeReport:
    """Find permissions granted beyond the requirement baseline."""
    rows = rows if rows is not None else build_verification(users, objects)
    objects_by_id = {o.id: o for o in objects}
    actual: dict[tuple[str, str], set[Action]] = {}
    expected: dict[tuple[str, str], set[Action]] = {}
    meta: dict[tuple[str, str], VerificationRow] = {}
    for r in rows:
        key = (r.user_id, r.object_id)
        meta.setdefault(key, r)
        actual.setdefault(key, set())
        expected.setdefault(key, set())
        if r.actual == Decision.ALLOW:
            actual[key].add(r.action)
        if r.expected == Decision.ALLOW:
            expected[key].add(r.action)

    violations: list[PrivilegeViolation] = []
    granted = justified = 0
    for key, current in actual.items():
        needed = expected[key]
        granted += len(current)
        justified += len(current & needed)
        extra = current - needed
        if not extra:
            continue
        r = meta[key]
        obj = objects_by_id[r.object_id]
        verbs = " and ".join(a.value for a in ALL_ACTIONS if a in extra)
        violations.append(
            PrivilegeViolation(
                user=r.user,
                role=r.role,
                object=r.object,
                sensitivity=r.sensitivity,
                policy=r.policy,
                current=frozenset(current),
                recommended=frozenset(needed),
                excess=frozenset(extra),
                severity=SENSITIVITY_SEVERITY[r.sensitivity],
                explanation=(
                    f"The {r.role.value} role can {verbs} {r.sensitivity.value} data in '{r.object}', "
                    f"which is beyond its expected business requirement."
                ),
                remediation=recommended_fix_text(obj),
            )
        )
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    violations.sort(key=lambda v: (order[v.severity], v.object, v.user))
    return LeastPrivilegeReport(violations, granted, justified, granted - justified)


# ---------------------------------------------------------------------------
# Hand-written security test suite (data/test_cases.json)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SecurityTestCase:
    test_id: str
    group: str
    scenario: str
    role: Role
    status: AccountStatus
    is_owner: bool
    sensitivity: Sensitivity
    policy: AccessPolicy
    allowed_roles: tuple[Role, ...]
    action: Action
    expected: Decision

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SecurityTestCase":
        try:
            return cls(
                test_id=str(data["id"]),
                group=str(data.get("group", "general")),
                scenario=str(data["scenario"]),
                role=Role(data["role"]),
                status=AccountStatus(data.get("status", "Active")),
                is_owner=bool(data.get("owner", False)),
                sensitivity=Sensitivity(data["sensitivity"]),
                policy=AccessPolicy(data["policy"]),
                allowed_roles=tuple(Role(r) for r in data.get("allowed_roles", [])),
                action=Action(data["action"]),
                expected=Decision(data["expected"]),
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise ValidationError(f"Invalid test case {data.get('id', '?')}: {exc}") from exc

    def fixtures(self) -> tuple[User, StorageObject]:
        """Synthetic user/object pair isolated from the live data store."""
        user = User(id="T-USER", name=f"Test{self.role.value}", role=self.role, department="QA", status=self.status)
        obj = StorageObject(
            id=f"T-{self.test_id}",
            name=f"fixture_{self.test_id.lower().replace('-', '_')}.dat",
            owner="T-USER" if self.is_owner else "T-OTHER",
            sensitivity=self.sensitivity,
            policy=self.policy,
            allowed_roles=self.allowed_roles,
        )
        return user, obj


@dataclass(frozen=True)
class SecurityTestResult:
    case: SecurityTestCase
    actual: Decision
    reason: str

    @property
    def result(self) -> str:
        return PASS if self.actual == self.case.expected else FAIL

    def to_dict(self) -> dict[str, Any]:
        c = self.case
        context = f"{c.policy.value}"
        if c.policy == AccessPolicy.ROLE_RESTRICTED:
            context += f" [{', '.join(r.value for r in c.allowed_roles) or 'none'}]"
        who = f"{c.role.value}{' (owner)' if c.is_owner else ''}"
        if c.status != AccountStatus.ACTIVE:
            who += f" — {c.status.value}"
        return {
            "Test ID": c.test_id,
            "Group": c.group,
            "Scenario": c.scenario,
            "Identity": who,
            "Object": f"{c.sensitivity.value} · {context}",
            "Action": c.action.value,
            "Expected": c.expected.value,
            "Actual": self.actual.value,
            "Result": self.result,
            "Engine Reason": self.reason,
        }


def load_security_test_cases(path: Path | str = TEST_CASES_PATH) -> tuple[list[SecurityTestCase], list[str]]:
    """Load test cases; return (valid cases, error messages) — never raises on bad data."""
    errors: list[str] = []
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return [], [f"Test-case file not found: {path}"]
    except (OSError, json.JSONDecodeError) as exc:
        return [], [f"Could not read test cases: {exc}"]
    if not isinstance(raw, list):
        return [], ["Test-case file must contain a JSON array."]
    cases: list[SecurityTestCase] = []
    seen: set[str] = set()
    for item in raw:
        try:
            case = SecurityTestCase.from_dict(item)
        except ValidationError as exc:
            errors.append(str(exc))
            continue
        if case.test_id in seen:
            errors.append(f"Duplicate test id {case.test_id} skipped.")
            continue
        seen.add(case.test_id)
        cases.append(case)
    return cases, errors


def run_security_tests(
    cases: list[SecurityTestCase],
    engine: EngineFn = evaluate_access,
) -> list[SecurityTestResult]:
    results = []
    for case in cases:
        user, obj = case.fixtures()
        decision = engine(user, obj, case.action)
        results.append(SecurityTestResult(case, decision.decision, decision.reason))
    return results


def mutant_engine_ignores_allowed_roles(user: User, obj: StorageObject, action: Action):
    """Deliberately FAULTY engine used only for the verification self-check.

    It treats every role-restricted object as if every role were listed — a
    realistic bug (forgetting to check allowed_roles). A trustworthy test suite
    must report FAIL results when run against it.
    """
    if obj.policy == AccessPolicy.ROLE_RESTRICTED:
        obj = obj.with_changes(allowed_roles=ALL_ROLES)
    return evaluate_access(user, obj, action)

