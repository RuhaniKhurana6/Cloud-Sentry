"""AccessForge — the access-control SPECIFICATION (single source of truth).

This module contains *data*, not decision logic:

* ``ROLE_PERMISSIONS``   – what each role may ever do (the role "ceiling").
* ``POLICY_RULES``       – human-readable rules of the three object policies.
* ``ACCESS_REQUIREMENTS``– the security requirement baseline: who SHOULD be able
                           to do what, based only on data sensitivity. The
                           expected access matrix is built from this table,
                           independently of the configured object policies.
* ``RECOMMENDED_CONFIG`` – the least-privilege policy for each sensitivity level,
                           used by the remediation ("Apply Fix") feature.

The decision engine lives in ``core.access_control`` and the expected-matrix
oracle lives in ``core.verification``; both read these tables, neither
duplicates the other's logic.
"""

from __future__ import annotations

from dataclasses import dataclass

from core.models import AccessPolicy, Action, Role, Sensitivity

R, W, D = Action.READ, Action.WRITE, Action.DELETE

# ---------------------------------------------------------------------------
# 1. Role permissions (role ceiling) — applies to every object.
# ---------------------------------------------------------------------------
ROLE_PERMISSIONS: dict[Role, frozenset[Action]] = {
    Role.ADMIN: frozenset({R, W, D}),
    Role.MANAGER: frozenset({R, W, D}),
    Role.EMPLOYEE: frozenset({R, W}),
    Role.GUEST: frozenset({R}),
}

ROLE_DESCRIPTIONS: dict[Role, str] = {
    Role.ADMIN: (
        "Storage-account administrator. May READ, WRITE and DELETE any object "
        "(administrative override, comparable to a bucket owner / root account)."
    ),
    Role.MANAGER: (
        "Business data steward. May READ objects whose policy grants the Manager role, "
        "WRITE role-restricted objects that list Manager, and fully control objects they own."
    ),
    Role.EMPLOYEE: (
        "Regular staff. May READ objects that grant the Employee role and READ/WRITE "
        "objects they own. Employees can never DELETE."
    ),
    Role.GUEST: (
        "External / unauthenticated-equivalent identity. READ-only — may only read "
        "public-read objects or objects that explicitly list Guest."
    ),
}

# Roles (other than Admin) that may WRITE a role-restricted object when listed.
DELEGATED_WRITE_ROLES: frozenset[Role] = frozenset({Role.MANAGER})


# ---------------------------------------------------------------------------
# 2. Object policy rules (shown verbatim in the UI).
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PolicyRule:
    policy: AccessPolicy
    summary: str
    read: str
    write: str
    delete: str
    benefit: str
    risk: str
    example: str
    cloud_analogy: str


POLICY_RULES: dict[AccessPolicy, PolicyRule] = {
    AccessPolicy.PUBLIC_READ: PolicyRule(
        policy=AccessPolicy.PUBLIC_READ,
        summary="Anyone can read; only the owner or an Admin can modify.",
        read="Everyone (every active identity, including Guest)",
        write="Owner or Admin",
        delete="Owner or Admin (if the owner's role permits DELETE)",
        benefit="Convenient sharing of genuinely public content (notices, brochures).",
        risk="Sensitive data placed under public-read is exposed to everyone — the classic "
        "'open bucket' data-exposure incident.",
        example="public_notice.txt (Public) → David (Guest) READ → ALLOW",
        cloud_analogy="S3 'public-read' canned ACL / Azure container with anonymous blob read",
    ),
    AccessPolicy.PRIVATE: PolicyRule(
        policy=AccessPolicy.PRIVATE,
        summary="Only the owner and Admin can access the object.",
        read="Owner or Admin",
        write="Owner or Admin",
        delete="Owner or Admin (if the owner's role permits DELETE)",
        benefit="Strong isolation — the default-deny posture recommended for sensitive data.",
        risk="Low exposure risk; may be over-restrictive if a team legitimately needs access.",
        example="database_backup.sql (Restricted) → David (Guest) READ → DENY",
        cloud_analogy="S3 'private' ACL / private Blob container / GCS uniform private bucket",
    ),
    AccessPolicy.ROLE_RESTRICTED: PolicyRule(
        policy=AccessPolicy.ROLE_RESTRICTED,
        summary="Only roles listed in allowed_roles can read; writes are delegated to Managers.",
        read="Roles in allowed_roles, plus owner and Admin",
        write="Managers in allowed_roles, plus owner and Admin",
        delete="Owner or Admin only",
        benefit="Controlled role-based sharing following least privilege.",
        risk="Over-broad allowed_roles (e.g. adding Guest or Employee to sensitive data) "
        "silently widens access.",
        example="financial_records.csv [Admin, Manager] → Charlie (Employee) READ → DENY",
        cloud_analogy="IAM role-based bucket policy / Azure RBAC 'Storage Blob Data Reader'",
    ),
}

# Ordered evaluation steps of the engine (displayed on the Policy Explorer page).
EVALUATION_ORDER: tuple[str, ...] = (
    "Identity check — the account must exist and be Active (else DENY).",
    "Role permission check — the action must be within the role's permissions (else DENY).",
    "Admin override — Admin is allowed every action on every object.",
    "Ownership — the object's owner is allowed (within their role permissions).",
    "Object policy — public-read / private / role-restricted rules decide the rest.",
    "Default deny — anything not explicitly allowed is denied.",
)


# ---------------------------------------------------------------------------
# 3. Security requirements baseline (expected access by sensitivity).
#    Independent of the configured policy of any particular object.
# ---------------------------------------------------------------------------
ACCESS_REQUIREMENTS: dict[Sensitivity, dict[Role, frozenset[Action]]] = {
    Sensitivity.PUBLIC: {
        Role.ADMIN: frozenset({R, W, D}),
        Role.MANAGER: frozenset({R}),
        Role.EMPLOYEE: frozenset({R}),
        Role.GUEST: frozenset({R}),
    },
    Sensitivity.INTERNAL: {
        Role.ADMIN: frozenset({R, W, D}),
        Role.MANAGER: frozenset({R, W}),
        Role.EMPLOYEE: frozenset({R}),
        Role.GUEST: frozenset(),
    },
    Sensitivity.CONFIDENTIAL: {
        Role.ADMIN: frozenset({R, W, D}),
        Role.MANAGER: frozenset({R, W}),
        Role.EMPLOYEE: frozenset(),
        Role.GUEST: frozenset(),
    },
    Sensitivity.RESTRICTED: {
        Role.ADMIN: frozenset({R, W, D}),
        Role.MANAGER: frozenset(),
        Role.EMPLOYEE: frozenset(),
        Role.GUEST: frozenset(),
    },
}

REQUIREMENT_NOTES: dict[Sensitivity, str] = {
    Sensitivity.PUBLIC: "Anyone may read; only the owner/Admin may change it.",
    Sensitivity.INTERNAL: "Staff (Employee and above) may read; Managers may edit; no Guests.",
    Sensitivity.CONFIDENTIAL: "Managers and Admin only; Employees and Guests must be denied.",
    Sensitivity.RESTRICTED: "Owner and Admin only — nobody else, regardless of role.",
}

OWNER_REQUIREMENT_NOTE = (
    "The owner of an object may perform any action their role permits on it. "
    "Suspended accounts must be denied everything."
)


# ---------------------------------------------------------------------------
# 4. Least-privilege recommended configuration per sensitivity (remediation).
# ---------------------------------------------------------------------------
RECOMMENDED_CONFIG: dict[Sensitivity, tuple[AccessPolicy, tuple[Role, ...]]] = {
    Sensitivity.PUBLIC: (AccessPolicy.PUBLIC_READ, ()),
    Sensitivity.INTERNAL: (AccessPolicy.ROLE_RESTRICTED, (Role.ADMIN, Role.MANAGER, Role.EMPLOYEE)),
    Sensitivity.CONFIDENTIAL: (AccessPolicy.ROLE_RESTRICTED, (Role.ADMIN, Role.MANAGER)),
    Sensitivity.RESTRICTED: (AccessPolicy.PRIVATE, ()),
}


def actions_label(actions: frozenset[Action] | set[Action]) -> str:
    """Compact 'R W D' style label (or '—' for no access)."""
    letters = [a.value[0] for a in (R, W, D) if a in actions]
    return " ".join(letters) if letters else "—"
