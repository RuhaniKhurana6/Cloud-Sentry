"""AccessForge — Misconfiguration & Data-Exposure Risk Engine.

Scans the *configuration* of each stored file and reports findings with a
severity, an educational risk score, why it matters and a remediation. Where a
rule needs to know who can actually do what, it asks the decision engine
(``evaluate_access``) instead of re-implementing authorization rules.

IMPORTANT: the 0–100 risk scores and the posture score are simplified
EDUCATIONAL heuristics. They are not CVSS, CIS, NIST or any commercial CSPM
score, and nothing here scans real AWS / Azure / GCP resources.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from core.access_control import evaluate_access
from core.models import (
    AccessPolicy,
    Action,
    Role,
    Sensitivity,
    StorageObject,
    User,
    find_user,
)
from core.policy import RECOMMENDED_CONFIG

EDUCATIONAL_DISCLAIMER = (
    "Risk scores are a simple heuristic for prioritising fixes, not an industry-standard metric (such as CVSS)."
)

SEVERITIES: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
POSTURE_PENALTY = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 6, "LOW": 2}
SENSITIVE = (Sensitivity.CONFIDENTIAL, Sensitivity.RESTRICTED)


@dataclass(frozen=True)
class Finding:
    finding_id: str
    rule: str
    object_id: str
    object: str
    sensitivity: Sensitivity
    policy: AccessPolicy
    severity: str
    score: int
    issue: str
    why: str
    remediation: str
    fix: dict[str, Any] = field(default_factory=dict)

    def fix_description(self, obj: StorageObject, users: list[User]) -> list[tuple[str, str, str]]:
        """List of (setting, current value, new value) the fix would change."""
        rows: list[tuple[str, str, str]] = []
        for key, new in self.fix.items():
            if key == "policy":
                rows.append(("Access policy", obj.policy.value, new.value))
            elif key == "allowed_roles":
                rows.append(("Allowed roles", obj.allowed_roles_label, ", ".join(r.value for r in new) or "—"))
            elif key == "owner":
                old_u, new_u = find_user(users, obj.owner), find_user(users, new)
                rows.append(("Owner", old_u.name if old_u else obj.owner, new_u.name if new_u else new))
            elif key == "versioning":
                rows.append(("Versioning", "Disabled", "Enabled"))
        return rows

    def to_dict(self) -> dict[str, Any]:
        return {
            "Finding ID": self.finding_id,
            "Severity": self.severity,
            "Risk Score": self.score,
            "Object": self.object,
            "Sensitivity": self.sensitivity.value,
            "Policy": self.policy.value,
            "Issue": self.issue,
            "Why It Matters": self.why,
            "Recommended Remediation": self.remediation,
        }


def _policy_fix(obj: StorageObject) -> dict[str, Any]:
    policy, roles = RECOMMENDED_CONFIG[obj.sensitivity]
    return {"policy": policy, "allowed_roles": roles}


def _recommended_text(obj: StorageObject) -> str:
    policy, roles = RECOMMENDED_CONFIG[obj.sensitivity]
    roles_txt = f" with allowed roles [{', '.join(r.value for r in roles)}]" if roles else ""
    return f"Change the policy to '{policy.value}'{roles_txt}."


def _non_admin_modifiers(obj: StorageObject, users: list[User]) -> list[str]:
    """Names of non-Admin identities the engine lets WRITE or DELETE ``obj``.

    Uses one synthetic non-owner per role plus the real owner, so the answer
    reflects the engine's actual behaviour.
    """
    probes = [User(id="PROBE", name=f"any {r.value}", role=r) for r in (Role.MANAGER, Role.EMPLOYEE, Role.GUEST)]
    owner = find_user(users, obj.owner)
    if owner and owner.role != Role.ADMIN:
        probes.append(owner)
    names: list[str] = []
    for p in probes:
        if any(evaluate_access(p, obj, a).allowed for a in (Action.WRITE, Action.DELETE)):
            names.append(p.name)
    return names


def analyse_object(obj: StorageObject, users: list[User]) -> list[Finding]:
    """Return every finding for one object (empty list = no issues)."""
    out: list[Finding] = []
    roles = set(obj.allowed_roles)
    s, p = obj.sensitivity, obj.policy

    def add(rule: str, severity: str, score: int, issue: str, why: str, remediation: str, fix: dict[str, Any]) -> None:
        out.append(Finding(f"{rule}-{obj.id}", rule, obj.id, obj.name, s, p, severity, score, issue, why, remediation, fix))

    # --- Public exposure ------------------------------------------------
    if p == AccessPolicy.PUBLIC_READ and s == Sensitivity.RESTRICTED:
        add("R01", "CRITICAL", 100, "Restricted object exposed through public-read",
            "Restricted data (backups, student or credential data) is readable by every identity, including Guests. "
            "This is the classic 'open bucket' data-exposure incident.",
            f"{_recommended_text(obj)} Remove public access immediately and review the audit log for reads.",
            _policy_fix(obj))
    elif p == AccessPolicy.PUBLIC_READ and s == Sensitivity.CONFIDENTIAL:
        add("R02", "CRITICAL", 90, "Confidential object exposed through public-read",
            "Confidential business data (HR, payroll, finance) can be read by Employees and external Guests.",
            f"{_recommended_text(obj)} Restrict access to authorised roles only.", _policy_fix(obj))
    elif p == AccessPolicy.PUBLIC_READ and s == Sensitivity.INTERNAL:
        add("R05", "MEDIUM", 50, "Internal object exposed through public-read",
            "Internal documents become readable by external Guest identities.",
            _recommended_text(obj), _policy_fix(obj))

    # --- Over-broad role lists -------------------------------------------
    if p == AccessPolicy.ROLE_RESTRICTED:
        if s == Sensitivity.RESTRICTED and roles - {Role.ADMIN}:
            if Role.GUEST in roles:
                sev, score = "CRITICAL", 95
            elif Role.EMPLOYEE in roles:
                sev, score = "HIGH", 80
            else:
                sev, score = "MEDIUM", 60
            extra = ", ".join(r.value for r in obj.allowed_roles if r != Role.ADMIN)
            add("R03", sev, score, f"Restricted object shared with non-admin roles ({extra})",
                "Restricted data must be limited to its owner and administrators. Every extra role widens the set "
                "of accounts whose compromise leaks this data.",
                _recommended_text(obj), _policy_fix(obj))
        elif s == Sensitivity.CONFIDENTIAL and roles & {Role.GUEST, Role.EMPLOYEE}:
            if Role.GUEST in roles:
                sev, score, who = "HIGH", 75, "Guest"
            else:
                sev, score, who = "MEDIUM", 55, "Employee"
            add("R04", sev, score, f"Overly broad allowed_roles: Confidential object grants {who}",
                f"The {who} role has no business need for Confidential data; granting it violates least privilege.",
                _recommended_text(obj), _policy_fix(obj))
        elif s == Sensitivity.INTERNAL and Role.GUEST in roles:
            add("R05", "MEDIUM", 45, "Overly broad allowed_roles: Internal object grants Guest",
                "External Guest identities can read internal company documents.",
                _recommended_text(obj), _policy_fix(obj))
        if not roles:
            add("R09", "LOW", 15, "Ambiguous policy: role-restricted with an empty allowed_roles list",
                "The object silently behaves like 'private'; the configuration does not express its intent.",
                _recommended_text(obj), _policy_fix(obj))

    # --- Over-restriction / mismatch (availability, informational) -------
    rec_policy, _ = RECOMMENDED_CONFIG[s]
    if p == AccessPolicy.PRIVATE and s in (Sensitivity.PUBLIC, Sensitivity.INTERNAL, Sensitivity.CONFIDENTIAL):
        add("R09", "LOW", 10, f"Policy stricter than {s.value} classification requires",
            "Not an exposure risk, but legitimate users are blocked, which encourages insecure workarounds "
            "(e-mailing copies, shadow storage).",
            _recommended_text(obj), _policy_fix(obj))

    # --- Ownership --------------------------------------------------------
    owner = find_user(users, obj.owner)
    first_admin = next((u for u in users if u.role == Role.ADMIN and u.is_active), None)
    owner_fix = {"owner": first_admin.id} if first_admin else {}
    if owner is None:
        add("R10", "MEDIUM", 50, "Orphaned object: owner account does not exist",
            "Nobody is accountable for this object and ownership rights cannot be reviewed.",
            "Assign the object to an active Admin or data owner.", owner_fix)
    elif s in SENSITIVE and owner.role == Role.GUEST:
        add("R11", "HIGH", 70, f"{s.value} object owned by a Guest account ({owner.name})",
            "Ownership grants the Guest access to sensitive data regardless of the object policy.",
            "Transfer ownership to an internal Admin or Manager.", owner_fix)
    elif s == Sensitivity.RESTRICTED and owner.role == Role.EMPLOYEE:
        add("R11", "MEDIUM", 50, f"Restricted object owned by an Employee account ({owner.name})",
            "The owner can read and overwrite Restricted data outside administrative control.",
            "Transfer ownership to an Admin and grant the Employee access only if required.", owner_fix)
    elif not owner.is_active:
        add("R10", "LOW", 20, f"Owner account '{owner.name}' is suspended",
            "Objects owned by suspended accounts are often forgotten during access reviews.",
            "Reassign ownership to an active user.", owner_fix)

    # --- Dangerous WRITE / DELETE without versioning ----------------------
    if s in SENSITIVE and not obj.versioning:
        modifiers = _non_admin_modifiers(obj, users)
        if modifiers:
            add("R07", "LOW" if s == Sensitivity.CONFIDENTIAL else "MEDIUM", 25 if s == Sensitivity.CONFIDENTIAL else 45,
                "Non-admin WRITE/DELETE on sensitive data without versioning",
                f"{', '.join(modifiers)} can modify this object and no previous version would be kept, so an accidental "
                "or malicious overwrite is irreversible.",
                "Enable versioning so previous versions are kept, or remove WRITE/DELETE rights from non-admin roles.",
                {"versioning": True})

    return out


def analyse_all(objects: list[StorageObject], users: list[User]) -> list[Finding]:
    findings = [f for obj in objects for f in analyse_object(obj, users)]
    findings.sort(key=lambda f: (SEVERITY_RANK[f.severity], -f.score, f.object))
    return findings


def object_risk_score(obj: StorageObject, users: list[User]) -> tuple[int, str]:
    """(score, severity) of the worst finding for one object; (0, 'SECURE') if none."""
    findings = analyse_object(obj, users)
    if not findings:
        return 0, "SECURE"
    worst = min(findings, key=lambda f: (SEVERITY_RANK[f.severity], -f.score))
    return worst.score, worst.severity


def apply_fix(obj: StorageObject, finding: Finding) -> StorageObject:
    """Return a copy of ``obj`` with the finding's recommended fix applied."""
    return obj.with_changes(**finding.fix)


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    return {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}


def posture_score(findings: list[Finding]) -> int:
    """Educational posture score: 100 minus a fixed penalty per finding."""
    return max(0, 100 - sum(POSTURE_PENALTY[f.severity] for f in findings))


def posture_status(findings: list[Finding]) -> str:
    counts = severity_counts(findings)
    if counts["CRITICAL"]:
        return "CRITICAL"
    if counts["HIGH"]:
        return "HIGH RISK"
    if counts["MEDIUM"]:
        return "WARNING"
    return "SECURE"


def exposure_metrics(objects: list[StorageObject]) -> dict[str, int]:
    public = [o for o in objects if o.policy == AccessPolicy.PUBLIC_READ]
    return {
        "public_objects": len(public),
        "sensitive_public": sum(1 for o in public if o.sensitivity in SENSITIVE),
        "restricted_objects": sum(1 for o in objects if o.sensitivity == Sensitivity.RESTRICTED),
        "guest_readable_sensitive": sum(
            1 for o in objects
            if o.sensitivity in SENSITIVE
            and (o.policy == AccessPolicy.PUBLIC_READ or (o.policy == AccessPolicy.ROLE_RESTRICTED and Role.GUEST in o.allowed_roles))
        ),
    }


def who_can(obj: StorageObject, users: list[User], action: Action = Action.READ) -> list[User]:
    """Users the engine currently lets perform ``action`` on ``obj``."""
    return [u for u in users if evaluate_access(u, obj, action).allowed]


__all__ = [
    "EDUCATIONAL_DISCLAIMER",
    "Finding",
    "SEVERITIES",
    "analyse_all",
    "analyse_object",
    "apply_fix",
    "exposure_metrics",
    "object_risk_score",
    "posture_score",
    "posture_status",
    "severity_counts",
    "who_can",
]
