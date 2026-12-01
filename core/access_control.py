"""AccessForge — Policy Evaluation Engine.

``evaluate_access(user, obj, action)`` is the ONLY place where an ALLOW/DENY
decision is made. It is pure (no I/O, no logging) and returns a structured
``AccessDecision`` containing the decision, a short reason, the rule that
decided it and an ordered evaluation trace for display.

Evaluation order (documented in ``core.policy.EVALUATION_ORDER``):
  1. Identity check       – account must be Active.
  2. Role permission      – action must be within ROLE_PERMISSIONS[role].
  3. Admin override       – Admin may perform any permitted action.
  4. Ownership            – the owner may perform any action their role permits.
  5. Object policy        – public-read / private / role-restricted.
  6. Default deny.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from core.models import AccessPolicy, Action, Decision, Role, StorageObject, User
from core.policy import DELEGATED_WRITE_ROLES, ROLE_PERMISSIONS


@dataclass(frozen=True)
class TraceStep:
    """One line of the policy-evaluation trace.

    ``outcome`` is one of: 'info', 'pass', 'fail', 'allow', 'deny'.
    """

    title: str
    detail: str
    outcome: str = "info"


@dataclass(frozen=True)
class AccessDecision:
    """Structured result of an access evaluation."""

    decision: Decision
    reason: str
    rule: str
    policy: AccessPolicy
    user_id: str
    user_name: str
    role: Role
    object_id: str
    object_name: str
    action: Action
    is_owner: bool
    steps: tuple[TraceStep, ...] = field(default_factory=tuple)

    @property
    def allowed(self) -> bool:
        return self.decision == Decision.ALLOW

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "reason": self.reason,
            "rule": self.rule,
            "policy": self.policy.value,
            "user": self.user_name,
            "role": self.role.value,
            "object": self.object_name,
            "action": self.action.value,
            "is_owner": self.is_owner,
            "steps": [s.__dict__ for s in self.steps],
        }


EngineFn = Callable[[User, StorageObject, Action], "AccessDecision"]


def normalise_action(action: Action | str) -> Action:
    """Accept an Action or a case-insensitive string; raise ValueError otherwise."""
    if isinstance(action, Action):
        return action
    try:
        return Action(str(action).strip().upper())
    except ValueError as exc:
        valid = ", ".join(a.value for a in Action)
        raise ValueError(f"Unsupported action '{action}'. Must be one of: {valid}.") from exc


def evaluate_access(user: User, obj: StorageObject, action: Action | str) -> AccessDecision:
    """Decide whether ``user`` may perform ``action`` on ``obj``."""
    act = normalise_action(action)
    is_owner = user.id == obj.owner
    roles_txt = ", ".join(r.value for r in obj.allowed_roles) or "none"
    steps: list[TraceStep] = [
        TraceStep(
            "Request received",
            f"{user.name} requests {act.value} on '{obj.name}' "
            f"({obj.sensitivity.value}, policy = {obj.policy.value}).",
        )
    ]

    def finish(decision: Decision, reason: str, rule: str) -> AccessDecision:
        steps.append(
            TraceStep(
                f"Request {decision.value}",
                reason,
                "allow" if decision == Decision.ALLOW else "deny",
            )
        )
        return AccessDecision(
            decision=decision,
            reason=reason,
            rule=rule,
            policy=obj.policy,
            user_id=user.id,
            user_name=user.name,
            role=user.role,
            object_id=obj.id,
            object_name=obj.name,
            action=act,
            is_owner=is_owner,
            steps=tuple(steps),
        )

    # 1. Identity -----------------------------------------------------------
    if not user.is_active:
        steps.append(
            TraceStep("Identity check", f"Account '{user.name}' is {user.status.value}.", "fail")
        )
        return finish(Decision.DENY, "Account is suspended — identity not trusted.", "IDENTITY")
    steps.append(
        TraceStep("Identity check", f"User {user.name} ({user.id}) authenticated; account Active.", "pass")
    )

    # 2. Role permission ceiling ------------------------------------------
    permitted = ROLE_PERMISSIONS[user.role]
    permitted_txt = ", ".join(a.value for a in Action if a in permitted)
    if act not in permitted:
        steps.append(
            TraceStep(
                "Role permission check",
                f"Role {user.role.value} may only {permitted_txt}; {act.value} is outside its permissions.",
                "fail",
            )
        )
        return finish(
            Decision.DENY,
            f"Role {user.role.value} is never permitted to {act.value}.",
            "ROLE_PERMISSION",
        )
    steps.append(
        TraceStep(
            "Role permission check",
            f"Role identified as {user.role.value} (permissions: {permitted_txt}); {act.value} is within them.",
            "pass",
        )
    )

    # 3. Admin override ----------------------------------------------------
    if user.role == Role.ADMIN:
        steps.append(TraceStep("Admin override", "Admin may perform any action on any object.", "pass"))
        return finish(Decision.ALLOW, "Administrative override (Admin role).", "ADMIN_OVERRIDE")
    steps.append(TraceStep("Admin override", f"Not applicable — user is {user.role.value}.", "info"))

    # 4. Ownership ---------------------------------------------------------
    if is_owner:
        steps.append(TraceStep("Ownership", f"{user.name} owns '{obj.name}'.", "pass"))
        return finish(
            Decision.ALLOW,
            f"Object owner may {act.value} (within role permissions).",
            "OWNER",
        )
    steps.append(TraceStep("Ownership", f"{user.name} is not the owner of '{obj.name}'.", "info"))

    # 5. Object policy -----------------------------------------------------
    steps.append(TraceStep("Object policy", f"Applying '{obj.policy.value}' rules.", "info"))

    if obj.policy == AccessPolicy.PUBLIC_READ:
        if act == Action.READ:
            steps.append(TraceStep("public-read rule", "READ is granted to everyone.", "pass"))
            return finish(Decision.ALLOW, "public-read grants READ to everyone.", "PUBLIC_READ")
        steps.append(
            TraceStep("public-read rule", f"{act.value} is reserved for the owner or Admin.", "fail")
        )
        return finish(
            Decision.DENY,
            f"public-read only lets the owner or Admin {act.value}.",
            "PUBLIC_READ_MODIFY",
        )

    if obj.policy == AccessPolicy.PRIVATE:
        steps.append(TraceStep("private rule", "Only the owner or Admin may access.", "fail"))
        return finish(Decision.DENY, "Private object — only the owner or Admin may access.", "PRIVATE")

    if obj.policy == AccessPolicy.ROLE_RESTRICTED:
        in_list = user.role in obj.allowed_roles
        steps.append(
            TraceStep(
                "Allowed roles",
                f"Allowed roles = {roles_txt}. {user.role.value} is "
                f"{'in' if in_list else 'NOT in'} the permitted role list.",
                "pass" if in_list else "fail",
            )
        )
        if not in_list:
            return finish(Decision.DENY, "Role not permitted by allowed_roles.", "ROLE_NOT_LISTED")
        if act == Action.READ:
            return finish(Decision.ALLOW, f"{user.role.value} is listed in allowed_roles.", "ROLE_LISTED_READ")
        if act == Action.WRITE:
            if user.role in DELEGATED_WRITE_ROLES:
                steps.append(TraceStep("Write delegation", f"{user.role.value} may WRITE listed objects.", "pass"))
                return finish(
                    Decision.ALLOW,
                    f"{user.role.value} is listed and holds delegated WRITE rights.",
                    "ROLE_LISTED_WRITE",
                )
            steps.append(
                TraceStep("Write delegation", f"Only Managers (or owner/Admin) may WRITE; {user.role.value} is read-only.", "fail")
            )
            return finish(Decision.DENY, f"{user.role.value} has read-only access to this object.", "WRITE_NOT_DELEGATED")
        steps.append(TraceStep("Delete rule", "DELETE on role-restricted objects is owner/Admin only.", "fail"))
        return finish(Decision.DENY, "Only the owner or Admin may DELETE.", "DELETE_RESTRICTED")

    # 6. Default deny (unreachable for valid enums, kept as a safety net) --
    return finish(Decision.DENY, f"Unknown policy '{obj.policy}' — default deny.", "DEFAULT_DENY")


def effective_actions(user: User, obj: StorageObject, engine: EngineFn = evaluate_access) -> frozenset[Action]:
    """Set of actions the engine currently allows ``user`` on ``obj``."""
    return frozenset(a for a in Action if engine(user, obj, a).allowed)
