"""AccessForge — file service: every operation is authorized, audited, then executed.

The UI never touches storage directly. Each call:
  1. asks the decision engine (``evaluate_access``) for ALLOW / DENY,
  2. records an audit event with the decision, reason and risk level,
  3. performs the operation only if the decision was ALLOW.
"""

from __future__ import annotations

from dataclasses import dataclass

from core.access_control import AccessDecision, evaluate_access
from core.audit import AuditEvent, AuditLog
from core.data_store import DataStore
from core.models import AccessPolicy, Action, Decision, Role, Sensitivity, StorageObject, User, ValidationError, safe_filename
from core.policy import ROLE_PERMISSIONS
from core.risk_engine import object_risk_score
from core.verification import expected_decision

SENSITIVE = (Sensitivity.CONFIDENTIAL, Sensitivity.RESTRICTED)
MAX_UPLOAD_BYTES = 50 * 1024 * 1024


class AccessDenied(PermissionError):
    """Raised when an operation is not authorized."""


@dataclass(frozen=True)
class AccessResult:
    decision: AccessDecision
    expected: Decision
    risk_level: str
    risk_context: str
    event: AuditEvent | None

    @property
    def allowed(self) -> bool:
        return self.decision.allowed


def assess_risk(decision: AccessDecision, expected: Decision, sensitivity: Sensitivity) -> tuple[str, str]:
    if decision.allowed and expected == Decision.ALLOW:
        return "NONE", "Authorized access."
    if decision.allowed:
        return ("CRITICAL" if sensitivity in SENSITIVE else "HIGH"), (
            "Data exposure — the current configuration allowed a request the security requirements say must be denied."
        )
    if expected == Decision.DENY:
        return ("MEDIUM" if sensitivity in SENSITIVE else "LOW"), "Unauthorized request blocked."
    return "LOW", "Legitimate access blocked — the configuration is stricter than required."


class FileService:
    def __init__(self, store: DataStore, audit: AuditLog) -> None:
        self.store = store
        self.audit = audit

    # ----------------------------------------------------------- core gate
    def authorize(self, user: User, obj: StorageObject, action: Action, source: str = "Files") -> AccessResult:
        decision = evaluate_access(user, obj, action)
        expected = expected_decision(user, obj, action)
        level, context = assess_risk(decision, expected, obj.sensitivity)
        event = self.audit.append(
            user=user.name, role=user.role.value, object=obj.name, sensitivity=obj.sensitivity.value,
            action=action.value, policy=obj.policy.value, decision=decision.decision.value, reason=decision.reason,
            expected=expected.value, unauthorized=expected == Decision.DENY, risk_level=level, source=source,
        )
        return AccessResult(decision, expected, level, context, event)

    # ------------------------------------------------------- file operations
    def download(self, user: User, obj: StorageObject) -> tuple[AccessResult, bytes | None]:
        result = self.authorize(user, obj, Action.READ)
        if not result.allowed:
            return result, None
        if not self.store.blobs.exists(obj.id):
            raise ValidationError(f"The content of '{obj.name}' is missing from storage.")
        return result, self.store.blobs.read(obj.id)

    def download_version(self, user: User, obj: StorageObject, number: int) -> tuple[AccessResult, bytes | None]:
        result = self.authorize(user, obj, Action.READ, source="Files (version)")
        return result, (self.store.blobs.read_version(obj.id, number) if result.allowed else None)

    def signed_url(self, user: User, obj: StorageObject, expires: int = 60) -> tuple[AccessResult, str | None]:
        """Authorize READ, then issue a short-lived pre-signed cloud download link (S3 backend only)."""
        result = self.authorize(user, obj, Action.READ, source="Files (signed link)")
        if not result.allowed or not self.store.blobs.supports_presign:
            return result, None
        return result, self.store.blobs.presigned_url(obj.id, obj.name, expires)

    def replace(self, user: User, obj: StorageObject, data: bytes) -> AccessResult:
        self._check_size(data)
        result = self.authorize(user, obj, Action.WRITE)
        if result.allowed:
            self.store.replace_content(obj, data)
        return result

    def delete(self, user: User, obj: StorageObject) -> AccessResult:
        result = self.authorize(user, obj, Action.DELETE)
        if result.allowed:
            self.store.delete_object(obj.id)
        return result

    def upload(
        self,
        user: User,
        filename: str,
        data: bytes,
        sensitivity: Sensitivity,
        policy: AccessPolicy = AccessPolicy.PRIVATE,
        allowed_roles: tuple[Role, ...] = (),
    ) -> StorageObject:
        """Create a new file owned by ``user``. Non-admins always get a private file."""
        self._check_size(data)
        name = safe_filename(filename)
        if not user.is_active or Action.WRITE not in ROLE_PERMISSIONS[user.role]:
            self.audit.append(
                user=user.name, role=user.role.value, object=name, sensitivity=sensitivity.value, action="UPLOAD",
                policy="—", decision="DENY", reason=f"Role {user.role.value} cannot upload files.", expected="DENY",
                unauthorized=True, risk_level="LOW", source="Files",
            )
            raise AccessDenied(f"Your role ({user.role.value}) is not allowed to upload files.")
        if user.role != Role.ADMIN:
            policy, allowed_roles = AccessPolicy.PRIVATE, ()
        draft = StorageObject(id="NEW", name=name, owner=user.id, sensitivity=sensitivity, policy=policy,
                              allowed_roles=allowed_roles if policy == AccessPolicy.ROLE_RESTRICTED else ())
        created = self.store.create_file(draft, data)
        self.audit.append(
            user=user.name, role=user.role.value, object=created.name, sensitivity=sensitivity.value, action="UPLOAD",
            policy=created.policy.value, decision="ALLOW", reason="New file created by its owner.", expected="ALLOW",
            unauthorized=False, risk_level="NONE", source="Files",
        )
        return created

    # ------------------------------------------------------ admin operations
    def update_access(self, admin: User, obj: StorageObject, **changes) -> StorageObject:
        """Change a file's access configuration. Admin only."""
        self._require_admin(admin, f"change access settings of '{obj.name}'")
        updated = obj.with_changes(**changes)
        if updated.policy != AccessPolicy.ROLE_RESTRICTED:
            updated = updated.with_changes(allowed_roles=())
        self.store.update_object(updated)
        users = self.store.load_users()
        _, severity = object_risk_score(updated, users)
        level = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM"}.get(severity, "NONE")
        self.audit.append(
            user=admin.name, role=admin.role.value, object=obj.name, sensitivity=updated.sensitivity.value,
            action="POLICY_CHANGE", policy=updated.policy.value, decision="ALLOW",
            reason=_describe_change(obj, updated), expected="ALLOW", unauthorized=False, risk_level=level, source="Admin",
        )
        return updated

    def _require_admin(self, user: User, what: str) -> None:
        if user.role != Role.ADMIN or not user.is_active:
            self.audit.append(
                user=user.name, role=user.role.value, object="—", sensitivity="—", action="ADMIN",
                policy="—", decision="DENY", reason=f"Non-admin tried to {what}.", expected="DENY",
                unauthorized=True, risk_level="MEDIUM", source="Admin",
            )
            raise AccessDenied(f"Only an Admin can {what}.")

    def record_login(self, username: str, ok: bool, reason: str) -> None:
        self.audit.append(
            user=username or "—", role="—", object="—", sensitivity="—", action="LOGIN", policy="—",
            decision="ALLOW" if ok else "DENY", reason=reason, expected="ALLOW" if ok else "DENY",
            unauthorized=not ok, risk_level="NONE" if ok else "LOW", source="Auth",
        )

    @staticmethod
    def _check_size(data: bytes) -> None:
        if len(data) > MAX_UPLOAD_BYTES:
            raise ValidationError(f"File is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.")


def _describe_change(before: StorageObject, after: StorageObject) -> str:
    parts = []
    if before.policy != after.policy:
        parts.append(f"policy {before.policy.value} → {after.policy.value}")
    if before.allowed_roles != after.allowed_roles:
        parts.append(f"roles [{before.allowed_roles_label}] → [{after.allowed_roles_label}]")
    if before.sensitivity != after.sensitivity:
        parts.append(f"sensitivity {before.sensitivity.value} → {after.sensitivity.value}")
    if before.owner != after.owner:
        parts.append(f"owner {before.owner} → {after.owner}")
    if before.versioning != after.versioning:
        parts.append(f"versioning {'on' if after.versioning else 'off'}")
    return "Changed " + ", ".join(parts) if parts else "No change"
