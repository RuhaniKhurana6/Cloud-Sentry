"""AccessForge — typed data models for identities and stored files.

All enums live here so roles, actions, policies and sensitivity levels are
never written as free-form strings anywhere else in the code base.
"""

from __future__ import annotations

import mimetypes
import re
from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import Enum
from typing import Any


class Role(str, Enum):
    """RBAC roles a user can hold."""

    ADMIN = "Admin"
    MANAGER = "Manager"
    EMPLOYEE = "Employee"
    GUEST = "Guest"


class Sensitivity(str, Enum):
    """Data-classification level of a stored file (lowest to highest)."""

    PUBLIC = "Public"
    INTERNAL = "Internal"
    CONFIDENTIAL = "Confidential"
    RESTRICTED = "Restricted"

    @property
    def rank(self) -> int:
        return list(Sensitivity).index(self)


class AccessPolicy(str, Enum):
    """Object-level access policies."""

    PUBLIC_READ = "public-read"
    PRIVATE = "private"
    ROLE_RESTRICTED = "role-restricted"


class Action(str, Enum):
    """Operations a user can request on a stored file."""

    READ = "READ"
    WRITE = "WRITE"
    DELETE = "DELETE"


class AccountStatus(str, Enum):
    ACTIVE = "Active"
    SUSPENDED = "Suspended"


class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"


ALL_ROLES: tuple[Role, ...] = tuple(Role)
ALL_ACTIONS: tuple[Action, ...] = tuple(Action)
ALL_POLICIES: tuple[AccessPolicy, ...] = tuple(AccessPolicy)
ALL_SENSITIVITIES: tuple[Sensitivity, ...] = tuple(Sensitivity)

_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._\-]{0,79}$")
_UNSAFE_CHARS = re.compile(r"[^A-Za-z0-9 ._\-]")


class ValidationError(ValueError):
    """Raised when a user or file record fails validation."""


def _require(data: dict[str, Any], keys: tuple[str, ...], kind: str) -> None:
    missing = [key for key in keys if key not in data]
    if missing:
        raise ValidationError(f"{kind} record missing required field(s): {', '.join(missing)}")


def _parse_enum(enum_cls: type[Enum], value: Any, field_name: str) -> Any:
    try:
        return enum_cls(value)
    except ValueError as exc:
        allowed = ", ".join(str(member.value) for member in enum_cls)
        raise ValidationError(f"Invalid {field_name} '{value}'. Allowed: {allowed}.") from exc


def validate_name(name: str, kind: str = "Name") -> str:
    """Return a trimmed, validated name or raise ValidationError."""
    cleaned = (name or "").strip()
    if not cleaned:
        raise ValidationError(f"{kind} cannot be empty.")
    if not _NAME_PATTERN.match(cleaned):
        raise ValidationError(
            f"{kind} '{cleaned}' may only contain letters, digits, spaces, '.', '_' or '-' (max 80 characters)."
        )
    return cleaned


def safe_filename(name: str) -> str:
    """Make an uploaded file name safe for storage and display."""
    base = (name or "").replace("\\", "/").rsplit("/", 1)[-1].strip()
    cleaned = _UNSAFE_CHARS.sub("_", base).lstrip("._- ") or "file"
    if len(cleaned) > 80:
        stem, dot, ext = cleaned.rpartition(".")
        cleaned = (stem[: 79 - len(ext)] + dot + ext) if dot and len(ext) < 10 else cleaned[:80]
    return cleaned


def now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M")


# ---------------------------------------------------------------------------
# User
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class User:
    """A user account. ``name`` doubles as the sign-in username (case-insensitive)."""

    id: str
    name: str
    role: Role
    department: str = "General"
    status: AccountStatus = AccountStatus.ACTIVE
    password_hash: str = field(default="", repr=False, compare=False)

    @property
    def is_active(self) -> bool:
        return self.status == AccountStatus.ACTIVE

    @property
    def label(self) -> str:
        return f"{self.name} ({self.role.value})"

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "name": self.name,
            "role": self.role.value,
            "department": self.department,
            "status": self.status.value,
            "password_hash": self.password_hash,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "User":
        if not isinstance(data, dict):
            raise ValidationError("User record must be a JSON object.")
        _require(data, ("id", "name", "role", "password_hash"), "User")
        if not str(data["password_hash"]).startswith("pbkdf2_sha256$"):
            raise ValidationError("User record has no valid password hash.")
        return cls(
            id=str(data["id"]).strip(),
            name=validate_name(str(data["name"]), "User name"),
            role=_parse_enum(Role, data["role"], "role"),
            department=str(data.get("department") or "General").strip() or "General",
            status=_parse_enum(AccountStatus, data.get("status", "Active"), "status"),
            password_hash=str(data.get("password_hash") or ""),
        )


# ---------------------------------------------------------------------------
# Stored file (object)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class StorageObject:
    """A stored file and its access configuration. ``owner`` holds a user ID."""

    id: str
    name: str
    owner: str
    sensitivity: Sensitivity
    policy: AccessPolicy
    allowed_roles: tuple[Role, ...] = field(default_factory=tuple)
    size_bytes: int = 0
    created: str = ""
    modified: str = ""
    versioning: bool = True

    @property
    def file_type(self) -> str:
        return self.name.rsplit(".", 1)[-1].upper() if "." in self.name else "FILE"

    @property
    def mime_type(self) -> str:
        return mimetypes.guess_type(self.name)[0] or "application/octet-stream"

    @property
    def size_label(self) -> str:
        n = self.size_bytes
        if n >= 1024 ** 3:
            return f"{n / 1024 ** 3:.1f} GB"
        if n >= 1024 ** 2:
            return f"{n / 1024 ** 2:.1f} MB"
        if n >= 1024:
            return f"{n / 1024:.1f} KB"
        return f"{n} B"

    @property
    def allowed_roles_label(self) -> str:
        return ", ".join(role.value for role in self.allowed_roles) or "—"

    def with_changes(self, **changes: Any) -> "StorageObject":
        """Return a modified copy and stamp the modification time."""
        if "allowed_roles" in changes:
            changes["allowed_roles"] = _normalise_roles(changes["allowed_roles"])
        changes.setdefault("modified", now_iso())
        return replace(self, **changes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "owner": self.owner,
            "sensitivity": self.sensitivity.value,
            "policy": self.policy.value,
            "allowed_roles": [role.value for role in self.allowed_roles],
            "size_bytes": self.size_bytes,
            "created": self.created,
            "modified": self.modified,
            "versioning": self.versioning,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "StorageObject":
        if not isinstance(data, dict):
            raise ValidationError("File record must be a JSON object.")
        _require(data, ("id", "name", "owner", "policy", "sensitivity", "size_bytes"), "File")
        raw_roles = data.get("allowed_roles", [])
        if not isinstance(raw_roles, list):
            raise ValidationError("'allowed_roles' must be a list of role names.")
        try:
            size = max(0, int(data.get("size_bytes", 0)))
        except (TypeError, ValueError) as exc:
            raise ValidationError("'size_bytes' must be a whole number.") from exc
        return cls(
            id=str(data["id"]).strip(),
            name=validate_name(str(data["name"]), "File name"),
            owner=str(data["owner"]).strip(),
            sensitivity=_parse_enum(Sensitivity, data["sensitivity"], "sensitivity"),
            policy=_parse_enum(AccessPolicy, data["policy"], "policy"),
            allowed_roles=_normalise_roles([_parse_enum(Role, r, "allowed role") for r in raw_roles]),
            size_bytes=size,
            created=str(data.get("created") or ""),
            modified=str(data.get("modified") or data.get("created") or ""),
            versioning=bool(data.get("versioning", True)),
        )


def _normalise_roles(roles: Any) -> tuple[Role, ...]:
    """De-duplicate roles and keep them in canonical Admin→Guest order."""
    wanted = {r if isinstance(r, Role) else Role(r) for r in roles}
    return tuple(role for role in ALL_ROLES if role in wanted)


def find_user(users: list[User], user_id: str) -> User | None:
    return next((u for u in users if u.id == user_id), None)


def find_object(objects: list[StorageObject], object_id: str) -> StorageObject | None:
    return next((o for o in objects if o.id == object_id), None)


def owner_name(users: list[User], obj: StorageObject) -> str:
    owner = find_user(users, obj.owner)
    return owner.name if owner else f"{obj.owner} (unknown)"
