"""AccessForge — metadata store (JSON) + file content store, with validation and reset.

Layout::

    data/seed/users.json        tracked starting accounts (hashed passwords)
    data/seed/objects.json      tracked starting file metadata
    data/seed/files/<name>      tracked starting file contents
    data/users.json             live accounts        (git-ignored, created from seed)
    data/objects.json           live file metadata   (git-ignored, created from seed)
    data/storage/<id>/...       live file contents   (git-ignored)
    data/audit_logs.json        audit trail          (git-ignored)

A missing live file is created from the seed. A corrupted one is moved aside
as ``*.corrupt-<timestamp>.json`` and the seed is restored, with a warning for
the UI. On hosts with ephemeral disks (e.g. Streamlit Community Cloud) live
data resets when the app restarts.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

from core.blob_store import LocalBlobStore, S3BlobStore, make_blob_store
from core.config import load_storage_config
from core.models import (
    AccountStatus,
    Role,
    StorageObject,
    User,
    ValidationError,
    now_iso,
    validate_name,
)
from core.security import hash_password, validate_new_password

_BUILTIN_DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def default_data_dir() -> Path:
    """Data directory, read from ACCESSFORGE_DATA_DIR at call time (so tests/deployments can override it)."""
    return Path(os.environ.get("ACCESSFORGE_DATA_DIR") or _BUILTIN_DATA_DIR)
SEED_DIR_NAME = "seed"


def atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.stem}-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.remove(tmp_name)


class DataStore:
    def __init__(
        self,
        data_dir: Path | str | None = None,
        seed_dir: Path | str | None = None,
        blobs: LocalBlobStore | S3BlobStore | None = None,
    ) -> None:
        self.data_dir = Path(data_dir) if data_dir else default_data_dir()
        self.seed_dir = Path(seed_dir) if seed_dir else self.data_dir / SEED_DIR_NAME
        self.users_path = self.data_dir / "users.json"
        self.objects_path = self.data_dir / "objects.json"
        self.blobs = blobs or make_blob_store(load_storage_config(), self.data_dir)
        self.warnings: list[str] = []

    # ------------------------------------------------------------------ seed
    def _seed_records(self, filename: str) -> list[dict[str, Any]]:
        path = self.seed_dir / filename
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"Seed file {path} is missing or invalid: {exc}") from exc
        if not isinstance(data, list):
            raise RuntimeError(f"Seed file {path} must contain a JSON array.")
        return data

    def seed_objects(self) -> list[StorageObject]:
        return [StorageObject.from_dict(item) for item in self._seed_records("objects.json")]

    def _restore_seed_blobs(self, objects: list[StorageObject], only_missing: bool = True) -> None:
        seeds = {o.id: o for o in self.seed_objects()}
        present = self.blobs.existing_ids() if only_missing else set()
        for obj in objects:
            seed = seeds.get(obj.id)
            source = self.seed_dir / "files" / seed.name if seed else None
            if source and source.is_file() and (not only_missing or obj.id not in present):
                self.blobs.write(obj.id, source.read_bytes())
                self.blobs.sync_metadata(obj)

    # ------------------------------------------------------------------ load
    def _load_records(self, path: Path, kind: str) -> list[dict[str, Any]]:
        if not path.exists():
            records = self._seed_records(path.name)
            atomic_write_json(path, records)
            return records
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, list):
                raise ValueError("top-level value is not a JSON array")
            return data
        except (OSError, ValueError) as exc:
            self._quarantine(path, f"{kind} file was unreadable ({exc})")
            records = self._seed_records(path.name)
            atomic_write_json(path, records)
            return records

    def _quarantine(self, path: Path, why: str) -> None:
        backup = path.with_name(f"{path.stem}.corrupt-{datetime.now():%Y%m%d-%H%M%S}.json")
        try:
            shutil.move(str(path), backup)
            self.warnings.append(f"{why}. It was moved to '{backup.name}' and the starting data was restored.")
        except OSError:
            self.warnings.append(f"{why}. The starting data was restored.")

    def load_users(self) -> list[User]:
        raw = self._load_records(self.users_path, "Users")
        try:
            users = [User.from_dict(item) for item in raw]
            self._check_unique(users, "user")
        except ValidationError as exc:
            self._quarantine(self.users_path, f"Users file failed validation ({exc})")
            users = [User.from_dict(item) for item in self._seed_records("users.json")]
            atomic_write_json(self.users_path, [u.to_dict() for u in users])
        return users

    def load_objects(self) -> list[StorageObject]:
        raw = self._load_records(self.objects_path, "Files")
        try:
            objects = [StorageObject.from_dict(item) for item in raw]
            self._check_unique(objects, "file")
        except ValidationError as exc:
            self._quarantine(self.objects_path, f"Files metadata failed validation ({exc})")
            objects = self.seed_objects()
            atomic_write_json(self.objects_path, [o.to_dict() for o in objects])
        self._restore_seed_blobs(objects, only_missing=True)
        return objects

    def load(self) -> tuple[list[User], list[StorageObject]]:
        return self.load_users(), self.load_objects()

    @staticmethod
    def _check_unique(items: list[Any], kind: str) -> None:
        ids = [i.id for i in items]
        names = [i.name.lower() for i in items]
        if len(set(ids)) != len(ids):
            raise ValidationError(f"duplicate {kind} IDs")
        if len(set(names)) != len(names):
            raise ValidationError(f"duplicate {kind} names")

    # ------------------------------------------------------------------ save
    def save_users(self, users: list[User]) -> None:
        self._check_unique(users, "user")
        atomic_write_json(self.users_path, [u.to_dict() for u in users])

    def save_objects(self, objects: list[StorageObject]) -> None:
        self._check_unique(objects, "file")
        atomic_write_json(self.objects_path, [o.to_dict() for o in objects])

    def reset_to_seed(self) -> None:
        """Restore accounts, file metadata and file contents to the starting state."""
        atomic_write_json(self.users_path, self._seed_records("users.json"))
        atomic_write_json(self.objects_path, self._seed_records("objects.json"))
        self.blobs.wipe()
        self._restore_seed_blobs(self.seed_objects(), only_missing=False)

    @staticmethod
    def next_id(existing: list[str], prefix: str, width: int = 3) -> str:
        nums = [int(x[len(prefix):]) for x in existing if x.startswith(prefix) and x[len(prefix):].isdigit()]
        return f"{prefix}{(max(nums) if nums else 0) + 1:0{width}d}"

    # ------------------------------------------------------- user operations
    def add_user(self, name: str, role: Role, department: str, status: AccountStatus, password: str) -> User:
        users = self.load_users()
        cleaned = validate_name(name, "User name")
        if any(u.name.lower() == cleaned.lower() for u in users):
            raise ValidationError(f"A user named '{cleaned}' already exists.")
        validate_new_password(password)
        user = User(self.next_id([u.id for u in users], "U"), cleaned, role, department.strip() or "General", status,
                    hash_password(password))
        self.save_users([*users, user])
        return user

    def update_user(self, user_id: str, name: str, role: Role, department: str, status: AccountStatus) -> User:
        users = self.load_users()
        current = next((u for u in users if u.id == user_id), None)
        if current is None:
            raise ValidationError("User not found.")
        cleaned = validate_name(name, "User name")
        if any(u.id != user_id and u.name.lower() == cleaned.lower() for u in users):
            raise ValidationError(f"Another user is already named '{cleaned}'.")
        updated = User(user_id, cleaned, role, department.strip() or "General", status, current.password_hash)
        new_users = [updated if u.id == user_id else u for u in users]
        self._ensure_active_admin(new_users)
        self.save_users(new_users)
        return updated

    def set_password(self, user_id: str, new_password: str) -> None:
        validate_new_password(new_password)
        users = self.load_users()
        if not any(u.id == user_id for u in users):
            raise ValidationError("User not found.")
        self.save_users([
            User(u.id, u.name, u.role, u.department, u.status, hash_password(new_password)) if u.id == user_id else u
            for u in users
        ])

    def delete_user(self, user_id: str) -> str | None:
        """Delete a user; files they owned are reassigned to an active Admin. Returns the new owner's name."""
        users = self.load_users()
        remaining = [u for u in users if u.id != user_id]
        if len(remaining) == len(users):
            raise ValidationError("User not found.")
        self._ensure_active_admin(remaining)
        new_owner = next(u for u in remaining if u.role == Role.ADMIN and u.is_active)
        objects = self.load_objects()
        owned = [o for o in objects if o.owner == user_id]
        self.save_users(remaining)
        if owned:
            updated = [o.with_changes(owner=new_owner.id) if o.owner == user_id else o for o in objects]
            self.save_objects(updated)
            for o in updated:
                if o.owner == new_owner.id and any(x.id == o.id for x in owned):
                    self.blobs.sync_metadata(o)
            return new_owner.name
        return None

    @staticmethod
    def _ensure_active_admin(users: list[User]) -> None:
        if not any(u.role == Role.ADMIN and u.is_active for u in users):
            raise ValidationError("At least one active Admin must remain.")

    # ----------------------------------------------------- file operations
    def create_file(self, obj: StorageObject, data: bytes) -> StorageObject:
        objects = self.load_objects()
        validate_name(obj.name, "File name")
        if any(o.name.lower() == obj.name.lower() for o in objects):
            raise ValidationError(f"A file named '{obj.name}' already exists.")
        stamp = now_iso()
        created = obj.with_changes(
            id=self.next_id([o.id for o in objects], "OBJ"), size_bytes=len(data), created=stamp, modified=stamp
        )
        self.blobs.write(created.id, data)
        self.blobs.sync_metadata(created)
        self.save_objects([*objects, created])
        return created

    def replace_content(self, obj: StorageObject, data: bytes) -> StorageObject:
        updated = obj.with_changes(size_bytes=len(data))
        self.blobs.write(obj.id, data, keep_previous=obj.versioning)
        return self.update_object(updated)

    def update_object(self, updated: StorageObject) -> StorageObject:
        validate_name(updated.name, "File name")
        objects = self.load_objects()
        if not any(o.id == updated.id for o in objects):
            raise ValidationError("File not found.")
        if any(o.id != updated.id and o.name.lower() == updated.name.lower() for o in objects):
            raise ValidationError(f"A file named '{updated.name}' already exists.")
        self.save_objects([updated if o.id == updated.id else o for o in objects])
        self.blobs.sync_metadata(updated)
        return updated

    def delete_object(self, object_id: str) -> None:
        objects = self.load_objects()
        remaining = [o for o in objects if o.id != object_id]
        if len(remaining) == len(objects):
            raise ValidationError("File not found.")
        self.save_objects(remaining)
        self.blobs.delete(object_id)
