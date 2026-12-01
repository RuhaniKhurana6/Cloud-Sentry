"""Tests for JSON persistence, validation, corruption recovery, passwords and file storage."""

from __future__ import annotations

import pytest

from core.audit import AuditLog
from core.models import AccessPolicy, AccountStatus, Role, ValidationError
from core.security import authenticate, hash_password, verify_password


def test_runtime_files_and_blobs_created_from_seed(store, seed):
    users, objects = seed
    assert store.users_path.exists() and store.objects_path.exists()
    assert len(users) == 5 and len(objects) == 9
    assert all(store.blobs.exists(o.id) for o in objects)
    assert all(store.blobs.read(o.id) and len(store.blobs.read(o.id)) == o.size_bytes for o in objects)


def test_corrupted_metadata_is_quarantined_and_restored(store, seed):
    store.objects_path.write_text("{not json", encoding="utf-8")
    assert len(store.load_objects()) == 9
    assert store.warnings and list(store.data_dir.glob("objects.corrupt-*.json"))


def test_invalid_user_record_is_quarantined(store, seed):
    store.users_path.write_text('[{"id": "U1", "name": "X", "role": "Superuser"}]', encoding="utf-8")
    assert len(store.load_users()) == 5 and store.warnings


def test_seed_passwords_are_hashed_and_verify(seed):
    users, _ = seed
    alice = next(u for u in users if u.name == "Alice")
    assert alice.password_hash.startswith("pbkdf2_sha256$") and "alice123" not in alice.password_hash
    assert verify_password("alice123", alice.password_hash) and not verify_password("wrong", alice.password_hash)


def test_authenticate(seed):
    users, _ = seed
    assert authenticate(users, "ALICE", "alice123").ok           # username is case-insensitive
    assert not authenticate(users, "alice", "nope").ok
    assert not authenticate(users, "nobody", "x").ok
    eve = authenticate(users, "eve", "eve123")                     # suspended
    assert not eve.ok and "suspended" in eve.message


def test_hash_uses_random_salt():
    assert hash_password("same") != hash_password("same")


def test_add_user_validation(store, seed):
    with pytest.raises(ValidationError):
        store.add_user("alice", Role.GUEST, "x", AccountStatus.ACTIVE, "secret1")  # duplicate
    with pytest.raises(ValidationError):
        store.add_user("Priya", Role.EMPLOYEE, "HR", AccountStatus.ACTIVE, "123")  # short password
    created = store.add_user("Priya", Role.EMPLOYEE, "HR", AccountStatus.ACTIVE, "secret1")
    assert created.id == "U006" and authenticate(store.load_users(), "priya", "secret1").ok


def test_set_password(store, seed):
    store.set_password("U003", "newpass1")
    assert authenticate(store.load_users(), "charlie", "newpass1").ok
    assert not authenticate(store.load_users(), "charlie", "charlie123").ok


def test_update_user_keeps_password(store, seed):
    store.update_user("U003", "Charlie", Role.MANAGER, "Engineering", AccountStatus.ACTIVE)
    assert authenticate(store.load_users(), "charlie", "charlie123").user.role == Role.MANAGER


def test_cannot_remove_last_active_admin(store, seed):
    with pytest.raises(ValidationError):
        store.delete_user("U001")


def test_delete_user_reassigns_owned_files(store, seed):
    assert store.delete_user("U002") == "Alice"
    assert all(o.owner != "U002" for o in store.load_objects())


def test_reset_restores_configuration_and_content(store, seed):
    _, objects = seed
    student = next(o for o in objects if o.name == "student_records.csv")
    original = store.blobs.read(student.id)
    store.update_object(student.with_changes(policy=AccessPolicy.PUBLIC_READ))
    store.replace_content(student, b"overwritten")
    store.delete_object("OBJ001")
    store.reset_to_seed()
    restored = {o.id: o for o in store.load_objects()}
    assert restored[student.id].policy == AccessPolicy.PRIVATE
    assert store.blobs.read(student.id) == original
    assert "OBJ001" in restored and store.blobs.exists("OBJ001")


def test_versioning_keeps_previous_content(store, seed):
    _, objects = seed
    notice = next(o for o in objects if o.name == "public_notice.txt")
    before = store.blobs.read(notice.id)
    store.replace_content(notice, b"v2")
    assert store.blobs.read(notice.id) == b"v2"
    versions = store.blobs.versions(notice.id)
    assert len(versions) == 1 and store.blobs.read_version(notice.id, versions[0].number) == before


def test_audit_skips_legacy_records(tmp_path):
    path = tmp_path / "audit.json"
    path.write_text('[{"timestamp": "x", "user": "old"}]', encoding="utf-8")
    log = AuditLog(path)
    assert log.events() == [] and log.skipped_records == 1


def test_old_format_data_is_replaced_with_seed(store, seed):
    store.users_path.write_text('[{"id": "U001", "name": "Alice", "role": "Admin"}]', encoding="utf-8")
    store.objects_path.write_text('[{"id": "OBJ001", "name": "a.pdf", "owner": "U001", "sensitivity": "Public",'
                                  ' "policy": "public-read", "size_kb": 10}]', encoding="utf-8")
    users, objects = store.load()
    assert len(users) == 5 and all(u.password_hash for u in users)
    assert len(objects) == 9 and len(store.warnings) == 2
