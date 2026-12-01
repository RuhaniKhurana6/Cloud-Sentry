"""File service: every operation is authorized by the engine, audited, and only then executed."""

from __future__ import annotations

import pytest

from core.audit import AuditLog, audit_summary
from core.files import AccessDenied, FileService
from core.models import AccessPolicy, Role, Sensitivity


@pytest.fixture()
def svc(store, seed, tmp_path):
    return FileService(store, AuditLog(tmp_path / "audit.json"))


@pytest.fixture()
def people(seed):
    users, objects = seed
    return {u.name: u for u in users}, {o.name: o for o in objects}


def test_allowed_download_returns_content_and_logs(svc, people):
    users, files = people
    result, data = svc.download(users["Bob"], files["financial_records.csv"])
    assert result.allowed and data.startswith(b"quarter,revenue_usd")
    assert result.event.event_id == "EVT-0001" and result.event.decision == "ALLOW"


def test_denied_download_returns_nothing_and_logs_unauthorized(svc, people):
    users, files = people
    result, data = svc.download(users["David"], files["student_records.csv"])
    assert not result.allowed and data is None
    assert result.event.unauthorized and result.event.risk_level == "MEDIUM"


def test_replace_requires_write(svc, people, store):
    users, files = people
    policy = files["company_policy.md"]
    denied = svc.replace(users["Charlie"], policy, b"hacked")       # Employee: read-only on this file
    assert not denied.allowed and store.blobs.read(policy.id) != b"hacked"
    allowed = svc.replace(users["Bob"], policy, b"updated by manager")
    assert allowed.allowed and store.blobs.read(policy.id) == b"updated by manager"


def test_delete_requires_delete_permission(svc, people, store):
    users, files = people
    salary = files["salary_data.csv"]
    assert not svc.delete(users["Bob"], salary).allowed and store.blobs.exists(salary.id)  # Managers can't delete
    assert svc.delete(users["Alice"], salary).allowed and not store.blobs.exists(salary.id)
    assert all(o.id != salary.id for o in store.load_objects())


def test_guest_cannot_upload(svc, people):
    users, _ = people
    with pytest.raises(AccessDenied):
        svc.upload(users["David"], "notes.txt", b"x", Sensitivity.PUBLIC)


def test_non_admin_upload_is_forced_private(svc, people, store):
    users, _ = people
    created = svc.upload(users["Charlie"], "../../evil name?.txt", b"hello", Sensitivity.INTERNAL,
                         AccessPolicy.PUBLIC_READ)
    assert created.policy == AccessPolicy.PRIVATE and created.owner == users["Charlie"].id
    assert created.name == "evil name_.txt" and store.blobs.read(created.id) == b"hello"
    result, _ = svc.download(users["Bob"], created)                     # private: Bob is not the owner
    assert not result.allowed


def test_admin_upload_can_share(svc, people):
    users, _ = people
    created = svc.upload(users["Alice"], "handbook.md", b"#", Sensitivity.INTERNAL,
                         AccessPolicy.ROLE_RESTRICTED, (Role.ADMIN, Role.MANAGER, Role.EMPLOYEE))
    result, data = svc.download(users["Charlie"], created)
    assert result.allowed and data == b"#"


def test_only_admin_can_change_access(svc, people, store):
    users, files = people
    with pytest.raises(AccessDenied):
        svc.update_access(users["Bob"], files["salary_data.csv"], policy=AccessPolicy.PUBLIC_READ)
    updated = svc.update_access(users["Alice"], files["student_records.csv"], policy=AccessPolicy.PUBLIC_READ)
    assert updated.policy == AccessPolicy.PUBLIC_READ
    assert svc.audit.events()[-1].action == "POLICY_CHANGE" and svc.audit.events()[-1].risk_level == "CRITICAL"


def test_misconfiguration_creates_real_exposure(svc, people):
    users, files = people
    exposed = svc.update_access(users["Alice"], files["student_records.csv"], policy=AccessPolicy.PUBLIC_READ)
    result, data = svc.download(users["David"], exposed)
    assert result.allowed and data and result.risk_level == "CRITICAL"
    assert audit_summary(svc.audit.events())["unauthorized_succeeded"] == 1
