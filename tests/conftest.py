"""Shared pytest fixtures: an isolated copy of the seed data per test."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.data_store import DataStore  # noqa: E402
from core.models import StorageObject, User  # noqa: E402


@pytest.fixture()
def store(tmp_path: Path) -> DataStore:
    shutil.copytree(ROOT / "data" / "seed", tmp_path / "seed")
    return DataStore(tmp_path)


@pytest.fixture()
def seed(store: DataStore) -> tuple[list[User], list[StorageObject]]:
    return store.load()


@pytest.fixture()
def by_name(seed):
    users, objects = seed
    return {u.name: u for u in users}, {o.name: o for o in objects}


# Typical misconfigurations used by several tests: (file id, changes)
from core.models import AccessPolicy, Role  # noqa: E402

MISCONFIGS = {
    "restricted_public": ("OBJ008", {"policy": AccessPolicy.PUBLIC_READ, "allowed_roles": ()}),
    "guest_on_confidential": ("OBJ005", {"allowed_roles": (Role.ADMIN, Role.MANAGER, Role.GUEST)}),
    "employee_on_salary": ("OBJ006", {"allowed_roles": (Role.ADMIN, Role.MANAGER, Role.EMPLOYEE)}),
    "private_exposed": ("OBJ009", {"policy": AccessPolicy.ROLE_RESTRICTED, "allowed_roles": tuple(Role)}),
}


def misconfigure(objects, key):
    oid, changes = MISCONFIGS[key]
    target = next(o for o in objects if o.id == oid)
    broken = target.with_changes(**changes)
    return target, broken, [broken if o.id == oid else o for o in objects]
