"""Per-run application context and small session-state helpers."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import cached_property

import streamlit as st

from core.audit import AuditEvent, AuditLog
from core.config import StorageConfigError
from core.data_store import DataStore
from core.files import FileService
from core.models import StorageObject, User, find_object, find_user
from core.risk_engine import Finding, analyse_all
from core.verification import LeastPrivilegeReport, VerificationRow, analyse_least_privilege, build_verification
from ui.auth import current_user


@dataclass
class AppContext:
    """Fresh snapshot of users, files and the signed-in user for one Streamlit run."""

    store: DataStore
    users: list[User]
    objects: list[StorageObject]
    audit: AuditLog
    warnings: list[str] = field(default_factory=list)

    @cached_property
    def me(self) -> User | None:
        return current_user(self.users)

    @cached_property
    def files(self) -> FileService:
        return FileService(self.store, self.audit)

    @cached_property
    def rows(self) -> list[VerificationRow]:
        return build_verification(self.users, self.objects)

    @cached_property
    def findings(self) -> list[Finding]:
        return analyse_all(self.objects, self.users)

    @cached_property
    def least_privilege(self) -> LeastPrivilegeReport:
        return analyse_least_privilege(self.users, self.objects, self.rows)

    @cached_property
    def events(self) -> list[AuditEvent]:
        return self.audit.events()

    def user(self, user_id: str) -> User | None:
        return find_user(self.users, user_id)

    def obj(self, object_id: str) -> StorageObject | None:
        return find_object(self.objects, object_id)


SECRET_KEYS = (
    "ACCESSFORGE_STORAGE", "ACCESSFORGE_S3_BUCKET", "ACCESSFORGE_S3_PREFIX", "ACCESSFORGE_S3_ENDPOINT",
    "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
)


def apply_secrets() -> None:
    """Copy storage settings from Streamlit secrets into the environment (env vars win if already set)."""
    try:
        secrets = dict(st.secrets)
    except Exception:  # no secrets.toml — fine, use environment / defaults
        return
    for key in SECRET_KEYS:
        if key in secrets and not os.environ.get(key):
            os.environ[key] = str(secrets[key])


def load_context() -> AppContext:
    try:
        store = DataStore()
        users, objects = store.load()
    except StorageConfigError as exc:
        st.error(f"Storage is not configured correctly: {exc}")
        st.stop()
    except RuntimeError as exc:
        st.error(f"AccessForge cannot start: {exc}")
        st.stop()
    except Exception as exc:  # cloud connection / credential errors from boto3
        st.error(f"Cannot reach cloud storage: {type(exc).__name__}: {exc}. Check the bucket name, region and "
                 "credentials in your secrets, or remove ACCESSFORGE_STORAGE to use local storage.")
        st.stop()
    return AppContext(store, users, objects, AuditLog(), list(store.warnings))


def flash(message: str, icon: str = "✅") -> None:
    st.session_state.setdefault("_flash", []).append((message, icon))


def show_flashes() -> None:
    for message, icon in st.session_state.pop("_flash", []):
        st.toast(message, icon=icon)
