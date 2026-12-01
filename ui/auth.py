"""Session sign-in for the AccessForge UI (authentication itself lives in core.security)."""

from __future__ import annotations

import streamlit as st

from core.models import Role, User
from core.security import authenticate

_SESSION_KEY = "af_user_id"
_FAILS_KEY = "af_failed_logins"
MAX_ATTEMPTS = 5


def current_user(users: list[User]) -> User | None:
    """The signed-in user, re-validated against current data on every run."""
    uid = st.session_state.get(_SESSION_KEY)
    user = next((u for u in users if u.id == uid), None)
    if uid and (user is None or not user.is_active):
        st.session_state.pop(_SESSION_KEY, None)  # deleted or suspended → signed out
        return None
    return user


def is_admin(user: User | None) -> bool:
    return user is not None and user.role == Role.ADMIN and user.is_active


def sign_in(users: list[User], username: str, password: str) -> tuple[bool, str]:
    if st.session_state.get(_FAILS_KEY, 0) >= MAX_ATTEMPTS:
        return False, "Too many failed attempts. Reload the page to try again."
    result = authenticate(users, username, password)
    if not result.ok:
        st.session_state[_FAILS_KEY] = st.session_state.get(_FAILS_KEY, 0) + 1
        return False, result.message
    st.session_state[_FAILS_KEY] = 0
    st.session_state[_SESSION_KEY] = result.user.id
    return True, result.message


def sign_out() -> None:
    for key in list(st.session_state.keys()):
        if key not in ("af_intro_played", "af_theme"):
            del st.session_state[key]
