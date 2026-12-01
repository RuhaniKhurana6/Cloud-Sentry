"""Users (Admin) — accounts, roles, status and passwords."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from core.access_control import effective_actions
from core.models import ALL_ACTIONS, ALL_ROLES, AccountStatus, Action, ValidationError
from core.policy import ROLE_DESCRIPTIONS, ROLE_PERMISSIONS
from ui import components as ui
from ui.state import flash, load_context


def render() -> None:
    ctx = load_context()
    me = ctx.me
    ui.page_header("Users", "Create accounts, assign roles, suspend access and reset passwords.")

    rows = [{
        "User ID": u.id, "Username": u.name, "Role": u.role.value, "Department": u.department, "Status": u.status.value,
        "Owns": sum(o.owner == u.id for o in ctx.objects),
        "Can open": f"{sum(Action.READ in effective_actions(u, o) for o in ctx.objects)}/{len(ctx.objects)} files",
    } for u in ctx.users]
    ui.html_table(pd.DataFrame(rows), badge_cols=["Status"], max_height=340)

    with st.expander("Role permissions"):
        ui.html_table(pd.DataFrame([
            {"Role": r.value, **{a.value: "✓" if a in ROLE_PERMISSIONS[r] else "—" for a in ALL_ACTIONS},
             "Description": ROLE_DESCRIPTIONS[r]} for r in ALL_ROLES
        ]), max_height=260)

    tab_add, tab_edit, tab_pw, tab_del = st.tabs(["Add user", "Edit user", "Reset password", "Delete user"])
    with tab_add:
        with st.form("add_user", clear_on_submit=True):
            c1, c2, c3 = st.columns(3)
            name = c1.text_input("Username")
            role = c2.selectbox("Role", ALL_ROLES, index=2, format_func=lambda r: r.value)
            dept = c3.text_input("Department", value="General")
            c4, c5 = st.columns(2)
            password = c4.text_input("Initial password", type="password", help="At least 6 characters.")
            status = c5.selectbox("Status", list(AccountStatus), format_func=lambda s: s.value)
            if st.form_submit_button("Create user", type="primary"):
                try:
                    user = ctx.store.add_user(name, role, dept, status, password)
                    flash(f"Created {user.name} ({user.role.value}).", "👤")
                    st.rerun()
                except ValidationError as exc:
                    st.error(str(exc))

    with tab_edit:
        uid = st.selectbox("User", [u.id for u in ctx.users], format_func=lambda i: ctx.user(i).label, key="edit_uid")
        target = ctx.user(uid)
        with st.form(f"edit_user_{uid}"):
            c1, c2, c3, c4 = st.columns(4)
            name = c1.text_input("Username", value=target.name)
            role = c2.selectbox("Role", ALL_ROLES, index=ALL_ROLES.index(target.role), format_func=lambda r: r.value)
            dept = c3.text_input("Department", value=target.department)
            status = c4.selectbox("Status", list(AccountStatus), index=list(AccountStatus).index(target.status),
                                  format_func=lambda s: s.value)
            if st.form_submit_button("Save", type="primary"):
                try:
                    ctx.store.update_user(uid, name, role, dept, status)
                    flash(f"Updated {name.strip()}.")
                    st.rerun()
                except ValidationError as exc:
                    st.error(str(exc))
        if uid == me.id:
            st.caption("Changing your own role or suspending yourself will sign you out of admin pages.")

    with tab_pw:
        with st.form("reset_pw", clear_on_submit=True):
            uid = st.selectbox("User", [u.id for u in ctx.users], format_func=lambda i: ctx.user(i).label, key="pw_uid")
            new = st.text_input("New password", type="password")
            if st.form_submit_button("Set password", type="primary"):
                try:
                    ctx.store.set_password(uid, new)
                    flash(f"Password reset for {ctx.user(uid).name}.", "🔑")
                    st.rerun()
                except ValidationError as exc:
                    st.error(str(exc))

    with tab_del:
        others = [u for u in ctx.users if u.id != me.id]
        if not others:
            st.caption("No other users.")
            return
        uid = st.selectbox("User", [u.id for u in others], format_func=lambda i: ctx.user(i).label, key="del_uid")
        owned = [o.name for o in ctx.objects if o.owner == uid]
        if owned:
            st.warning(f"{ctx.user(uid).name} owns {len(owned)} file(s); they will be transferred to an active admin.")
        if st.button(f"Delete {ctx.user(uid).name}", icon=":material/person_remove:"):
            try:
                name = ctx.user(uid).name
                new_owner = ctx.store.delete_user(uid)
                flash(f"Deleted {name}." + (f" Files transferred to {new_owner}." if new_owner else ""), "🗑️")
                st.rerun()
            except ValidationError as exc:
                st.error(str(exc))
