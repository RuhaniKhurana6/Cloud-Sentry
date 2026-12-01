"""My Account — profile, role permissions, password change and own activity."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from core.models import ALL_ACTIONS, ValidationError
from core.policy import ROLE_DESCRIPTIONS, ROLE_PERMISSIONS
from core.security import verify_password
from ui import components as ui
from ui.state import flash, load_context


def render() -> None:
    ctx = load_context()
    me = ctx.me
    ui.page_header("My Account", "Your profile, what your role allows, and your recent activity.")

    left, right = st.columns([1.2, 1], gap="large")
    with left:
        perms = " ".join(ui.badge(a.value, "good" if a in ROLE_PERMISSIONS[me.role] else "neutral") for a in ALL_ACTIONS)
        ui.md(ui.card(
            me.name,
            f"<p>{ui.badge(me.role.value, 'accent')} {ui.badge(me.status.value)}</p>"
            f"<p>Department: <b>{ui.esc(me.department)}</b> · User ID: <b>{ui.esc(me.id)}</b></p>"
            f"<p style='margin-top:.6rem'>Role permissions: {perms}</p>"
            f"<p>{ui.esc(ROLE_DESCRIPTIONS[me.role])}</p>"
            "<p>Each file's access policy can narrow these further.</p>",
        ))
    with right:
        with st.form("change_password", clear_on_submit=True):
            st.markdown("**Change password**")
            current = st.text_input("Current password", type="password")
            new = st.text_input("New password", type="password")
            confirm = st.text_input("Confirm new password", type="password")
            if st.form_submit_button("Update password", type="primary"):
                if not verify_password(current, me.password_hash):
                    st.error("Current password is incorrect.")
                elif new != confirm:
                    st.error("New passwords do not match.")
                else:
                    try:
                        ctx.store.set_password(me.id, new)
                        flash("Password updated.", "🔑")
                        st.rerun()
                    except ValidationError as exc:
                        st.error(str(exc))

    st.markdown("#### My recent activity")
    mine = [e for e in reversed(ctx.events) if e.user == me.name][:25]
    if not mine:
        st.caption("No activity yet.")
        return
    df = pd.DataFrame([e.to_row() for e in mine])[["Event ID", "Timestamp (UTC)", "Action", "Object", "Decision", "Reason"]]
    ui.html_table(df, badge_cols=["Decision"], max_height=380)
