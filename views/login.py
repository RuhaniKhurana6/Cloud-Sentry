"""Sign-in page."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from ui import components as ui
from ui.auth import sign_in
from ui.state import flash, load_context

DEMO_ACCOUNTS = [
    ("Alice", "alice123", "Admin"),
    ("Bob", "bob123", "Manager"),
    ("Charlie", "charlie123", "Employee"),
    ("David", "david123", "Guest"),
    ("Eve", "eve123", "Employee (suspended)"),
]


def render() -> None:
    ctx = load_context()
    top_left, top_right = st.columns([4, 1])
    with top_right:
        ui.theme_toggle("af_dark_login")
    with top_left:
        ui.clock(ui.current_mode())
    _, mid, _ = st.columns([1, 1.15, 1])
    with mid:
        ui.md(
            f'<div style="text-align:center;margin:2.5rem 0 1.2rem 0">{ui.logo_svg(72)}'
            f'<div style="margin-top:.8rem">{ui.wordmark_html(2.0)}</div>'
            '<div style="color:var(--cs-muted);margin-top:.2rem">Sign in to your cloud storage</div></div>'
        )
        with st.form("sign_in"):
            username = st.text_input("Username", placeholder="e.g. alice")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign in", type="primary", width="stretch")
        if submitted:
            ok, message = sign_in(ctx.users, username, password)
            ctx.files.record_login(username.strip(), ok, message)
            if ok:
                flash(message, "👋")
                st.rerun()
            st.error(message)
        with st.expander("Demo accounts"):
            st.caption("Starting accounts for trying the prototype. Admins can change passwords on the Users page.")
            ui.html_table(pd.DataFrame(DEMO_ACCOUNTS, columns=["Username", "Password", "Role"]), max_height=260)
