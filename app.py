"""AccessForge — cloud storage with role-based access control (Streamlit entry point).

Run locally:  streamlit run app.py
"""

from __future__ import annotations

from pathlib import Path

import streamlit as st

st.set_page_config(
    page_title="AccessForge — Cloud Storage",
    page_icon=str(Path(__file__).resolve().parent / "assets" / "logo.svg"),
    layout="wide",
    initial_sidebar_state="expanded",
)

from ui import components as ui  # noqa: E402
from ui.auth import is_admin, sign_out  # noqa: E402
from ui.nav import register  # noqa: E402
from ui.state import apply_secrets, load_context, show_flashes  # noqa: E402
from ui.theme import build_css  # noqa: E402
from views import account, admin_access, admin_users, cloud_storage, files, login, security  # noqa: E402

MODE = ui.current_mode()
ui.md(build_css(MODE))
if not st.session_state.get("af_intro_played"):
    st.session_state["af_intro_played"] = True
    ui.splash()

apply_secrets()
ctx = load_context()
me = ctx.me

if me is None:
    page = st.navigation([st.Page(login.render, title="Sign in", icon=":material/login:", url_path="login")], position="hidden")
    show_flashes()
    page.run()
    st.stop()

sections: dict[str, list[st.Page]] = {
    "Storage": [
        st.Page(files.render, title="Files", icon=":material/folder:", url_path="files", default=True),
        st.Page(account.render, title="My Account", icon=":material/person:", url_path="account"),
    ]
}
if is_admin(me):
    sections["Administration"] = [
        st.Page(admin_access.render, title="Access Control", icon=":material/lock_person:", url_path="access-control"),
        st.Page(admin_users.render, title="Users", icon=":material/group:", url_path="users"),
        st.Page(cloud_storage.render, title="Cloud Storage", icon=":material/cloud:", url_path="cloud-storage"),
        st.Page(security.render, title="Security", icon=":material/verified_user:", url_path="security"),
    ]
for pages in sections.values():
    for p in pages:
        register(p.url_path, p)
current = st.navigation(sections, position="hidden")

with st.sidebar:
    ui.md(
        f'<div class="cs-brand">{ui.logo_svg(42)}<div><div class="cs-brand-title">{ui.wordmark_html(1.2)}</div>'
        '<div class="cs-brand-sub">Cloud Storage</div></div></div>'
    )
    storage_tone = "good" if ctx.store.blobs.kind == "s3" else "neutral"
    ui.md(f'<div style="margin:-.2rem 0 .6rem 0">{ui.badge(ctx.store.blobs.provider, storage_tone)}'
          f'<div style="color:var(--cs-muted);font-size:.72rem;margin-top:.25rem;word-break:break-all">{ui.esc(ctx.store.blobs.location)}</div></div>')
    ui.md(
        f'<div class="cs-mode"><div style="display:flex;justify-content:space-between;align-items:center">'
        f'<b>{ui.esc(me.name)}</b>{ui.badge(me.role.value, "accent")}</div>'
        f'<div style="color:var(--cs-muted);font-size:.8rem;margin-top:.2rem">{ui.esc(me.department)}</div></div>'
    )
    if st.button("Sign out", icon=":material/logout:", width="stretch"):
        sign_out()
        st.rerun()
    for section, pages in sections.items():
        ui.md(f'<div class="cs-nav-section">{ui.esc(section)}</div>')
        for p in pages:
            st.page_link(p)
    st.divider()
    ui.clock(MODE)
    ui.theme_toggle("af_dark_sidebar")
    ui.cloud_links_popover(ctx.store.blobs)

show_flashes()
for warning in ctx.warnings:
    st.warning(warning, icon=":material/healing:")
current.run()
ui.footer()
