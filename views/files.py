"""Files — browse, open, download, upload, replace and delete stored files under RBAC."""

from __future__ import annotations

import io

import pandas as pd
import streamlit as st

from core.access_control import effective_actions
from core.files import AccessDenied, AccessResult
from core.models import ALL_ACTIONS, ALL_ROLES, ALL_SENSITIVITIES, AccessPolicy, Action, ValidationError, owner_name
from core.policy import ROLE_PERMISSIONS
from ui import components as ui
from ui.auth import is_admin
from ui.state import flash, load_context

TEXT_TYPES = {"TXT", "MD", "CSV", "SQL", "JSON", "LOG", "PY", "YAML", "YML", "XML", "HTML"}
PREVIEW_LIMIT = 200_000


def _denied(result: AccessResult) -> None:
    d = result.decision
    event = result.event.event_id if result.event else "—"
    st.error(f"**Access denied** — {d.reason}  \nRequest {d.action.value} on '{d.object_name}' was blocked and logged as {event}.",
             icon=":material/block:")


def _preview(obj, data: bytes) -> None:
    if obj.file_type not in TEXT_TYPES or len(data) > PREVIEW_LIMIT:
        st.caption("No preview for this file type — use Download.")
        return
    text = data.decode("utf-8", errors="replace")
    if obj.file_type == "CSV":
        try:
            st.dataframe(pd.read_csv(io.StringIO(text)), hide_index=True, width="stretch", height=260)
            return
        except Exception:  # malformed CSV → show raw text
            pass
    st.code(text, language="markdown" if obj.file_type == "MD" else None)


def _upload_panel(ctx, me) -> None:
    can_upload = me.is_active and Action.WRITE in ROLE_PERMISSIONS[me.role]
    with st.popover("Upload file", icon=":material/upload:", disabled=not can_upload,
                    help=None if can_upload else f"{me.role.value} accounts are read-only"):
        with st.form("upload_form", clear_on_submit=True):
            upload = st.file_uploader("Choose a file", key="upload_file")
            sensitivity = st.selectbox("Sensitivity", ALL_SENSITIVITIES, index=1, format_func=lambda s: s.value)
            policy, roles = AccessPolicy.PRIVATE, ()
            if is_admin(me):
                policy = st.selectbox("Access policy", list(AccessPolicy), index=1, format_func=lambda p: p.value)
                roles = tuple(st.multiselect("Allowed roles (role-restricted)", ALL_ROLES, format_func=lambda r: r.value))
            else:
                st.caption("New files are private to you. An admin can share them with other roles.")
            if st.form_submit_button("Upload", type="primary", width="stretch"):
                if upload is None:
                    st.error("Choose a file first.")
                else:
                    try:
                        created = ctx.files.upload(me, upload.name, upload.getvalue(), sensitivity, policy, roles)
                        flash(f"Uploaded {created.name} ({created.size_label}).", "📤")
                        st.session_state["files_selected"] = created.id
                        st.rerun()
                    except (AccessDenied, ValidationError) as exc:
                        st.error(str(exc))


def render() -> None:
    ctx = load_context()
    me = ctx.me
    ui.page_header("Files", f"Signed in as {me.name} · {me.role.value}. You only see what your role and each file's policy allow.")

    readable = [o for o in ctx.objects if Action.READ in effective_actions(me, o)]
    mine = [o for o in ctx.objects if o.owner == me.id]
    ui.kpi_row([
        ui.kpi("Files you can open", len(readable), f"of {len(ctx.objects)} in storage", "accent", "cloud"),
        ui.kpi("Your files", len(mine), "you are the owner", "info", "users"),
        ui.kpi("Size you can access", _size(sum(o.size_bytes for o in readable)), "", "neutral", "activity"),
        ui.kpi("Your role", me.role.value, " · ".join(a.value for a in ALL_ACTIONS if a in ROLE_PERMISSIONS[me.role]), "accent", "key"),
    ])
    st.write("")

    c1, c2, c3, c4 = st.columns([2.4, 1.3, 1.6, 1.1], vertical_alignment="bottom")
    query = c1.text_input("Search", placeholder="Search file names…", label_visibility="collapsed")
    sens = c2.selectbox("Sensitivity", ["All sensitivities"] + [s.value for s in ALL_SENSITIVITIES], label_visibility="collapsed")
    show_all = c3.toggle("Show files I can't open", value=False,
                         help="Lists every file in storage. Opening one you are not allowed to read is denied and logged.")
    with c4:
        _upload_panel(ctx, me)

    listed = [
        o for o in (ctx.objects if show_all else readable)
        if query.lower() in o.name.lower() and (sens == "All sensitivities" or o.sensitivity.value == sens)
    ]
    if not listed:
        ui.notice("No files match. Upload one, or clear the search." if readable else "You don't have access to any files yet.")
        return

    rows = []
    for o in listed:
        perms = effective_actions(me, o)
        rows.append({
            "Name": o.name, "Type": o.file_type, "Size": o.size_label, "Owner": owner_name(ctx.users, o),
            "Sensitivity": o.sensitivity.value, "Policy": o.policy.value, "Modified": o.modified,
            "Your access": " · ".join(a.value.title() for a in ALL_ACTIONS if a in perms) or "🔒 No access",
        })
    event = st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch", on_select="rerun",
                         selection_mode="single-row", key=f"files_table_{show_all}_{query}_{sens}")
    picked = event.selection.rows if event and event.selection else []
    if picked and picked[0] < len(listed):
        st.session_state["files_selected"] = listed[picked[0]].id
    selected = ctx.obj(st.session_state.get("files_selected", ""))
    if selected is None or selected not in listed:
        st.caption("Select a file in the table to open it.")
        return
    _detail(ctx, me, selected)


def _size(n: int) -> str:
    for unit, div in (("GB", 1024 ** 3), ("MB", 1024 ** 2), ("KB", 1024)):
        if n >= div:
            return f"{n / div:.1f} {unit}"
    return f"{n} B"


def _detail(ctx, me, obj) -> None:
    perms = effective_actions(me, obj)
    with st.container(border=True):
        st.markdown(f"#### {obj.name}")
        ui.kv_grid(
            [
                ("Owner", ui.esc(owner_name(ctx.users, obj))),
                ("Size", obj.size_label),
                ("Sensitivity", ui.badge(obj.sensitivity.value)),
                ("Policy", ui.badge(obj.policy.value)),
                ("Allowed roles", ui.esc(obj.allowed_roles_label)),
                ("Modified", ui.esc(obj.modified)),
                ("Versioning", "On" if obj.versioning else "Off"),
                ("Your access", " ".join(ui.badge(a.value, "good" if a in perms else "neutral") for a in ALL_ACTIONS)),
            ],
            raw_html=True,
        )
        st.write("")
        b1, b2, b3, _ = st.columns([1.2, 1.4, 1, 2])
        opened = st.session_state.get("files_opened", {})
        if b1.button("Open", icon=":material/visibility:", type="primary", width="stretch", key=f"open_{obj.id}"):
            try:
                result, data = ctx.files.download(me, obj)
            except ValidationError as exc:  # content missing from storage
                st.error(str(exc))
                return
            if result.allowed:
                st.session_state["files_opened"] = {"id": obj.id, "data": data, "event": result.event.event_id}
                opened = st.session_state["files_opened"]
            else:
                st.session_state.pop("files_opened", None)
                opened = {}
                _denied(result)

        with b2.popover("Upload new version", icon=":material/upload_file:", width="stretch"):
            new = st.file_uploader("Replacement file", key=f"replace_{obj.id}")
            if st.button("Replace content", type="primary", key=f"replace_btn_{obj.id}", disabled=new is None):
                try:
                    result = ctx.files.replace(me, obj, new.getvalue())
                except ValidationError as exc:
                    st.error(str(exc))
                else:
                    if result.allowed:
                        st.session_state.pop("files_opened", None)
                        flash(f"Saved a new version of {obj.name}.", "💾")
                        st.rerun()
                    _denied(result)

        with b3.popover("Delete", icon=":material/delete:", width="stretch"):
            st.caption(f"Permanently delete {obj.name}?")
            if st.button("Confirm delete", type="primary", key=f"delete_{obj.id}"):
                result = ctx.files.delete(me, obj)
                if result.allowed:
                    st.session_state.pop("files_opened", None)
                    st.session_state.pop("files_selected", None)
                    flash(f"Deleted {obj.name}.", "🗑️")
                    st.rerun()
                _denied(result)

        if opened.get("id") == obj.id:
            data = opened["data"]
            st.download_button("Download", data, file_name=obj.name, mime=obj.mime_type, icon=":material/download:",
                               key=f"dl_{obj.id}")
            st.caption(f"Access granted and logged as {opened['event']}.")
            if ctx.store.blobs.supports_presign:
                if st.button("Create secure S3 link (expires in 60 s)", icon=":material/link:", key=f"sign_{obj.id}"):
                    result, url = ctx.files.signed_url(me, obj, expires=60)
                    if result.allowed and url:
                        st.link_button("Open secure link", url, icon=":material/open_in_new:")
                        st.caption(f"Pre-signed by AWS for this request only (event {result.event.event_id}). "
                                   "The bucket itself stays private.")
                    else:
                        _denied(result)
            _preview(obj, data)
            versions = ctx.store.blobs.versions(obj.id)
            if versions:
                with st.expander(f"Previous versions ({len(versions)})"):
                    for v in versions:
                        v1, v2 = st.columns([3, 1])
                        v1.write(f"Version {v.number} · saved {v.saved_at} · {_size(v.size_bytes)}")
                        if v2.button("Get", key=f"ver_{obj.id}_{v.number}"):
                            result, vdata = ctx.files.download_version(me, obj, v.number)
                            if result.allowed:
                                st.download_button(f"Download v{v.number}", vdata, file_name=f"v{v.number}_{obj.name}",
                                                   key=f"dlv_{obj.id}_{v.number}")
                            else:
                                _denied(result)
