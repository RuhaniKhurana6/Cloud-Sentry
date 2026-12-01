"""Cloud Storage (Admin) — the storage service and bucket contents, read live from the backend."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from core.cloud_verify import NotAnEmulator, simulate_console_misconfiguration
from ui import components as ui
from ui.nav import PAGES
from ui.state import flash, load_context


def _anonymous_url(blobs, key: str) -> str:
    endpoint = blobs.config.endpoint_url
    if endpoint:
        return f"{endpoint.rstrip('/')}/{blobs.bucket}/{key}"
    return f"https://{blobs.bucket}.s3.{blobs.config.region}.amazonaws.com/{key}"


def render() -> None:
    ctx = load_context()
    blobs = ctx.store.blobs
    ui.page_header("Cloud Storage", "Where AccessForge keeps file contents — read live from the storage service, not from the app's records.")

    if blobs.kind != "s3":
        ui.notice("Files are currently on the server's <b>local disk</b>. To use cloud object storage run "
                  "<code>python run_cloud_demo.py</code> (local S3 emulator, no account needed) or add Amazon S3 "
                  "keys to your secrets (see README).", "warn", html_ok=True)
        st.write("")

    try:
        entries = blobs.list_entries()
        bpa = blobs.public_access_block() if blobs.kind == "s3" else None
    except Exception as exc:  # network / permission problems talking to the bucket
        st.error(f"Could not read the bucket: {type(exc).__name__}: {exc}")
        return

    current = [e for e in entries if e.kind == "current"]
    versions = [e for e in entries if e.kind == "version"]
    encrypted = sum(e.encryption != "none" for e in entries)
    bpa_on = bool(bpa) and all(bpa.values())
    ui.kpi_row([
        ui.kpi("Storage", "S3" if blobs.kind == "s3" else "Disk", blobs.provider, "accent", "cloud"),
        ui.kpi("Objects", len(current), f"+ {len(versions)} previous versions", "info", "activity"),
        ui.kpi("Stored", _size(sum(e.size_bytes for e in entries)), "", "neutral", "key"),
        ui.kpi("Encrypted at rest", f"{encrypted}/{len(entries)}" if entries else "—", "SSE-S3 (AES-256)" if blobs.kind == "s3" else "local disk",
               "good" if entries and encrypted == len(entries) else "neutral", "lock"),
        ui.kpi("Block Public Access", "ON" if bpa_on else ("OFF" if blobs.kind == "s3" else "n/a"),
               "all 4 settings" if bpa_on else "", "good" if bpa_on else ("bad" if blobs.kind == "s3" else "neutral"), "shield"),
    ])
    st.write("")

    left, right = st.columns([1, 1.4], gap="large")
    with left:
        st.markdown("**Storage service**")
        ui.kv_grid([(k, ui.esc(v)) for k, v in blobs.info().items()], raw_html=True)
    with right:
        st.markdown("**How a download reaches the cloud**")
        ui.flow([
            ("Signed-in user", "Download request", "accent"),
            ("AccessForge", "RBAC check + audit", "info"),
            ("S3 API" if blobs.kind == "s3" else "Disk", "GetObject" if blobs.kind == "s3" else "read file", "accent"),
            ("Bucket" if blobs.kind == "s3" else "Folder", "objects/<id>/current", "good"),
        ], vertical=True)

    st.markdown("#### Bucket contents (live)" if blobs.kind == "s3" else "#### Stored files (live)")
    by_id = {o.id: o for o in ctx.objects}
    rows = []
    for e in entries:
        obj = by_id.get(e.object_id)
        rows.append({
            "Key": e.key,
            "AccessForge file": obj.name if obj else "⚠ untracked",
            "Type": "current" if e.kind == "current" else "previous version",
            "Size": _size(e.size_bytes),
            "Last modified (UTC)" if blobs.kind == "s3" else "Last modified": e.modified,
            "Encryption": e.encryption,
            "Tags": " · ".join(f"{k}={v}" for k, v in e.tags.items() if k != "accessforge-id") or "—",
        })
    if rows:
        ui.html_table(pd.DataFrame(rows), max_height=480, nowrap=True)
    else:
        st.caption("The bucket is empty.")
    if st.button("Refresh from storage", icon=":material/refresh:"):
        st.rerun()

    _providers(blobs)

    if blobs.kind != "s3" or not current:
        return
    st.markdown("#### Test anonymous access")
    st.caption("Open a file's direct cloud URL in a new browser tab without any credentials. A secure bucket answers "
               "**AccessDenied (403)**. AccessForge is the only way in.")
    names = {e.object_id: by_id[e.object_id].name for e in current if e.object_id in by_id}
    oid = st.selectbox("File", list(names), format_func=names.get, key="cs_anon_file")
    url = _anonymous_url(blobs, blobs.key(oid))
    st.code(url, language=None)
    st.link_button("Open without signing in", url, icon=":material/public:")

    if blobs.is_emulator:
        st.markdown("#### Demo: simulate a console misconfiguration")
        st.caption("Emulator only — this button is hidden when connected to real AWS. It turns Block Public Access off "
                   "and makes the selected file public directly in the bucket, bypassing AccessForge, the way real "
                   "leaks happen. Then run Security → Cloud verification to catch it and apply the fix.")
        if st.button(f"Make {names[oid]} public in the bucket", icon=":material/warning:"):
            try:
                for line in simulate_console_misconfiguration(blobs, oid):
                    st.write("• " + line)
                flash(f"{names[oid]} is now publicly readable in the bucket. Try the anonymous URL, then run Cloud verification.", "⚠️")
                st.rerun()
            except NotAnEmulator as exc:
                st.error(str(exc))
        if "security" in PAGES:
            st.page_link(PAGES["security"], label="Go to Security → Cloud verification", icon=":material/arrow_forward:")


def _providers(blobs) -> None:
    st.markdown("#### Cloud providers")
    st.caption("AccessForge's storage layer speaks the Amazon S3 API. The same access-control ideas exist on every "
               "major cloud under different names.")
    cols = st.columns(len(ui.CLOUD_PROVIDERS), gap="medium")
    for col, p in zip(cols, ui.CLOUD_PROVIDERS):
        label, tone = ui.provider_status(p["key"], blobs)
        with col:
            ui.md(
                f'<div class="cs-provider"><div style="display:flex;justify-content:space-between;align-items:center">'
                f'<h4>{ui.esc(p["name"])}</h4>{ui.badge(label, tone)}</div>'
                f'<div class="svc">{ui.esc(p["service"])}</div></div>'
            )
            b1, b2, b3 = st.columns(3)
            b1.link_button("Console", p["console"], width="stretch")
            b2.link_button("Docs", p["docs"], width="stretch")
            b3.link_button("Free tier", p["free"], width="stretch")
    with st.expander("Same concepts on AWS, Google Cloud and Azure"):
        ui.html_table(pd.DataFrame(ui.CLOUD_EQUIVALENTS, columns=["AccessForge", "AWS", "Google Cloud", "Microsoft Azure"]),
                      max_height=420)


def _size(n: int) -> str:
    for unit, div in (("GB", 1024 ** 3), ("MB", 1024 ** 2), ("KB", 1024)):
        if n >= div:
            return f"{n / div:.1f} {unit}"
    return f"{n} B"
