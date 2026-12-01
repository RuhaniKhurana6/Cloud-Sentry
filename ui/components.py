"""Reusable presentation components (HTML snippets + Streamlit helpers).

All user-controlled text is escaped with ``esc`` before being embedded in HTML.
"""

from __future__ import annotations

import html
from typing import Any, Iterable, Sequence

import pandas as pd
import streamlit as st

from core.access_control import AccessDecision
from ui import theme

_ICONS = {
    "cloud": '<path d="M7 18h10a4 4 0 0 0 .6-7.95A6 6 0 0 0 6.1 9.2 4.5 4.5 0 0 0 7 18z"/>',
    "users": '<circle cx="9" cy="8" r="3.2"/><path d="M3 19c.6-3.2 3-5 6-5s5.4 1.8 6 5"/><path d="M16 5.2a3 3 0 0 1 0 5.6M18 14c1.6.7 2.7 2.4 3 5"/>',
    "activity": '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
    "check": '<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',
    "x": '<circle cx="12" cy="12" r="9"/><path d="m9 9 6 6m0-6-6 6"/>',
    "globe": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 3 2.5 15 0 18M12 3c-2.5 3-2.5 15 0 18"/>',
    "alert": '<path d="M12 3 2 20h20L12 3z"/><path d="M12 10v4m0 3v.01"/>',
    "shield": '<path d="M12 3 4 6v6c0 4.5 3.4 8.2 8 9 4.6-.8 8-4.5 8-9V6l-8-3z"/><path d="m9 12 2 2 4-4"/>',
    "lock": '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    "key": '<circle cx="8" cy="15" r="4"/><path d="m11 12 8-8m-3 3 3 3"/>',
}


def esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def icon(name: str, size: int = 16, color: str = "currentColor") -> str:
    body = _ICONS.get(name, _ICONS["shield"])
    return (
        f'<svg width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" style="stroke:{color}" '
        f'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{body}</svg>'
    )


LOGO_MARK = (
    # Tile
    '<rect x="2.5" y="2.5" width="59" height="59" rx="15" fill="#18181B" stroke="#3F3F46" stroke-width="1"/>'
    # Bold "A" (the gate) standing on an anvil base (the forge)
    '<path d="M19.5 46 32 15.5 44.5 46" stroke="#FFFFFF" stroke-width="5.2" stroke-linecap="butt" stroke-linejoin="round"/>'
    '<path d="M13 46.5h38v3.2a2.3 2.3 0 0 1-2.3 2.3H40l-2.2 3.5H26.2L24 52h-8.7a2.3 2.3 0 0 1-2.3-2.3z" fill="#FFFFFF"/>'
    # Keyhole inside the A (access)
    '<circle cx="32" cy="34.2" r="3.4" fill="#FFFFFF"/>'
    '<path d="M30.4 36.4h3.2l1 6.4h-5.2z" fill="#FFFFFF"/>'
)


def logo_svg(size: int = 40) -> str:
    """AccessForge mark: an 'A' gate on an anvil base with a keyhole."""
    return (
        f'<svg width="{size}" height="{size}" viewBox="0 0 64 64" fill="none" role="img" '
        f'aria-label="AccessForge logo">{LOGO_MARK}</svg>'
    )


def wordmark_html(size_rem: float = 1.15) -> str:
    return (f'<span style="font-size:{size_rem}rem;letter-spacing:-0.02em;color:var(--cs-text)">'
            f'<span style="font-weight:500">Access</span><span style="font-weight:800">Forge</span></span>')


SPLASH_CSS = """
<style>
.af-splash { position:fixed; inset:0; z-index:1000000; background:var(--cs-bg); display:flex; flex-direction:column;
  align-items:center; justify-content:center; gap:.9rem; pointer-events:none;
  animation: afSplashOut 0.75s cubic-bezier(.7,0,.3,1) 2.15s forwards; }
.af-splash-logo { animation: afZoomIn 1.1s cubic-bezier(.16,1,.3,1) both; filter: drop-shadow(0 18px 30px rgba(0,0,0,.18)); }
.af-splash-title { font-size:2.6rem; letter-spacing:-0.03em; color:var(--cs-text); animation: afRise .7s ease-out .55s both; }
.af-splash-sub { color:var(--cs-muted); font-size:.78rem; letter-spacing:.22em; text-transform:uppercase; animation: afRise .7s ease-out .8s both; }
.af-splash-bar { width:180px; height:2px; background:var(--cs-border); border-radius:2px; overflow:hidden; animation: afRise .5s ease-out .9s both; }
.af-splash-bar span { display:block; height:100%; background:var(--cs-text); animation: afLoad 1.1s cubic-bezier(.4,0,.2,1) 1s both; }
@keyframes afZoomIn { 0% { transform: scale(.25); opacity:0; } 60% { opacity:1; } 100% { transform: scale(1); opacity:1; } }
@keyframes afRise { from { transform: translateY(10px); opacity:0; } to { transform:none; opacity:1; } }
@keyframes afLoad { from { width:0; } to { width:100%; } }
@keyframes afSplashOut { 0% { opacity:1; transform:scale(1); } 100% { opacity:0; transform:scale(1.6); visibility:hidden; } }
@media (prefers-reduced-motion: reduce) {
  .af-splash, .af-splash * { animation-duration: 1ms !important; animation-delay: 0s !important; }
  .af-splash { animation: afSplashOut 1ms linear 1.2s forwards !important; }
}
</style>
"""


def splash() -> None:
    """Full-screen zoom-in intro: logo zooms in, wordmark rises, then the screen zooms through and fades."""
    md(
        SPLASH_CSS
        + '<div class="af-splash" aria-hidden="true">'
        f'<div class="af-splash-logo"><svg width="132" height="132" viewBox="0 0 64 64" fill="none">{LOGO_MARK}</svg></div>'
        f'<div class="af-splash-title">{wordmark_html(2.6)}</div>'
        '<div class="af-splash-sub">Secure cloud storage · role-based access</div>'
        '<div class="af-splash-bar"><span></span></div></div>'
    )


# ---------------------------------------------------------------- inline HTML
def badge(text: str, tone: str | None = None) -> str:
    fg, bg = theme.tone_colors(tone or theme.tone_for(text))
    return f'<span class="cs-badge" style="color:{fg};background:{bg};border-color:color-mix(in srgb, {fg} 35%, transparent)">{esc(text)}</span>'


def md(html_text: str) -> None:
    st.markdown(html_text, unsafe_allow_html=True)


def page_header(title: str, subtitle: str, chip: str | None = None) -> None:
    chip_html = f'<span class="cs-chip">{esc(chip)}</span>' if chip else ""
    md(f'<div class="cs-page-title"><h2>{esc(title)}</h2>{chip_html}</div><div class="cs-page-sub">{esc(subtitle)}</div>')


def notice(text: str, tone: str = "info", html_ok: bool = False) -> None:
    cls = "" if tone == "info" else tone
    md(f'<div class="cs-notice {cls}">{text if html_ok else esc(text)}</div>')


def kpi(label: str, value: Any, sub: str = "", tone: str = "accent", icon_name: str | None = None) -> str:
    fg, _ = theme.tone_colors(tone)
    ic = icon(icon_name, 14, fg) if icon_name else ""
    return (
        f'<div class="cs-kpi" style="--kpi-tone:{fg}"><div class="cs-kpi-label">{ic}{esc(label)}</div>'
        f'<div class="cs-kpi-value">{esc(value)}</div><div class="cs-kpi-sub">{esc(sub)}</div></div>'
    )


def kpi_row(cards: Sequence[str]) -> None:
    cols = st.columns(len(cards))
    for col, card in zip(cols, cards):
        with col:
            md(card)


def kv_grid(pairs: Iterable[tuple[str, str]], raw_html: bool = False) -> None:
    cells = "".join(
        f'<div><div class="k">{esc(k)}</div><div class="v">{v if raw_html else esc(v)}</div></div>' for k, v in pairs
    )
    md(f'<div class="cs-kv">{cells}</div>')


def card(title: str, body_html: str) -> str:
    return f'<div class="cs-card"><h4>{esc(title)}</h4>{body_html}</div>'


def decision_banner(allowed: bool, reason: str, extra: str = "") -> None:
    fg, bg = theme.tone_colors("good" if allowed else "bad")
    title = "ACCESS ALLOWED" if allowed else "ACCESS DENIED"
    ic = icon("check" if allowed else "x", 28, fg)
    md(
        f'<div class="cs-decision" style="border-color:color-mix(in srgb, {fg} 55%, transparent);background:{bg}">'
        f'<h2 style="color:{fg};display:flex;gap:.6rem;align-items:center">{ic}{title}</h2>'
        f"<p>{esc(reason)}</p>{extra}</div>"
    )


def trace(decision: AccessDecision) -> None:
    items = []
    for i, step in enumerate(decision.steps, 1):
        tone = {"pass": "good", "allow": "good", "fail": "bad", "deny": "bad"}.get(step.outcome, "neutral")
        fg, bg = theme.tone_colors(tone)
        items.append(
            f'<li><div class="n" style="color:{fg};background:{bg};border-color:color-mix(in srgb, {fg} 40%, transparent)">{i}</div>'
            f'<div><div class="t">{esc(step.title)}</div><div class="d">{esc(step.detail)}</div></div></li>'
        )
    md(f'<ol class="cs-trace">{"".join(items)}</ol>')


def flow(nodes: Sequence[tuple[str, str, str]], vertical: bool = False) -> None:
    """Render a chain of (label, value, tone) nodes joined by arrows."""
    parts = []
    for i, (label, value, tone) in enumerate(nodes):
        fg = theme.tone_colors(tone)[0]
        color_var = f"--node-tone:{fg}" if tone != "plain" else ""
        parts.append(
            f'<div class="cs-flow-node" style="{color_var}"><div class="k">{esc(label)}</div><div class="v">{esc(value)}</div></div>'
        )
        if i < len(nodes) - 1:
            parts.append(f'<div class="cs-flow-arrow">{"↓" if vertical else "→"}</div>')
    md(f'<div class="{"cs-vflow" if vertical else "cs-flow"}">{"".join(parts)}</div>')


def html_table(df: pd.DataFrame, badge_cols: Iterable[str] = (), fail_col: str | None = None, max_height: int = 560,
               nowrap: bool = False) -> None:
    """Render a DataFrame as a styled HTML table with badge columns."""
    badge_set = set(badge_cols)
    head = "".join(f"<th>{esc(c)}</th>" for c in df.columns)
    body = []
    for _, row in df.iterrows():
        failing = fail_col is not None and str(row[fail_col]).upper() == "FAIL"
        cells = []
        for c in df.columns:
            v = row[c]
            content = badge(v) if c in badge_set and str(v) not in ("", "—") else esc(v)
            cells.append(f'<td class="{"fail" if failing else ""}">{content}</td>')
        body.append(f"<tr>{''.join(cells)}</tr>")
    md(
        f'<div class="cs-table-wrap" style="max-height:{max_height}px"><table class="cs-table{" nowrap" if nowrap else ""}"><thead><tr>{head}</tr></thead>'
        f"<tbody>{''.join(body)}</tbody></table></div>"
    )


def footer() -> None:
    md(
        '<div class="cs-footer"><div><b>AccessForge</b> | Cloud storage with role-based access control</div>'
        "<div>Every file operation is authorized and audited</div></div>"
    )


# ---------------------------------------------------------------- theme
THEME_KEY = "af_theme"


def current_mode() -> str:
    return "dark" if st.session_state.get(THEME_KEY) == "dark" else "light"


def theme_toggle(widget_key: str) -> None:
    """Dark-mode switch. The theme lives in its own session key so every toggle stays in sync."""

    def _sync() -> None:
        st.session_state[THEME_KEY] = "dark" if st.session_state.get(widget_key) else "light"

    st.toggle("Dark mode", key=widget_key, value=current_mode() == "dark", on_change=_sync)


# ---------------------------------------------------------------- live clock
def clock(mode: str = "light", height: int = 54) -> None:
    """Live date and time in the viewer's own timezone (updates every second in the browser)."""
    p = theme.palette(mode)
    st.iframe(
        f"""
<div style="font-family:'Source Sans Pro','Segoe UI',sans-serif;color:{p['text']};line-height:1.25">
  <div id="af-time" style="font-size:1.05rem;font-weight:700;letter-spacing:.01em"></div>
  <div id="af-date" style="font-size:.78rem;color:{p['muted']}"></div>
</div>
<script>
  function tick() {{
    const now = new Date();
    document.getElementById('af-time').textContent =
      now.toLocaleTimeString(undefined, {{hour: '2-digit', minute: '2-digit', second: '2-digit', timeZoneName: 'short'}});
    document.getElementById('af-date').textContent =
      now.toLocaleDateString(undefined, {{weekday: 'long', day: 'numeric', month: 'long', year: 'numeric'}});
  }}
  tick(); setInterval(tick, 1000);
</script>
<style>html,body{{margin:0;padding:0;background:transparent;overflow:hidden}}</style>
""",
        height=height,
    )


# ---------------------------------------------------------- cloud providers
CLOUD_PROVIDERS: list[dict[str, str]] = [
    {
        "key": "aws", "name": "Amazon Web Services", "service": "Amazon S3",
        "console": "https://s3.console.aws.amazon.com/s3/home",
        "docs": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/Welcome.html",
        "free": "https://aws.amazon.com/free/",
    },
    {
        "key": "gcp", "name": "Google Cloud", "service": "Cloud Storage",
        "console": "https://console.cloud.google.com/storage/browser",
        "docs": "https://cloud.google.com/storage/docs",
        "free": "https://cloud.google.com/free",
    },
    {
        "key": "azure", "name": "Microsoft Azure", "service": "Azure Blob Storage",
        "console": "https://portal.azure.com/#browse/Microsoft.Storage%2FStorageAccounts",
        "docs": "https://learn.microsoft.com/azure/storage/blobs/storage-blobs-introduction",
        "free": "https://azure.microsoft.com/free/",
    },
]

CLOUD_EQUIVALENTS: list[tuple[str, str, str, str]] = [
    ("Storage container", "S3 bucket", "Cloud Storage bucket", "Blob container (in a storage account)"),
    ("Stored file", "Object", "Object", "Blob"),
    ("private", "Block Public Access + private ACL", "Public access prevention", "Container access level: Private"),
    ("public-read", "public-read ACL / public bucket policy", "allUsers → Storage Object Viewer", "Container access level: Blob (anonymous read)"),
    ("role-restricted", "IAM policies", "IAM roles (Storage Object Viewer / Admin)", "Azure RBAC (Storage Blob Data Reader / Contributor)"),
    ("Short-lived download link", "Pre-signed URL", "Signed URL", "SAS token"),
    ("Encryption at rest", "SSE-S3 / SSE-KMS", "Google-managed keys / CMEK", "Storage Service Encryption"),
    ("Audit trail", "CloudTrail / server access logs", "Cloud Audit Logs", "Azure Monitor storage logs"),
]


def provider_status(provider_key: str, blobs: Any) -> tuple[str, str]:
    """(label, tone) describing how AccessForge relates to each provider right now."""
    if provider_key == "aws":
        if getattr(blobs, "kind", "") == "s3" and not getattr(blobs, "is_emulator", False):
            return "Connected", "good"
        return "Supported", "info"
    return "Reference only", "neutral"


def cloud_links_popover(blobs: Any) -> None:
    """Compact sidebar menu with links to the three major cloud storage services."""
    with st.popover("Cloud services", icon=":material/cloud:", width="stretch"):
        for p in CLOUD_PROVIDERS:
            label, tone = provider_status(p["key"], blobs)
            md(f"<div style='display:flex;justify-content:space-between;align-items:center;margin-top:.35rem'>"
               f"<b>{esc(p['name'])}</b>{badge(label, tone)}</div>"
               f"<div style='color:var(--cs-muted);font-size:.82rem'>{esc(p['service'])} · "
               f"<a href='{p['console']}' target='_blank' rel='noopener'>Console</a> · "
               f"<a href='{p['docs']}' target='_blank' rel='noopener'>Docs</a> · "
               f"<a href='{p['free']}' target='_blank' rel='noopener'>Free tier</a></div>")
        st.caption("AccessForge stores files in Amazon S3 (or any S3-compatible service). Google Cloud and Azure are "
                   "listed for comparison.")
