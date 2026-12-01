"""AccessForge — design tokens and global CSS for the light and dark themes.

Every colour is a CSS variable, so the same components render in either theme.
``build_css(mode)`` is injected once per run for the current session's mode;
nothing here is shared mutable state, so each user keeps their own theme.
Colour is reserved for status (ALLOW / DENY, severities) and always comes with a
text label.
"""

from __future__ import annotations

MODES = ("light", "dark")

PALETTES: dict[str, dict[str, str]] = {
    "light": {
        "bg": "#F6F6F7", "surface": "#FFFFFF", "surface2": "#F4F4F5", "border": "#E4E4E7", "row": "#F0F0F2",
        "hover": "#FAFAFA", "text": "#18181B", "muted": "#6B6B73", "sidebar": "#FFFFFF",
        "primary-bg": "#18181B", "primary-fg": "#FFFFFF",
        "good": "#15803D", "good-bg": "#F0FDF4", "bad": "#B91C1C", "bad-bg": "#FEF2F2",
        "warn": "#A16207", "warn-bg": "#FEFCE8", "serious": "#C2410C", "serious-bg": "#FFF7ED",
        "info": "#3F3F46", "info-bg": "#F4F4F5", "accent": "#18181B", "accent-bg": "#F4F4F5",
        "neutral": "#71717A", "neutral-bg": "#FAFAFA", "fail-row": "#FEF2F2",
        "shadow": "0 1px 2px rgba(0,0,0,0.04)",
    },
    "dark": {
        "bg": "#0F0F11", "surface": "#18181B", "surface2": "#202024", "border": "#2E2E33", "row": "#26262B",
        "hover": "#1F1F23", "text": "#F4F4F5", "muted": "#A1A1AA", "sidebar": "#141416",
        "primary-bg": "#F4F4F5", "primary-fg": "#18181B",
        "good": "#4ADE80", "good-bg": "rgba(74,222,128,0.10)", "bad": "#F87171", "bad-bg": "rgba(248,113,113,0.11)",
        "warn": "#FACC15", "warn-bg": "rgba(250,204,21,0.10)", "serious": "#FB923C", "serious-bg": "rgba(251,146,60,0.11)",
        "info": "#D4D4D8", "info-bg": "rgba(212,212,216,0.08)", "accent": "#F4F4F5", "accent-bg": "rgba(244,244,245,0.08)",
        "neutral": "#A1A1AA", "neutral-bg": "rgba(161,161,170,0.08)", "fail-row": "rgba(248,113,113,0.10)",
        "shadow": "0 1px 2px rgba(0,0,0,0.5)",
    },
}

TONES = ("good", "bad", "warn", "serious", "info", "accent", "neutral")

BADGE_TONE_BY_TEXT: dict[str, str] = {
    "ALLOW": "good", "PASS": "good", "SECURE": "good", "NONE": "good", "ACTIVE": "good", "YES": "good",
    "DENY": "bad", "FAIL": "bad", "CRITICAL": "bad", "SUSPENDED": "bad",
    "HIGH": "serious", "HIGH RISK": "serious",
    "MEDIUM": "warn", "WARNING": "warn",
    "LOW": "info", "INFO": "info",
    "PUBLIC-READ": "serious", "PRIVATE": "good", "ROLE-RESTRICTED": "accent",
    "PUBLIC": "neutral", "INTERNAL": "info", "CONFIDENTIAL": "warn", "RESTRICTED": "bad",
}


def tone_colors(tone: str) -> tuple[str, str]:
    """(foreground, background) as CSS variable references, valid in either theme."""
    t = tone if tone in TONES else "neutral"
    return f"var(--t-{t})", f"var(--t-{t}-bg)"


def tone_for(text: str) -> str:
    return BADGE_TONE_BY_TEXT.get(str(text).upper(), "neutral")


def palette(mode: str) -> dict[str, str]:
    return PALETTES.get(mode, PALETTES["light"])


def _vars(mode: str) -> str:
    p = palette(mode)
    base = (f"--cs-bg:{p['bg']}; --cs-surface:{p['surface']}; --cs-surface2:{p['surface2']}; --cs-border:{p['border']};"
            f"--cs-row:{p['row']}; --cs-hover:{p['hover']}; --cs-text:{p['text']}; --cs-muted:{p['muted']};"
            f"--cs-sidebar:{p['sidebar']}; --cs-primary-bg:{p['primary-bg']}; --cs-primary-fg:{p['primary-fg']};"
            f"--cs-fail-row:{p['fail-row']}; --cs-shadow:{p['shadow']};")
    tones = "".join(f"--t-{t}:{p[t]}; --t-{t}-bg:{p[t + '-bg']};" for t in TONES)
    return base + tones


_COMPONENTS_CSS = """
.stApp { background: var(--cs-bg); color: var(--cs-text); }
header[data-testid="stHeader"] { background: transparent; }
.block-container { padding-top: 2.2rem; padding-bottom: 1rem; max-width: 1400px; }
#MainMenu, footer { visibility: hidden; }
h1, h2, h3, h4, h5 { letter-spacing: -0.015em; color: var(--cs-text) !important; }

section[data-testid="stSidebar"] { background: var(--cs-sidebar); border-right: 1px solid var(--cs-border); }
section[data-testid="stSidebar"] a[data-testid="stPageLink-NavLink"] { border-radius: 8px; padding: 0.18rem 0.5rem; margin: 0; }
section[data-testid="stSidebar"] a[data-testid="stPageLink-NavLink"]:hover { background: var(--cs-surface2); }
.cs-brand { display:flex; gap:.7rem; align-items:center; padding:.2rem 0 .9rem 0; border-bottom:1px solid var(--cs-border); margin-bottom:.6rem; }
.cs-brand-title { font-weight:800; font-size:1.15rem; color:var(--cs-text); line-height:1.1; }
.cs-brand-sub { font-size:.7rem; color:var(--cs-muted); letter-spacing:.06em; text-transform:uppercase; }
.cs-nav-section { font-size:.66rem; color:var(--cs-muted); text-transform:uppercase; letter-spacing:.1em; margin:.85rem 0 .15rem .45rem; font-weight:700; }

.cs-page-title { display:flex; align-items:center; gap:.75rem; margin-bottom:.2rem; }
.cs-page-title h2 { margin:0; padding:0; font-size:1.6rem; }
.cs-page-sub { color:var(--cs-muted); margin-bottom:1rem; max-width:72rem; }
.cs-chip { font-size:.66rem; font-weight:700; letter-spacing:.07em; padding:.15rem .5rem; border-radius:999px;
  border:1px solid var(--cs-border); color:var(--cs-muted); background:var(--cs-surface); text-transform:uppercase; }

.cs-card { background: var(--cs-surface); border:1px solid var(--cs-border); border-radius:12px; padding:1rem 1.1rem; height:100%; box-shadow: var(--cs-shadow); }
.cs-card h4 { margin:0 0 .4rem 0; font-size:1rem; }
.cs-card p { color: var(--cs-muted); margin:.2rem 0; font-size:.92rem; }
.cs-kpi { background: var(--cs-surface); border:1px solid var(--cs-border); border-radius:12px; padding:.85rem 1rem;
  position:relative; overflow:hidden; min-height:104px; box-shadow: var(--cs-shadow); }
.cs-kpi::before { content:""; position:absolute; left:0; top:0; bottom:0; width:3px; background: var(--kpi-tone); }
.cs-kpi-label { color:var(--cs-muted); font-size:.72rem; text-transform:uppercase; letter-spacing:.08em; font-weight:600; display:flex; align-items:center; gap:.4rem; }
.cs-kpi-value { font-size:1.8rem; font-weight:800; color:var(--cs-text); line-height:1.15; margin-top:.25rem; }
.cs-kpi-sub { color:var(--cs-muted); font-size:.8rem; margin-top:.1rem; }

.cs-badge { display:inline-flex; align-items:center; gap:.3rem; font-size:.7rem; font-weight:700; letter-spacing:.05em;
  padding:.14rem .5rem; border-radius:5px; border:1px solid; white-space:nowrap; text-transform:uppercase; }

.cs-decision { border-radius:12px; padding:1.1rem 1.3rem; border:1px solid; margin:.6rem 0 1rem 0; }
.cs-decision h2 { margin:0; padding:0; font-size:1.6rem; letter-spacing:.02em; }
.cs-decision p { margin:.3rem 0 0 0; color:var(--cs-text); }

.cs-kv { display:grid; grid-template-columns: repeat(auto-fill, minmax(170px, 1fr)); gap:.55rem; }
.cs-kv > div { background: var(--cs-surface); border:1px solid var(--cs-border); border-radius:10px; padding:.55rem .75rem; }
.cs-kv .k { color:var(--cs-muted); font-size:.68rem; text-transform:uppercase; letter-spacing:.08em; }
.cs-kv .v { color:var(--cs-text); font-weight:700; font-size:.96rem; margin-top:.1rem; word-break:break-word; }

.cs-trace { list-style:none; padding:0; margin:0; }
.cs-trace li { display:flex; gap:.75rem; padding:.5rem .2rem; border-bottom:1px dashed var(--cs-border); }
.cs-trace li:last-child { border-bottom:none; }
.cs-trace .n { flex:0 0 1.7rem; height:1.7rem; border-radius:50%; display:flex; align-items:center; justify-content:center; font-size:.78rem; font-weight:800; border:1px solid; }
.cs-trace .t { font-weight:700; color:var(--cs-text); font-size:.93rem; }
.cs-trace .d { color:var(--cs-muted); font-size:.88rem; }

.cs-flow { display:flex; flex-wrap:wrap; align-items:stretch; gap:.35rem; margin:.4rem 0; }
.cs-flow-node { background: var(--cs-surface); border:1px solid var(--node-tone, var(--cs-border)); border-radius:10px; padding:.5rem .7rem; min-width:88px; flex: 1 1 0; }
.cs-flow-node .k { font-size:.64rem; color:var(--cs-muted); text-transform:uppercase; letter-spacing:.09em; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.cs-flow-node .v { font-weight:700; color: var(--node-tone, var(--cs-text)); font-size:.9rem; }
.cs-flow-arrow { display:flex; align-items:center; color:var(--cs-muted); font-size:1.1rem; padding:0 .05rem; }
.cs-vflow { display:flex; flex-direction:column; align-items:center; gap:.15rem; }
.cs-vflow .cs-flow-node { width:100%; max-width:440px; text-align:center; flex:none; }

.cs-table { width:100%; border-collapse:separate; border-spacing:0; font-size:.86rem; background:var(--cs-surface); }
.cs-table th { text-align:left; color:var(--cs-muted); font-size:.68rem; text-transform:uppercase; letter-spacing:.08em;
  padding:.5rem .6rem; border-bottom:1px solid var(--cs-border); background: var(--cs-surface2); position:sticky; top:0; }
.cs-table td { padding:.45rem .6rem; border-bottom:1px solid var(--cs-row); color:var(--cs-text); vertical-align:middle; }
.cs-table tr:hover td { background: var(--cs-hover); }
.cs-table td.fail { background: var(--cs-fail-row); }
.cs-table th.obj { text-transform:none; letter-spacing:0; font-size:.78rem; color:var(--cs-text); min-width:120px; }
.cs-table.nowrap td, .cs-table.nowrap th { white-space:nowrap; }
.cs-table-wrap { border:1px solid var(--cs-border); border-radius:10px; overflow:auto; max-height: 560px; }

.cs-notice { border:1px solid var(--cs-border); background: var(--cs-surface); border-left:3px solid var(--t-neutral); border-radius:8px; padding:.7rem .9rem; color:var(--cs-text); font-size:.9rem; }
.cs-notice.warn { border-left-color: var(--t-warn); background: var(--t-warn-bg); }
.cs-notice.bad { border-left-color: var(--t-bad); background: var(--t-bad-bg); }
.cs-notice.good { border-left-color: var(--t-good); background: var(--t-good-bg); }
.cs-notice code { background: var(--cs-surface2); color: var(--cs-text); }

.cs-mode { border:1px solid var(--cs-border); border-radius:10px; padding:.6rem .75rem; background:var(--cs-surface); margin-top:.8rem; color:var(--cs-text); }
.cs-provider { border:1px solid var(--cs-border); border-radius:12px; padding:.9rem 1rem; background:var(--cs-surface); height:100%; }
.cs-provider h4 { margin:0 0 .15rem 0; font-size:1rem; }
.cs-provider .svc { color:var(--cs-muted); font-size:.85rem; margin-bottom:.5rem; }
.cs-provider a { color: var(--cs-text); text-decoration: underline; text-underline-offset: 3px; }

.cs-footer { margin-top:2.5rem; padding:1rem 0 .4rem 0; border-top:1px solid var(--cs-border); color:var(--cs-muted); font-size:.8rem; display:flex; justify-content:space-between; flex-wrap:wrap; gap:.5rem; }
.cs-footer b { color: var(--cs-text); }

div[data-testid="stExpander"] details { border-color: var(--cs-border); border-radius:10px; background: var(--cs-surface); }
div[data-testid="stTabs"] button[role="tab"] p { font-weight:600; }
.stButton button[kind="primary"], [data-testid="stFormSubmitButton"] button[kind="primaryFormSubmit"] { font-weight:700; letter-spacing:.03em; }
"""

# Streamlit's own widgets follow config.toml (light). In dark mode, restyle them to match.
_DARK_WIDGETS_CSS = """
.stApp, .stApp p, .stApp li, .stApp label, .stApp span, [data-testid="stMarkdownContainer"],
[data-testid="stWidgetLabel"] p, [data-testid="stCaptionContainer"] { color: var(--cs-text); }
[data-testid="stCaptionContainer"], .stApp small { color: var(--cs-muted) !important; }
[data-baseweb="input"], [data-baseweb="base-input"], [data-baseweb="select"] > div, [data-baseweb="textarea"], textarea, input {
  background-color: var(--cs-surface2) !important; color: var(--cs-text) !important; border-color: var(--cs-border) !important; }
input::placeholder, textarea::placeholder { color: var(--cs-muted) !important; }
[data-testid="stTextInput"] div:has(> input), [data-testid="stNumberInput"] div:has(> input),
[data-testid="stTextArea"] div:has(> textarea), [data-testid="stSelectbox"] div[role="group"],
[data-testid="stMultiSelect"] div[role="group"] {
  background-color: var(--cs-surface2) !important; border-color: var(--cs-border) !important; }
[data-baseweb="select"] svg, [data-baseweb="input"] svg { fill: var(--cs-muted); color: var(--cs-muted); }
[data-baseweb="tag"] { background: var(--cs-row) !important; color: var(--cs-text) !important; }
[data-baseweb="popover"] > div, [data-baseweb="menu"], [data-baseweb="popover"] ul, [data-testid="stPopoverBody"] {
  background: var(--cs-surface) !important; color: var(--cs-text) !important; border-color: var(--cs-border) !important; }
[data-baseweb="menu"] li, [role="option"] { color: var(--cs-text) !important; }
[data-baseweb="menu"] li:hover, [role="option"]:hover, [aria-selected="true"][role="option"] { background: var(--cs-row) !important; }
.stButton button, .stDownloadButton button, .stLinkButton a, [data-testid="stPopover"] > div > button, [data-testid="stFormSubmitButton"] button,
[data-testid="stBaseButton-secondary"], [data-testid="stBaseButton-segmented_control"] {
  background: var(--cs-surface2) !important; color: var(--cs-text) !important; border-color: var(--cs-border) !important; }
.stButton button[kind="primary"], [data-testid="stBaseButton-primary"], [data-testid="stBaseButton-primaryFormSubmit"],
[data-testid="stBaseButton-segmented_controlActive"] {
  background: var(--cs-primary-bg) !important; color: var(--cs-primary-fg) !important; border-color: var(--cs-primary-bg) !important; }
.stButton button[kind="primary"] p, [data-testid="stBaseButton-primary"] p, [data-testid="stBaseButton-primaryFormSubmit"] p,
[data-testid="stBaseButton-segmented_controlActive"] p { color: var(--cs-primary-fg) !important; }
button:disabled, button[disabled] { opacity: .45; }
[data-testid="stForm"], [data-testid="stVerticalBlockBorderWrapper"] { border-color: var(--cs-border) !important; }
[data-testid="stExpander"] summary, [data-testid="stExpander"] summary p { color: var(--cs-text) !important; }
[data-testid="stTabs"] [role="tablist"] { border-bottom-color: var(--cs-border); }
[data-testid="stTabs"] button[role="tab"] p { color: var(--cs-muted); }
[data-testid="stTabs"] button[aria-selected="true"] p { color: var(--cs-text); }
[data-testid="stFileUploaderDropzone"] { background: var(--cs-surface2) !important; border-color: var(--cs-border) !important; }
[data-testid="stCode"] pre, .stCode pre, pre { background: var(--cs-surface2) !important; color: var(--cs-text) !important; }
[data-testid="stDataFrame"] { filter: invert(0.93) hue-rotate(180deg); }
[data-testid="stToast"] { background: var(--cs-surface) !important; color: var(--cs-text) !important; }
label:has(input[role="switch"]) > div:first-of-type { background: var(--cs-row) !important; box-shadow: inset 0 0 0 1px var(--cs-border); }
label:has(input[role="switch"]) > div:first-of-type > div { background: var(--cs-muted) !important; }
label[data-selected="true"]:has(input[role="switch"]) > div:first-of-type { background: var(--cs-primary-bg) !important; box-shadow: none; }
label[data-selected="true"]:has(input[role="switch"]) > div:first-of-type > div { background: var(--cs-primary-fg) !important; }
hr { border-color: var(--cs-border) !important; }
"""


def build_css(mode: str = "light") -> str:
    css = f":root, .stApp {{ {_vars(mode)} }}\n" + _COMPONENTS_CSS
    if mode == "dark":
        css += _DARK_WIDGETS_CSS
    return f"<style>{css}</style>"
