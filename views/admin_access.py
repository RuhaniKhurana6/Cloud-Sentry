"""Access Control (Admin) — manage each file's policy, roles, owner and versioning."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from core.access_control import effective_actions
from core.files import AccessDenied
from core.models import ALL_POLICIES, ALL_ROLES, ALL_SENSITIVITIES, AccessPolicy, Action, ValidationError, owner_name
from core.policy import POLICY_RULES, actions_label
from core.risk_engine import SEVERITIES, analyse_object, object_risk_score, severity_counts
from ui import components as ui
from ui.state import flash, load_context


def _who_can(ctx, obj) -> pd.DataFrame:
    return pd.DataFrame([
        {"User": u.name, "Role": u.role.value, "Status": u.status.value,
         "Access": actions_label(effective_actions(u, obj)) if u.is_active else "—"}
        for u in ctx.users
    ])


def render() -> None:
    ctx = load_context()
    me = ctx.me
    ui.page_header("Access Control", "Set who can read, write and delete each file. Only admins can change these settings.")

    counts = severity_counts(ctx.findings)
    serious = counts["CRITICAL"] + counts["HIGH"]
    if serious:
        ui.notice(f"<b>{serious} high-risk configuration issue(s)</b> — see Risk findings below.", "bad", html_ok=True)
    elif counts["MEDIUM"]:
        ui.notice(f"{counts['MEDIUM']} medium-risk issue(s) to review below.", "warn")

    rows = []
    for o in ctx.objects:
        _, sev = object_risk_score(o, ctx.users)
        readers = [u.name for u in ctx.users if Action.READ in effective_actions(u, o)]
        rows.append({"File": o.name, "Owner": owner_name(ctx.users, o), "Sensitivity": o.sensitivity.value,
                     "Policy": o.policy.value, "Allowed roles": o.allowed_roles_label,
                     "Versioning": "On" if o.versioning else "Off", "Can read": ", ".join(readers) or "nobody", "Risk": sev})
    st.write("")
    ui.html_table(pd.DataFrame(rows), badge_cols=["Sensitivity", "Policy", "Risk"], max_height=420)

    st.markdown("#### Edit file access")
    oid = st.selectbox("File", [o.id for o in ctx.objects], format_func=lambda i: ctx.obj(i).name, key="ac_file")
    obj = ctx.obj(oid)
    c1, c2, c3 = st.columns(3)
    sensitivity = c1.selectbox("Sensitivity", ALL_SENSITIVITIES, index=ALL_SENSITIVITIES.index(obj.sensitivity),
                               format_func=lambda s: s.value, key=f"ac_sens_{oid}")
    policy = c2.selectbox("Access policy", ALL_POLICIES, index=ALL_POLICIES.index(obj.policy),
                          format_func=lambda p: p.value, key=f"ac_pol_{oid}")
    owner_ids = [u.id for u in ctx.users]
    owner = c3.selectbox("Owner", owner_ids, index=owner_ids.index(obj.owner) if obj.owner in owner_ids else 0,
                         format_func=lambda i: ctx.user(i).label, key=f"ac_owner_{oid}")
    c4, c5 = st.columns([3, 1], vertical_alignment="bottom")
    roles = c4.multiselect("Allowed roles", ALL_ROLES, default=list(obj.allowed_roles), format_func=lambda r: r.value,
                           key=f"ac_roles_{oid}", disabled=policy != AccessPolicy.ROLE_RESTRICTED,
                           help="Used only by the role-restricted policy.")
    versioning = c5.toggle("Keep previous versions", value=obj.versioning, key=f"ac_ver_{oid}")

    candidate = obj.with_changes(sensitivity=sensitivity, policy=policy, owner=owner, versioning=versioning,
                                 allowed_roles=tuple(roles) if policy == AccessPolicy.ROLE_RESTRICTED else ())
    changed = any(getattr(candidate, k) != getattr(obj, k) for k in ("sensitivity", "policy", "owner", "versioning", "allowed_roles"))
    p1, p2 = st.columns([1.3, 1], gap="large")
    with p1:
        st.markdown("**Who can access after saving** (R = read, W = write, D = delete)")
        ui.html_table(_who_can(ctx, candidate), badge_cols=["Status"], max_height=280)
    with p2:
        findings = analyse_object(candidate, ctx.users)
        worst = min(findings, key=lambda f: (SEVERITIES.index(f.severity), -f.score)) if findings else None
        if worst and worst.severity in ("CRITICAL", "HIGH", "MEDIUM"):
            ui.notice(f"<b>{worst.severity}:</b> {ui.esc(worst.issue)}. {ui.esc(worst.why)}", "bad" if worst.severity != "MEDIUM" else "warn", html_ok=True)
        else:
            ui.notice("No risk issues with this configuration.", "good")
        st.write("")
        if st.button("Save access settings", type="primary", disabled=not changed, icon=":material/save:"):
            try:
                ctx.files.update_access(me, obj, sensitivity=sensitivity, policy=policy, owner=owner, versioning=versioning,
                                        allowed_roles=tuple(roles))
                flash(f"Updated access for {obj.name}.", "🔐")
                st.rerun()
            except (AccessDenied, ValidationError) as exc:
                st.error(str(exc))

    st.markdown("#### Risk findings")
    if not ctx.findings:
        st.caption("No issues found.")
    for f in ctx.findings:
        target = ctx.obj(f.object_id)
        with st.expander(f"{f.severity} · {f.object} — {f.issue}"):
            st.markdown(f"**Why it matters:** {f.why}")
            st.markdown(f"**Recommendation:** {f.remediation}")
            changes = f.fix_description(target, ctx.users) if target else []
            if changes:
                ui.html_table(pd.DataFrame(changes, columns=["Setting", "Current", "After fix"]), max_height=180)
                if st.button("Apply recommended fix", key=f"fix_{f.finding_id}", icon=":material/build:"):
                    ctx.files.update_access(me, target, **f.fix)
                    flash(f"Applied fix to {f.object}.", "🛠️")
                    st.rerun()
    st.caption("Risk scores are a simple heuristic for prioritising fixes, not an industry-standard metric.")

    with st.expander("Policy reference"):
        ui.html_table(pd.DataFrame([
            {"Policy": p.value, "Read": r.read, "Write": r.write, "Delete": r.delete} for p, r in POLICY_RULES.items()
        ]), badge_cols=["Policy"], max_height=240)
        st.caption("Admins can always access every file. Owners can act on their own files within their role's permissions.")
