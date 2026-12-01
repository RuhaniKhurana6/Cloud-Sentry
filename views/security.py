"""Security (Admin) — audit log, access matrix, unauthorized tests, test suite, least privilege."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from core.audit import RISK_LEVELS, audit_summary
from core.models import ALL_ACTIONS, ALL_ROLES, ALL_SENSITIVITIES, Action, Decision
from core.policy import ACCESS_REQUIREMENTS, OWNER_REQUIREMENT_NOTE, actions_label
from core.verification import (
    FAIL,
    PASS,
    featured_unauthorized_tests,
    load_security_test_cases,
    mutant_engine_ignores_allowed_roles,
    run_security_tests,
    summarise,
    unauthorized_rows,
)
from ui import components as ui
from ui.state import flash, load_context
from core.cloud_verify import FAIL as CLOUD_FAIL, WARN, harden, run_cloud_checks, summarise_checks
from core.policy_export import bucket_policy, role_policy, to_json, user_policy


def render() -> None:
    ctx = load_context()
    ui.page_header("Security", "Audit trail and verification that access control behaves as specified.")
    tabs = st.tabs(["Audit log", "Access matrix", "Unauthorized tests", "Cloud verification", "Policy export",
                    "Test suite", "Least privilege", "Maintenance"])
    with tabs[0]:
        _audit(ctx)
    with tabs[1]:
        _matrix(ctx)
    with tabs[2]:
        _unauthorized(ctx)
    with tabs[3]:
        _cloud(ctx)
    with tabs[4]:
        _export(ctx)
    with tabs[5]:
        _suite()
    with tabs[6]:
        _least_privilege(ctx)
    with tabs[7]:
        _maintenance(ctx)


# ---------------------------------------------------------------- audit log
def _audit(ctx) -> None:
    events = ctx.events
    s = audit_summary(events)
    ui.kpi_row([
        ui.kpi("Events", s["total"], "", "accent", "activity"),
        ui.kpi("Allowed", s["allowed"], "", "good", "check"),
        ui.kpi("Denied", s["denied"], "", "bad", "x"),
        ui.kpi("Unauthorized attempts", s["unauthorized"], f"{s['unauthorized_succeeded']} succeeded", "serious", "alert"),
        ui.kpi("High-risk events", s["high_risk"], "", "bad" if s["high_risk"] else "good", "shield"),
    ])
    st.write("")
    if not events:
        st.caption("No events yet.")
        return
    df = pd.DataFrame([e.to_row() for e in reversed(events)])
    cols = st.columns(4)
    for i, column in enumerate(["User", "Role", "Action", "Decision", "Policy", "Object", "Risk Level", "Source"]):
        values = list(RISK_LEVELS) if column == "Risk Level" else sorted(df[column].unique())
        choice = cols[i % 4].selectbox(column, ["All"] + values, key=f"aud_{column}")
        if choice != "All":
            df = df[df[column] == choice]
    st.caption(f"{len(df)} of {len(events)} events, newest first.")
    ui.html_table(df.drop(columns=["Expected"]), badge_cols=["Decision", "Risk Level"], max_height=460)
    st.download_button("Export CSV", df.to_csv(index=False).encode("utf-8"), "accessforge_audit_log.csv", "text/csv",
                       icon=":material/download:")


# ------------------------------------------------------------- access matrix
def _matrix(ctx) -> None:
    s = summarise(ctx.rows)
    ui.kpi_row([
        ui.kpi("Checks", s.total, f"{len(ctx.users)} users × {len(ctx.objects)} files × 3 actions", "accent", "activity"),
        ui.kpi("Passed", s.passed, "expected = actual", "good", "check"),
        ui.kpi("Failed", s.failed, f"{s.unexpected_allow} exposure · {s.unexpected_deny} over-restriction", "bad" if s.failed else "good", "x"),
        ui.kpi("Verification", f"{s.percent}%", "", "good" if not s.failed else "serious", "shield"),
    ])
    st.caption("Expected decisions come from the security requirements below (sensitivity × role, plus ownership), "
               "independently of each file's configured policy. Actual decisions come from the access-control engine.")
    with st.expander("Security requirements (basis of the expected matrix)"):
        ui.html_table(pd.DataFrame([{"Sensitivity": x.value, **{r.value: actions_label(ACCESS_REQUIREMENTS[x][r]) for r in ALL_ROLES}}
                                    for x in ALL_SENSITIVITIES]), badge_cols=["Sensitivity"], max_height=220)
        st.caption(OWNER_REQUIREMENT_NOTE)

    mode = st.segmented_control("View", ["Expected", "Actual", "Verification"], default="Verification", key="mx_mode")
    if mode in ("Expected", "Actual"):
        action = st.segmented_control("Action", [a.value for a in ALL_ACTIONS], default="READ", key="mx_action") or "READ"
        index = {(r.user_id, r.object_id, r.action): r for r in ctx.rows}
        head = "<th>User</th>" + "".join(f"<th class='obj'>{ui.esc(o.name)}</th>" for o in ctx.objects)
        body = []
        for u in ctx.users:
            cells = [f"<td><b>{ui.esc(u.name)}</b><br><span style='color:var(--cs-muted)'>{u.role.value}</span></td>"]
            for o in ctx.objects:
                r = index[(u.id, o.id, Action(action))]
                val = r.expected if mode == "Expected" else r.actual
                cls = "fail" if mode == "Actual" and r.result == FAIL else ""
                cells.append(f'<td class="{cls}">{ui.badge(val.value)}{" ★" if r.is_owner else ""}</td>')
            body.append(f"<tr>{''.join(cells)}</tr>")
        ui.md(f'<div class="cs-table-wrap"><table class="cs-table"><thead><tr>{head}</tr></thead><tbody>{"".join(body)}</tbody></table></div>')
        st.caption("★ owner · red cells differ from the expected matrix")
        return
    only_fail = st.toggle("Show failures only", value=False, key="mx_fail")
    rows = [r for r in ctx.rows if not only_fail or r.result == FAIL]
    if not rows:
        ui.notice("No failures — every decision matches the expected matrix.", "good")
        return
    df = pd.DataFrame([r.to_dict() for r in rows])
    ui.html_table(df, badge_cols=["Policy", "Expected", "Actual", "Result"], fail_col="Result")
    st.download_button("Export CSV", df.to_csv(index=False).encode("utf-8"), "accessforge_verification_matrix.csv", "text/csv",
                       icon=":material/download:")


# --------------------------------------------------------- unauthorized tests
def _unauthorized(ctx) -> None:
    negatives = unauthorized_rows(ctx.rows)
    failed = [r for r in negatives if r.result != PASS]
    ui.kpi_row([
        ui.kpi("Unauthorized requests tested", len(negatives), "generated from requirements", "accent", "activity"),
        ui.kpi("Correctly denied", len(negatives) - len(failed), "PASS", "good", "check"),
        ui.kpi("Succeeded", len(failed), "FAIL — vulnerability", "bad" if failed else "good", "alert"),
    ])
    st.write("")
    if failed:
        ui.notice(f"<b>FAIL — potential access-control vulnerability.</b> {len(failed)} unauthorized request(s) would succeed "
                  f"on: {ui.esc(', '.join(sorted({r.object for r in failed})))}. Fix them on the Access Control page.", "bad", html_ok=True)
    else:
        ui.notice("<b>PASS</b> — every unauthorized request is denied.", "good", html_ok=True)
    st.markdown("**Key scenarios**")
    for f in featured_unauthorized_tests(ctx.users, ctx.objects, ctx.rows):
        if f.row is None:
            st.markdown(f"- {f.test_id} · {f.title}: {f.missing_reason}")
        else:
            r = f.row
            ui.md(f"<div style='margin:.2rem 0'>{ui.badge(r.result)} <b>{ui.esc(f.title)}</b> — {ui.esc(r.user)} → "
                  f"{r.action.value} → {ui.esc(r.object)} · actual {ui.badge(r.actual.value)}</div>")
    st.write("")
    df = pd.DataFrame([{"Test": f"NT-{i:03d}", "User": r.user, "Role": r.role.value, "File": r.object,
                        "Sensitivity": r.sensitivity.value, "Action": r.action.value, "Expected": Decision.DENY.value,
                        "Actual": r.actual.value, "Result": r.result, "Meaning": r.security_meaning}
                       for i, r in enumerate(negatives, 1)])
    ui.html_table(df, badge_cols=["Expected", "Actual", "Result"], fail_col="Result")


# --------------------------------------------------------- cloud verification
def _cloud(ctx) -> None:
    blobs = ctx.store.blobs
    if blobs.kind != "s3":
        ui.notice("Files are currently stored on <b>local disk</b>. Connect an Amazon S3 bucket (see README → "
                  "Amazon S3) to verify access control at the cloud level: AccessForge will inspect the bucket and send "
                  "real anonymous requests to every file to prove none is reachable without signing in.", html_ok=True)
        return
    st.caption(f"Bucket: {blobs.location}. App-level checks prove the RBAC engine is right; these checks prove the "
               "cloud agrees — including real unauthenticated requests to every file.")
    if st.button("Run cloud verification", type="primary", icon=":material/cloud_sync:"):
        with st.spinner("Inspecting the bucket and sending anonymous requests…"):
            st.session_state["cloud_checks"] = run_cloud_checks(blobs, ctx.objects)
    checks = st.session_state.get("cloud_checks")
    if not checks:
        return
    s = summarise_checks(checks)
    ui.kpi_row([
        ui.kpi("Checks", len(checks), "", "accent", "activity"),
        ui.kpi("Passed", s["PASS"], "", "good", "check"),
        ui.kpi("Failed", s[CLOUD_FAIL], "", "bad" if s[CLOUD_FAIL] else "good", "x"),
        ui.kpi("Warnings", s[WARN], "", "warn" if s[WARN] else "good", "alert"),
    ])
    st.write("")
    exposed = [c.target for c in checks if c.check_id == "F2" and c.result == CLOUD_FAIL]
    if exposed:
        ui.notice(f"<b>Data exposure at the cloud level:</b> {ui.esc(', '.join(exposed))} can be downloaded by anyone "
                  "on the internet, bypassing AccessForge.", "bad", html_ok=True)
    elif s[CLOUD_FAIL]:
        ui.notice("The bucket configuration differs from the secure baseline — see the failed checks.", "warn")
    else:
        ui.notice("<b>Cloud verified</b> — every anonymous request was denied by S3 and the bucket is locked down.",
                  "good", html_ok=True)
    st.write("")
    ui.html_table(pd.DataFrame([c.to_dict() for c in checks]), badge_cols=["Result"], fail_col="Result", max_height=520)
    if s[CLOUD_FAIL]:
        st.markdown("**Fix cloud drift**")
        st.caption("Turns on all four S3 Block Public Access settings for the bucket, sets every AccessForge object ACL "
                   "to private and re-syncs access tags. This changes your real AWS bucket.")
        if st.button("Apply secure baseline to the bucket", icon=":material/shield_lock:"):
            for line in harden(blobs, ctx.objects):
                st.write("✓ " + line)
            st.session_state["cloud_checks"] = run_cloud_checks(blobs, ctx.objects)
            flash("Secure baseline applied to the bucket.", "🛡️")
            st.rerun()


# ------------------------------------------------------------- policy export
def _export(ctx) -> None:
    blobs = ctx.store.blobs
    bucket = getattr(blobs, "bucket", "your-accessforge-bucket")
    prefix = getattr(blobs, "prefix", "accessforge")
    st.caption("The RBAC model translated into real AWS IAM policy JSON, generated from the engine's own decisions. "
               "Apply these in AWS IAM to have AWS enforce the same rules natively. AccessForge does not apply them.")
    kind = st.segmented_control("Policy for", ["User", "Role", "Bucket baseline"], default="User", key="exp_kind")
    if kind == "Role":
        role = st.selectbox("Role", ALL_ROLES, format_func=lambda r: f"{r.value} (non-owner member)", key="exp_role")
        doc, name = role_policy(role, ctx.objects, bucket, prefix), f"AccessForge-{role.value}"
    elif kind == "Bucket baseline":
        doc, name = bucket_policy(bucket, prefix), "bucket-policy"
    else:
        uid = st.selectbox("User", [u.id for u in ctx.users], format_func=lambda i: ctx.user(i).label, key="exp_user")
        doc, name = user_policy(ctx.user(uid), ctx.objects, bucket, prefix), f"AccessForge-{ctx.user(uid).name}"
    text = to_json(doc)
    st.code(text, language="json")
    st.download_button("Download JSON", text.encode("utf-8"), f"{name}.json", "application/json", icon=":material/download:")


# ---------------------------------------------------------------- test suite
def _suite() -> None:
    cases, errors = load_security_test_cases()
    for err in errors:
        st.warning(err)
    st.caption(f"{len(cases)} hand-written cases (data/test_cases.json) run against the engine on isolated test fixtures.")
    c1, c2 = st.columns(2)
    if c1.button("Run all security tests", type="primary", icon=":material/play_arrow:", width="stretch"):
        st.session_state["suite_results"] = run_security_tests(cases)
    if c2.button("Self-check: run against a faulty engine", icon=":material/bug_report:", width="stretch"):
        st.session_state["suite_results"] = run_security_tests(cases, engine=mutant_engine_ignores_allowed_roles)
        st.session_state["suite_mutant"] = True
    results = st.session_state.get("suite_results")
    if not results:
        return
    mutant = st.session_state.pop("suite_mutant", False)
    passed = sum(r.result == PASS for r in results)
    if mutant:
        ui.notice(f"Faulty engine (ignores allowed_roles): {len(results) - passed} test(s) failed — the suite detects the bug.",
                  "good" if passed < len(results) else "bad")
    elif passed == len(results):
        ui.notice(f"<b>{passed}/{len(results)} tests passed — access-control engine verified.</b>", "good", html_ok=True)
    else:
        ui.notice(f"<b>{len(results) - passed} test(s) failed.</b>", "bad", html_ok=True)
    st.write("")
    ui.html_table(pd.DataFrame([r.to_dict() for r in results]).drop(columns=["Group"]),
                  badge_cols=["Expected", "Actual", "Result"], fail_col="Result")


# ----------------------------------------------------------- least privilege
def _least_privilege(ctx) -> None:
    report = ctx.least_privilege
    ui.kpi_row([
        ui.kpi("Least-privilege score", f"{report.score}%", "granted permissions that are justified", "good" if report.score == 100 else "bad", "lock"),
        ui.kpi("Permissions granted", report.granted, "", "accent", "key"),
        ui.kpi("Excess permissions", report.excess, "", "bad" if report.excess else "good", "alert"),
    ])
    st.write("")
    if not report.violations:
        ui.notice("No user has more access than their role requires.", "good")
        return
    ui.html_table(pd.DataFrame([v.to_dict() for v in report.violations]), badge_cols=["Severity", "Sensitivity", "Policy"])


# --------------------------------------------------------------- maintenance
def _maintenance(ctx) -> None:
    st.markdown("**Reset to starting data**")
    st.caption("Restores the starting accounts, files and access settings. Uploaded files are removed.")
    keep_log = st.checkbox("Keep audit log", value=True)
    if st.button("Reset all data", icon=":material/restart_alt:"):
        st.session_state["confirm_reset"] = True
    if st.session_state.get("confirm_reset"):
        st.warning("This cannot be undone.")
        if st.button("Yes, reset everything", type="primary"):
            ctx.store.reset_to_seed()
            if not keep_log:
                ctx.audit.clear()
            st.session_state.pop("confirm_reset", None)
            flash("Data reset to the starting state.", "♻️")
            st.rerun()
    st.divider()
    st.markdown("**Storage**")
    st.caption(f"{len(ctx.objects)} files · {ctx.store.blobs.used_bytes():,} bytes on disk (including previous versions).")
