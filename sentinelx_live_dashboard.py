# لوحة التحكم الموحدة للتنبيهات والجلسات وقائمة الثقة والتحقق الإضافي.
import os
import json
import math
import re
import secrets
import sqlite3
from urllib.parse import urlsplit
import sys
import subprocess
import ipaddress
from pathlib import Path
from html import escape

import pandas as pd
import requests
import streamlit as st
import plotly.graph_objects as go

import sentinelx_ui as ui
import sentinelx_admin as auth


st.set_page_config(
    page_title="SentinelX Control Center",
    layout="wide",
)

ui.design()
auth.gate()
with st.sidebar:
    st.html('<div class="sx-brand"><span class="sx-mark">S</span>'
            '<div class="sx-brand-copy"><span class="sx-brand-name">SentinelX</span>'
            '<span class="sx-brand-sub">SECURITY OPERATIONS</span></div></div>')
    st.html('<div class="sx-nav-label">Workspace</div>')
    page = st.radio("Workspace", list(ui.NAV), label_visibility="collapsed",
                    format_func=lambda name: f":material/{ui.NAV[name]}: {name}")
    viewer_user = auth.current_user()
    if viewer_user:
        st.caption(
            f"Signed in as {viewer_user['username']} · "
            f"{auth.ROLE_LABELS.get(viewer_user['role'], viewer_user['role'])}"
        )
    with st.expander("Gateway connection"):
        configured = os.getenv("SENTINELX_API_URL", "http://127.0.0.1:8001").rstrip("/")
        base = st.text_input("Gateway URL",configured).rstrip("/")
        supplied = st.text_input("API key override",type="password")
        key = supplied or (os.getenv("SENTINELX_API_KEY","") if base == configured else "")
    live = st.toggle("Live updates · 10 seconds",value=True)
    st.button("Refresh now",icon=":material/refresh:")
    if st.button("Sign out",icon=":material/logout:"):
        auth.clear_session()
        st.rerun()

ui.hero(page)
if page != "Users & Roles":
    with st.container(horizontal=True, key="filter_bar"):
        query = st.text_input("Search events",placeholder="IP, user, action, event ID",icon=":material/search:")
        period = st.selectbox("Time range",["Loaded history","Last hour","Last 24 hours","Last 7 days"])
        origin = st.selectbox("Evaluations",["All","New evaluations","Cached retries"])
        limit = st.selectbox("Event window",[100,250,500])
else:
    query, period, origin, limit = "", "Loaded history", "All", 100

def describe_error(error):
    if isinstance(error, requests.HTTPError):
        code = error.response.status_code if error.response is not None else None
        if code == 401:
            return "the gateway rejected the API key (HTTP 401)"
        if code == 403:
            return "the gateway denied access (HTTP 403)"
        if code == 429:
            return "the gateway rate limit was reached (HTTP 429)"
        return f"the gateway returned HTTP {code}" if code else "the gateway rejected the request"
    if isinstance(error, requests.Timeout):
        return "the gateway did not respond within 5 seconds"
    if isinstance(error, requests.RequestException):
        return "cannot connect to the configured gateway URL"
    if isinstance(error, ValueError):
        return "the gateway returned an invalid response"
    return "the request failed"


# يجلب بيانات العرض من بوابة SentinelX ويعرض خطأ مفهومًا لو تعذّر الطلب.
def api(path):
    try:
        response = requests.get(
            base + path,
            headers={"X-API-Key": key},
            timeout=5,
            allow_redirects=False,
        )
        response.raise_for_status()
        value = response.json()

        if not isinstance(value, dict):
            raise ValueError("Unexpected response")

        return value, None

    except (requests.RequestException, ValueError) as error:
        return {}, describe_error(error)


# يرسل أمرًا إداريًا إلى البوابة ويعيد الرد أو رسالة الخطأ.
def api_post(path, payload):
    try:
        response = requests.post(
            base + path,
            headers={"X-API-Key": key},
            json=payload,
            timeout=5,
            allow_redirects=False,
        )
        response.raise_for_status()
        value = response.json()
        if not isinstance(value, dict):
            raise ValueError("Unexpected response")
        return value, None

    except (requests.RequestException, ValueError) as error:
        return {}, describe_error(error)


# يجهّز القيم النصية للتصدير بطريقة تمنع تفسيرها كصيغ عند فتح ملف CSV.
def safe_csv(value):
    if isinstance(value, str) and value.lstrip().startswith(
        ("=", "+", "-", "@")
    ):
        return "'" + value
    return value


# يعرض أقسام التحكم ومؤشرات الشبكة والجلسات حسب الاختيار من الشريط الجانبي.
# يعرض نتائج الاختبار المحلية دون تحميل أو تشغيل نموذج الكشف الإضافي.
def show_network_model_comparison():
    report_file = Path(__file__).with_name("sentinelx_model_evaluation") / "comparison.json"
    with st.expander("Offline model comparison: XGBoost vs LightGBM"):
        if not report_file.is_file():
            st.info("Run sentinelx_compare_network_models.py to generate the report.")
            return
        try:
            report = json.loads(report_file.read_text(encoding="utf-8"))
            models = report["models"]
            records = [
                {
                    "Model": name,
                    "Recall": f"{m['recall']:.2%}",
                    "Precision": f"{m['precision']:.2%}",
                    "F1": f"{m['f1']:.2%}",
                    "False alarm rate": f"{m['false_positive_rate']:.2%}",
                    "False alarms": m["false_positive"],
                    "Missed attacks": m["false_negative"],
                }
                for name, m in models.items()
            ]
            description = (
                f"{report['dataset']}: {report['train_rows']:,} training rows; "
                f"{report['test_rows']:,} held-out rows. Identical feature groups "
                "never cross the split. These are dataset metrics, not live traffic results."
            )
        except (OSError, TypeError, ValueError, KeyError):
            st.warning("The offline model report could not be read.")
            return
        st.caption(description)
        st.dataframe(pd.DataFrame.from_records(records), width="stretch", hide_index=True)


# يعرض أثر كل خاصية للحدث المختار من سجل الشبكة فقط.
def show_soc_shap(rows, selected_ids):
    allowed_ids = set(selected_ids)
    explanations = {}
    for row in rows:
        result = row.get("shap")
        if (
            row.get("id") in allowed_ids
            and row.get("kind") == "Network"
            and isinstance(result, dict)
            and isinstance(result.get("contributions"), dict)
            and result["contributions"]
        ):
            explanations[row["id"]] = result

    if not explanations:
        ui.empty_state(
            "No stored feature attributions",
            "SHAP explanations appear for network events scored by the XGBoost model in the selected window.",
        )
        return

    st.subheader("Network decision explanation")
    st.caption("Per-event TreeSHAP attribution in log-odds for the XGBoost network classifier.")
    event_id = st.selectbox("Select scored network event", list(explanations),
                            format_func=lambda v: f"Event #{v}")
    result = explanations[event_id]
    labels = {"spkts": "Packet count", "sbytes": "Bytes sent", "rate": "Packet rate"}
    values = pd.Series(
        {labels.get(feature, feature): score for feature, score in result["contributions"].items()},
        name="SHAP contribution",
        dtype=float,
    ).sort_values()
    strongest = values.abs().idxmax()
    top_value = float(values[strongest])
    direction = "raised" if top_value > 0 else "lowered" if top_value < 0 else "did not change"
    base_value = result.get("base_value")
    probability = None
    if result.get("unit") == "log odds" and isinstance(base_value, (float, int)):
        margin = float(base_value) + float(values.sum())
        if math.isfinite(margin):
            probability = 1 / (1 + math.exp(-max(-700, min(700, margin))))

    cards = st.columns(3)
    cards[0].metric(
        ":material/radar: Attack probability",
        f"{probability:.1%}" if probability is not None else "—",
        border=True,
        help="Derived from the stored SHAP baseline and contributions. This score is specific to the prediction.",
    )
    base_display = (
        f"{float(base_value):+.2f}"
        if isinstance(base_value, (float, int)) and math.isfinite(float(base_value))
        else "—"
    )
    cards[1].metric(":material/account_tree: SHAP baseline", base_display, border=True,
                    help="Model baseline in log-odds before feature contributions.")
    cards[2].metric(":material/priority_high: Top contributor", strongest, border=True,
                    help=f"Contribution of {top_value:+.3f} log-odds for this event.")
    st.markdown(
        f'<div class="sx-explanation"><b>{escape(strongest)}</b> {direction} the model score for '
        f'event #{event_id} by <b>{top_value:+.2f}</b> log-odds.</div>',
        unsafe_allow_html=True,
    )

    colors = [ui.RED if score > 0 else ui.SKY if score < 0 else "#64748B" for score in values.values]
    fig = go.Figure(go.Bar(
        x=values.values, y=values.index, orientation="h",
        marker_color=colors, marker_line_width=0,
        text=[f"{value:+.2f}" for value in values.values],
        textposition="outside", cliponaxis=False,
        textfont=dict(color="#C4D6E6", size=11),
        hovertemplate="<b>%{y}</b><br>SHAP contribution · %{x:+.3f} log-odds<extra></extra>",
    ))
    lo = min(float(values.min()), 0.0)
    hi = max(float(values.max()), 0.0)
    pad = max(hi - lo, 0.01) * 0.24
    fig.update_layout(xaxis_title="Log-odds contribution", yaxis_title=None, bargap=.38)
    fig.update_xaxes(range=[lo - pad, hi + pad])
    fig.add_vline(x=0, line_width=1, line_color="#31495F")
    ui.render_chart("Feature contributions", fig)
    st.caption(
        "Positive bars raise suspicion; negative bars lower it. Values are log-odds, not probabilities or proof of an attack."
    )
    with st.expander("Contribution values"):
        table = values.rename("Contribution (log-odds)").rename_axis("Feature").reset_index()
        st.dataframe(
            table, hide_index=True, width="stretch",
            column_config={"Contribution (log-odds)": st.column_config.NumberColumn(format="%+.3f")},
        )
    if len(explanations) > 1:
        impacts = pd.DataFrame([e["contributions"] for e in explanations.values()]).abs().mean().sort_values()
        mean_fig = go.Figure(go.Bar(
            x=impacts.values, y=[labels.get(f, f) for f in impacts.index], orientation="h",
            marker_color=ui.SKY, marker_line_width=0,
            hovertemplate="<b>%{y}</b><br>Mean |SHAP| · %{x:.3f} log-odds<extra></extra>",
        ))
        mean_fig.update_layout(xaxis_title="Mean |SHAP| contribution")
        ui.render_chart("Mean absolute feature contribution", mean_fig)


def sessions_panel():
    payload, error = api("/sessions?limit=100")
    if error:
        st.error(f"Session inventory unavailable · {error}.")
        return
    sessions = payload.get("sessions", [])
    if not isinstance(sessions, list) or any(
        not isinstance(item, dict) for item in sessions
    ):
        st.error("Invalid session response.")
        return
    verified = sum(1 for item in sessions if item.get("mfa_verified"))
    blocked = sum(1 for item in sessions if item.get("decision") == "Blacklist")
    cards = st.columns(3)
    cards[0].metric(":material/group: Active sessions", len(sessions), border=True,
                    help="Distinct user/token sessions observed within the session TTL window.")
    cards[1].metric(":material/verified_user: MFA-verified sessions", verified, border=True,
                    help="Sessions holding a valid five-minute step-up grant.")
    cards[2].metric(":material/block: Blocked sessions", blocked, border=True,
                    help="Tracked sessions whose latest decision was Blacklist.")
    if not sessions:
        ui.empty_state(
            "No active sessions in this window",
            "Evaluate an IAM session through the gateway and it will appear here until its session TTL expires.",
        )
        return
    frame = pd.DataFrame(sessions)
    for column in ("username", "ip_address", "last_seen", "decision", "risk_score",
                   "mfa_verified", "remaining_seconds"):
        if column not in frame.columns:
            frame[column] = None
    frame = frame.rename(columns={
        "username": "Username", "ip_address": "Source IP",
        "last_seen": "Last seen (UTC)", "decision": "Last decision",
        "risk_score": "Risk score", "mfa_verified": "MFA verified",
        "remaining_seconds": "TTL seconds",
    })
    frame["MFA verified"] = frame["MFA verified"].fillna(False).astype(bool)
    frame["Risk score"] = pd.to_numeric(frame["Risk score"], errors="coerce")
    columns = ["Username", "Source IP", "Last decision", "Risk score",
               "MFA verified", "TTL seconds", "Last seen (UTC)"]
    frame = frame[[column for column in columns if column in frame.columns]]
    st.dataframe(
        frame, hide_index=True, width="stretch",
        height=min(430, max(140, 42 + 35 * len(frame))),
        column_config={
            "Risk score": st.column_config.ProgressColumn("Risk score", min_value=0, max_value=100, format="%d"),
            "MFA verified": st.column_config.CheckboxColumn("MFA verified"),
            "TTL seconds": st.column_config.NumberColumn("TTL remaining", format="%d s"),
        },
    )


def live_blacklist_panel():
    payload, error = api("/blacklist")
    if error:
        st.error(f"Blacklist unavailable · {error}.")
        return
    entries = payload.get("ips", [])
    if not isinstance(entries, list) or any(
        not isinstance(item, dict) for item in entries
    ):
        st.error("Invalid blacklist response.")
        return
    cards = st.columns(2)
    cards[0].metric(":material/block: Active IP blocks", len(entries), border=True,
                    help="IP addresses currently blocked in Redis (24-hour TTL).")
    cards[1].metric(":material/key_off: Blacklisted session tokens",
                    payload.get("blocked_tokens", 0), border=True,
                    help="Session tokens currently denied by the gateway.")
    if not entries:
        ui.empty_state(
            "No active IP blocks",
            "Blocked source addresses appear here with their remaining TTL and can be released immediately.",
        )
        return
    frame = pd.DataFrame(entries).rename(columns={
        "ip_address": "Blocked IP", "remaining_seconds": "Seconds remaining",
    })
    st.dataframe(
        frame, hide_index=True, width="stretch",
        height=min(320, max(110, 42 + 35 * len(frame))),
        column_config={
            "Seconds remaining": st.column_config.NumberColumn("TTL remaining", format="%d s"),
        },
    )
    if auth.can("blacklist:manage"):
        with st.form("unblock_ip_form"):
            cols = st.columns([3, 1])
            choice = cols[0].selectbox("IP to unblock", [item["ip_address"] for item in entries])
            submitted = cols[1].form_submit_button("Unblock IP")
        if submitted:
            result, post_error = api_post("/blacklist/remove", {"ip_address": choice})
            if post_error:
                st.error(f"Unblock request failed · {post_error}.")
            else:
                st.success(result.get("message", "Block removed"))
                st.rerun()
    else:
        st.caption("Your role has read-only access. Unblocking IPs requires analyst or administrator permissions.")


def infrastructure(health, error):
    ready, ready_error = api("/ready")
    st.subheader("Infrastructure health")
    st.caption("Observed directly from the gateway health and readiness endpoints.")
    states = {
        "FastAPI": "Reachable" if not error else "Unavailable",
        "Redis": ready.get("redis", "Readiness unavailable"),
        "AI detection engine": health.get("network_detection_mode", "Unknown"),
        "IAM gateway": health.get("identity_detection_mode", "Unknown"),
        "RabbitMQ": ("Configured · no probe" if health.get("rabbitmq_enabled") else "Disabled") if not error else "Unknown",
        "MongoDB": "Legacy service · outside unified gateway",
    }
    if ready_error:
        st.warning("Gateway readiness could not be confirmed.")
    st.dataframe(
        pd.DataFrame(states.items(), columns=["Component", "Observed state"]),
        hide_index=True, width="stretch",
        height=min(260, 42 + 35 * len(states)),
    )


def users_panel():
    st.subheader("Users & roles")
    st.caption(
        "Local console accounts are stored in SQLite on this host. "
        "Administrators manage accounts, analysts operate response controls, and viewers have read-only access."
    )
    flash = st.session_state.pop("users_flash", None)
    if flash:
        st.success(flash)
    path = auth.credential_path()
    try:
        users = auth.list_users(path)
    except (OSError, sqlite3.Error):
        st.error("Analyst storage is unavailable. Check local access and reload.")
        return
    if users:
        frame = pd.DataFrame(users).rename(columns={
            "username": "Username",
            "role": "Role",
            "created_at": "Created (UTC)",
            "locked": "Locked",
        })
        frame["Role"] = frame["Role"].map(lambda role: auth.ROLE_LABELS.get(role, role))
        st.dataframe(
            frame, hide_index=True, width="stretch",
            height=min(300, max(110, 42 + 35 * len(frame))),
            column_config={"Locked": st.column_config.CheckboxColumn()},
        )
    else:
        ui.empty_state("No console accounts", "Create an account below or through the one-time setup flow.")

    if not auth.can("users:manage"):
        st.info("Only administrators can create accounts, change roles, reset passwords, or delete accounts.")
        return

    names = [user["username"] for user in users]
    current = auth.current_user() or {}

    with st.expander("Create account"):
        with st.form("create_user_form", clear_on_submit=True):
            cols = st.columns([1.4, 1.4, 1])
            new_name = cols[0].text_input("Username", max_chars=64, key="create_username")
            new_password = cols[1].text_input("Password", type="password", max_chars=256, key="create_password")
            new_role = cols[2].selectbox(
                "Role", ["analyst", "viewer", "admin"],
                format_func=lambda role: auth.ROLE_LABELS.get(role, role),
                key="create_role",
            )
            create_submitted = st.form_submit_button("Create account")
        if create_submitted:
            try:
                auth.enroll(path, new_name, new_password, new_role)
                st.session_state["users_flash"] = f"Account {new_name.strip()} created."
                st.rerun()
            except ValueError as error:
                st.error(str(error))
            except (OSError, sqlite3.Error):
                st.error("Analyst storage is unavailable.")

    if names:
        with st.expander("Change role"):
            with st.form("change_role_form"):
                role_name = st.selectbox("Account", names, key="role_account")
                role_value = st.selectbox(
                    "New role", list(auth.ROLES),
                    format_func=lambda role: auth.ROLE_LABELS.get(role, role),
                    key="role_value",
                )
                role_submitted = st.form_submit_button("Update role")
            if role_submitted:
                try:
                    auth.set_role(path, role_name, role_value)
                    st.session_state["users_flash"] = f"Role updated for {role_name}."
                    st.rerun()
                except ValueError as error:
                    st.error(str(error))
                except (OSError, sqlite3.Error):
                    st.error("Analyst storage is unavailable.")

        with st.expander("Reset password"):
            with st.form("reset_password_form", clear_on_submit=True):
                reset_name = st.selectbox("Account", names, key="reset_account")
                reset_value = st.text_input("New password", type="password", max_chars=256, key="reset_password")
                reset_submitted = st.form_submit_button("Reset password")
            if reset_submitted:
                try:
                    auth.reset_password(path, reset_name, reset_value)
                    st.session_state["users_flash"] = f"Password reset for {reset_name}."
                    st.rerun()
                except ValueError as error:
                    st.error(str(error))
                except (OSError, sqlite3.Error):
                    st.error("Analyst storage is unavailable.")

        with st.expander("Delete account"):
            with st.form("delete_user_form"):
                delete_name = st.selectbox("Account", names, key="delete_account")
                delete_submitted = st.form_submit_button("Delete account")
            if delete_submitted:
                try:
                    if delete_name == current.get("username"):
                        raise ValueError("Sign out and use another administrator account before deleting your own account.")
                    auth.delete_user(path, delete_name)
                    st.session_state["users_flash"] = f"Account {delete_name} deleted."
                    st.rerun()
                except ValueError as error:
                    st.error(str(error))
                except (OSError, sqlite3.Error):
                    st.error("Analyst storage is unavailable.")


@st.fragment(
    run_every="10s" if live and page not in {"Settings","MFA Challenges","Threat Investigation","Users & Roles"} else None
)
def dashboard():
    auth.guard_fragment()
    if page == "Users & Roles":
        users_panel()
        return
    if not key:
        st.warning("Enter the gateway API key.")
        return

    health, health_error = api("/")
    stats_pages = {
        "Overview", "Security Operations Center", "MFA Challenges",
        "Blacklisted IPs", "Zero-Trust IAM",
    }
    stats, stats_error = api("/stats") if page in stats_pages else ({}, None)
    payload, events_error = api(f"/events?limit={limit}")

    if health_error:
        st.error(f"Gateway unreachable · {health_error}. Check that the gateway is running or update Gateway connection in the sidebar.")
    if events_error and events_error != health_error:
        st.error(f"Event history unavailable · {events_error}.")
    if stats_error:
        st.warning(f"Live counters unavailable · {stats_error}.")

    rows = payload.get("events", [])

    if not isinstance(rows, list) or any(
        not isinstance(row, dict) for row in rows
    ):
        st.error("Invalid event response received from the gateway.")
        return

    status_items = [
        ("ok" if not health_error else "bad", "Gateway", "online" if not health_error else "unreachable"),
        ("ok" if not events_error else "bad", "Event feed",
         f"{len(rows):,} loaded" if not events_error else "unavailable"),
    ]
    if page in stats_pages:
        status_items.append(("ok" if not stats_error else "warn", "Live counters",
                             "online" if not stats_error else "unavailable"))
    status_items.append(("neutral", "Refresh", "10s" if live else "manual"))
    ui.status_strip(status_items)

    table = pd.DataFrame(rows).reindex(
        columns=[
            "id",
            "event_id",
            "timestamp",
            "kind",
            "ip_address",
            "username",
            "decision",
            "status",
            "risk_score",
            "detection_mode",
            "model_observation",
            "cached",
            "spkts",
            "sbytes",
            "rate",
            "window_seconds",
            "mfa_verified",
            "step_up_reasons",
            "risk_factors",
            "explanation",
        ]
    )

    table["cached"] = table["cached"].fillna(False).astype(bool)
    table["time"] = pd.to_datetime(table.timestamp,utc=True,errors="coerce",format="mixed")
    table["risk_score"] = pd.to_numeric(table.risk_score,errors="coerce")
    table["severity"] = table.risk_score.map(ui.risk_band)
    table["classification"] = table.status.fillna(table.kind)
    table["engine"] = table.detection_mode.replace({"redis":"Redis policy","sensor":"Network sensor"})
    model = table.detection_mode.eq("model")
    table.loc[model & table.kind.eq("Network"),"engine"] = "XGBoost"
    table.loc[model & table.kind.eq("IAM"),"engine"] = "Isolation Forest"
    selected = table.copy()
    spans = {"Last hour":"1h","Last 24 hours":"1D","Last 7 days":"7D"}
    if period in spans:
        selected = selected[selected.time.ge(pd.Timestamp.now(tz="UTC")-pd.Timedelta(spans[period]))]
    forced_kind = {"Network Monitoring":"Network","Blacklisted IPs":"Network",
                   "Zero-Trust IAM":"IAM","UEBA Analytics":"IAM"}.get(page)

    if forced_kind:
        selected = selected[selected["kind"].eq(forced_kind)]

    if origin != "All":
        mask = (
            selected["cached"]
            if origin == "Cached retries"
            else ~selected["cached"]
        )
        selected = selected[mask]

    if query.strip() and not selected.empty:
        text = (
            selected[["id", "ip_address", "username", "decision", "event_id"]]
            .fillna("")
            .astype(str)
            .agg(" ".join, axis=1)
        )

        selected = selected[
            text.str.contains(
                query.strip(),
                case=False,
                regex=False,
            )
        ]

    if page in {"Threat Investigation","Security Logs"}:
        with st.expander("Filter investigation"):
            left,right = st.columns(2)
            actions = left.multiselect("Action taken",sorted(selected.decision.dropna().unique()))
            severity = right.multiselect("Severity",sorted(selected.severity.dropna().unique()))
            if actions:
                selected = selected[selected.decision.isin(actions)]
            if severity:
                selected = selected[selected.severity.isin(severity)]

    if page == "Settings":
        infrastructure(health, health_error)
        st.subheader("Gateway simulation")
        allowed = (
            health.get("firewall_enabled") is False
            and not health.get("soar_enabled", False)
            and health.get("network_detection_mode") == "model"
            and health.get("identity_detection_mode") == "model"
            and auth.can("simulation:run")
        )

        script = (
            Path(__file__).resolve().parent / "simulate_attack.py"
        )

        st.write(
            "Run the existing four-request model/Redis simulation "
            "from this dashboard."
        )

        if not auth.can("simulation:run"):
            st.caption("Your role cannot start the simulation. Analyst or administrator permissions are required.")

        if not script.is_file():
            st.warning(
                "Put simulate_attack.py beside this dashboard file."
            )

        if st.button(
            "Run simulation",
            disabled=not allowed or not script.is_file(),
        ):
            try:
                result = subprocess.run(
                    [
                        sys.executable,
                        str(script),
                        "--require-models",
                    ],
                    cwd=script.parent,
                    env={
                        **os.environ,
                        "SENTINELX_API_URL": base,
                        "SENTINELX_API_KEY": key,
                    },
                    capture_output=True,
                    text=True,
                    timeout=60,
                )

                st.session_state["simulation_result"] = (
                    base,
                    result.returncode,
                    result.stdout + result.stderr,
                )

            except subprocess.TimeoutExpired:
                st.session_state["simulation_result"] = (
                    base,
                    1,
                    "Simulation timed out; some requests may "
                    "already be recorded.",
                )

            except OSError:
                st.session_state["simulation_result"] = (
                    base,
                    1,
                    "Could not start the simulation process.",
                )

            st.rerun()

        outcome = st.session_state.get("simulation_result")

        if outcome and outcome[0] == base:
            if outcome[1] == 0:
                st.success("Simulation passed")
            else:
                st.error("Simulation did not pass")

            st.code(outcome[2])

        st.caption(
            "Simulation only runs when its button is clicked. "
            "Keep SOAR disabled for the demo."
        )

    elif page == "MFA Challenges":
        challenges = selected[selected.decision.eq("MFARequired")]
        cards = st.columns(4)
        cards[0].metric(
            ":material/passkey: Pending MFA challenges",
            stats.get("pending_mfa_challenges", "—") if not stats_error else "—",
            border=True,
            help="Temporary TOTP challenges waiting for verification (3-minute TTL).",
        )
        cards[1].metric(
            ":material/verified_user: Enrolled MFA accounts",
            stats.get("mfa_enrolled_accounts", "—") if not stats_error else "—",
            border=True,
            help="Accounts with an active TOTP secret in Redis.",
        )
        cards[2].metric(
            ":material/group: Verified sessions",
            stats.get("verified_sessions", "—") if not stats_error else "—",
            border=True,
            help="Sessions holding a valid five-minute step-up grant.",
        )
        cards[3].metric(
            ":material/manage_search: Recorded step-up decisions",
            len(challenges) if not events_error else "—",
            border=True,
            help="Step-up decisions recorded in the loaded event window.",
        )
        st.subheader("Step-up challenges in event history")
        ui.investigation(challenges)
    elif page == "Active Sessions":
        st.caption(
            "Sessions observed by the gateway within the session TTL window "
            "(default 30 minutes). Tokens are stored hashed; active grants are checked live."
        )
        sessions_panel()
    elif page == "Explainable AI (XAI)":
        st.subheader("XGBoost network detection")
        st.caption("Decision explanations for model-scored network events in the active window.")
        show_soc_shap(rows, selected.id)
        show_network_model_comparison()
    elif page == "UEBA Analytics":
        visible_ids = set(selected.id)
        iam = selected[selected["kind"].eq("IAM")].copy()
        anomaly_mask = iam["risk_factors"].fillna("").astype(str).str.contains("ueba_anomaly")
        risk_mean = iam["risk_score"].mean() if not iam.empty else float("nan")
        cards = st.columns(4)
        cards[0].metric(":material/insights: IAM evaluations", len(iam), border=True,
                        help="IAM evaluations in the active window after filters.")
        cards[1].metric(":material/warning: UEBA anomaly flags",
                        int(anomaly_mask.sum()) if not iam.empty else 0, border=True,
                        help="Events whose risk factors include the UEBA v1 anomaly flag.")
        cards[2].metric(":material/speed: Average risk score",
                        f"{risk_mean:.0f}" if pd.notna(risk_mean) else "—", border=True,
                        help="Mean recorded IAM risk score in the active window.")
        cards[3].metric(":material/gpp_maybe: Step-up or blocked",
                        int(iam["decision"].isin(["MFARequired", "Blacklist"]).sum()), border=True,
                        help="IAM events that required MFA step-up or were blocked.")
        left, right = st.columns(2)
        with left:
            ui.distribution("Authentication risk", selected.severity,
                            {"High": ui.RED, "Medium": ui.AMBER, "Low": ui.GREEN, "Unscored": ui.BLUE})
        with right:
            ui.distribution("Access decisions", selected.decision,
                            {"Blacklist": ui.RED, "MFARequired": ui.AMBER, "Allow": ui.GREEN})
        ueba_v2_panel([r for r in rows if r.get("id") in visible_ids])
    else:
        blocked = selected.decision.isin(["Blacklist","RedisBlocked"])
        flagged = blocked | selected.status.eq("Malicious") | selected.decision.eq("MFARequired")
        if page == "Overview":
            ui.section_label("Detection & enforcement")
            cards = st.columns(4)
            exact = len(table) < limit
            cards[0].metric(":material/receipt_long: Security events" if exact else ":material/receipt_long: Loaded events",
                            len(table) if not events_error else "—", border=True,
                            help="Events returned by the active gateway query.")
            cards[1].metric(":material/radar: Detected threats",stats.get("threats_detected","—") if not stats_error else "—",border=True,help="Global Redis counter")
            cards[2].metric(":material/gpp_bad: Policy blocks",stats.get("threats_blocked","—") if not stats_error else "—",border=True,help="Global Redis enforcement counter")
            cards[3].metric(":material/group: Active sessions",stats.get("active_sessions","—") if not stats_error else "—",border=True,
                            help="Sessions observed within the session TTL window (default 30 minutes).")
            ui.section_label("Identity & response")
            cards = st.columns(4)
            cards[0].metric(":material/passkey: Step-up decisions", int(selected.decision.eq("MFARequired").sum()) if not events_error else "—",
                            border=True,help="Step-up decisions in the filtered event window.")
            cards[1].metric(":material/block: Blocked IPs",stats.get("blocked_ips","—") if not stats_error else "—",border=True,
                            help="Active IP blacklist entries in Redis (24-hour TTL).")
            cards[2].metric(":material/verified_user: Pending MFA challenges",stats.get("pending_mfa_challenges","—") if not stats_error else "—",border=True,
                            help="Temporary TOTP challenges awaiting verification (3-minute TTL).")
            cards[3].metric(":material/person_off: High-risk accounts",stats.get("high_risk","—") if not stats_error else "—",border=True,
                            help="Distinct accounts with active restrictions in Redis.")
            st.markdown(
                f'<div class="sx-result-bar"><span><strong>{len(selected):,}</strong> matching events · '
                f'newest <strong>{limit}</strong> records · timestamps in UTC</span>'
                f'<span>Window · <strong>{escape(period)}</strong></span></div>',
                unsafe_allow_html=True,
            )
        if page in {"Overview","Security Operations Center","Reports"}:
            if page != "Overview":
                ui.section_label("Activity overview")
            left,right = st.columns([1.6,1])
            with left: selected = ui.timeline(selected)
            with right: ui.distribution("Recorded actions",selected.decision)
        if page in {"Security Operations Center","Threat Detection","Reports"}:
            ui.section_label("Detection signals" if page == "Threat Detection" else "Flagged activity")
            left,right = st.columns(2)
            with left: ui.distribution("Flagged event classifications",selected.loc[flagged,"classification"])
            with right:
                counts = selected.loc[flagged,"ip_address"].value_counts().head(8).sort_values()
                if not counts.empty:
                    fig = go.Figure(go.Bar(
                        x=counts.values, y=counts.index, orientation="h",
                        marker_color=ui.SKY, marker_line_width=0,
                        hovertemplate="<b>%{y}</b><br>%{x:,} flagged events<extra></extra>",
                    ))
                    fig.update_layout(xaxis_title="Flagged events")
                    ui.render_chart("Most active flagged sources", fig)
                else:
                    ui.empty_state("No flagged sources", "No malicious, blocked, or step-up events are in the active window.")
            ui.distribution("Risk severity",selected.loc[flagged,"severity"],{"High":ui.RED,"Medium":ui.AMBER,"Low":ui.GREEN,"Unscored":ui.BLUE})
        if page == "Network Monitoring":
            ui.section_label("Sensor traffic")
            selected = ui.timeline(selected,traffic=True)
            show_soc_shap(rows, selected.id)
        if page == "Zero-Trust IAM":
            st.caption("Risk policy · 0–49 allow · 50–84 step-up MFA · 85–100 block. Verified MFA can satisfy a step-up.")
            ui.section_label("Risk distribution")
            left,right = st.columns(2)
            with left: ui.distribution("Authentication risk",selected.severity,{"High":ui.RED,"Medium":ui.AMBER,"Low":ui.GREEN})
            with right: ui.distribution("Access decisions",selected.decision,{"Blacklist":ui.RED,"MFARequired":ui.AMBER,"Allow":ui.GREEN})
        if page == "Blacklisted IPs":
            st.subheader("Active Redis blocks")
            live_blacklist_panel()
            st.divider()
            selected = selected[selected.decision.eq("RedisBlocked")]
            st.subheader("Recorded block decisions")
            st.caption("IP block decisions recorded in the loaded event window.")
        if page == "Threat Detection":
            selected = selected[flagged]
        if page != "Threat Investigation" and page != "Security Logs":
            ui.section_label("Event stream")
        st.subheader("Event investigation" if page == "Threat Investigation" else "Security events")
        ui.investigation(selected)
        export = selected.drop(columns=["time"]).apply(lambda col:col.map(safe_csv))
        st.download_button("Export filtered events",export.to_csv(index=False).encode("utf-8-sig"),
                           "sentinelx_events.csv","text/csv",disabled=selected.empty)
        if page == "Reports":
            ui.section_label("Detection coverage")
            ui.distribution("Events by detection source", selected.engine)
            show_network_model_comparison()

    st.caption(
        "Last update: "
        + pd.Timestamp.now(tz="Africa/Cairo").strftime(
            "%Y-%m-%d %H:%M:%S %Z"
        )
    )


# SENTINELX_WHITELIST_UI_V1
@st.fragment
def whitelist_controls():
    auth.guard_fragment()
    if page != "Blacklisted IPs":
        return

    if not key:
        return

    can_manage_whitelist = auth.can("whitelist:manage")

    if can_manage_whitelist:
        st.subheader("Manage trusted IPs")

        st.caption(
            "Whitelisted requests are still evaluated, but are not "
            "blocked or sent to SOAR. Sensor monitoring is unaffected."
        )

        with st.form("whitelist_manage"):
            cols = st.columns([2.2, 1.1, 1])
            address = cols[0].text_input("IPv4 or IPv6 address")
            operation = cols[1].selectbox(
                "Operation",
                ["Add", "Remove", "Test model"],
            )
            submitted = cols[2].form_submit_button("Apply")

        if submitted:
            st.session_state.pop("whitelist_message", None)
            st.session_state.pop("whitelist_result", None)

            try:
                normalized = str(
                    ipaddress.ip_address(address.strip())
                )
            except ValueError:
                st.error("Enter a valid IPv4 or IPv6 address.")
                return

            try:
                target = (
                    "/whitelist/add"
                    if operation == "Add"
                    else "/whitelist/remove"
                )
                body = {"ip_address": normalized}

                if operation == "Test model":
                    health, error = api("/")

                    if (
                        error
                        or health.get("firewall_enabled") is not False
                        or health.get("soar_enabled", False)
                    ):
                        st.error(
                            "Disable SOAR/firewall before running "
                            "the model demo."
                        )
                        return

                    target = "/detect/"
                    body.update(
                        {
                            "spkts": 2,
                            "sbytes": 200,
                            "rate": 200000.0051,
                        }
                    )

                response = requests.post(
                    base + target,
                    headers={"X-API-Key": key},
                    json=body,
                    timeout=5,
                    allow_redirects=False,
                )
                response.raise_for_status()
                result = response.json()

                if not isinstance(result, dict):
                    raise ValueError("Unexpected response")

                message = result.get(
                    "message",
                    "Model evaluation completed",
                )

                if operation == "Test model":
                    st.session_state["whitelist_result"] = (
                        base,
                        result,
                    )

                st.session_state["whitelist_message"] = (
                    base,
                    message,
                )

                st.rerun()

            except ValueError:
                st.error("Gateway returned an invalid response.")

            except requests.RequestException as error:
                st.error(f"Whitelist request failed · {describe_error(error)}.")

        message = st.session_state.get("whitelist_message")
        if message and message[0] == base:
            st.success(message[1])

        result = st.session_state.get("whitelist_result")
        if result and result[0] == base:
            with st.expander("Model evaluation response"):
                st.json(result[1])
    else:
        st.subheader("Trusted IPs")
        st.caption("Your role has read-only access to the trusted IP list. Managing trusted IPs requires analyst or administrator permissions.")

    payload, error = api("/whitelist/list")

    if error:
        st.warning(f"Trusted IP list unavailable · {error}.")
        return

    entries = payload.get("whitelist", [])

    if entries:
        frame = pd.DataFrame(entries).rename(columns={
            "ip_address": "Trusted IP", "added_at": "Added (UTC)",
        })
        st.dataframe(frame, width="stretch", hide_index=True,
                     height=min(300, max(110, 42 + 35 * len(frame))))
    else:
        ui.empty_state("No trusted IPs configured",
                       "Add an IPv4 or IPv6 address above to bypass blocking for that source.")

    st.caption(
        "Test model sends demo features to the API, not attack packets. "
        "An existing Redis block is bypassed while the whitelist entry exists "
        "and may apply again after removal. No OS firewall rules are changed."
    )


# يعرض خطوات تسجيل حساب تجريبي والتحقق منه على الجهاز المحلي فقط.
def mfa_demo():
    if page != "MFA Challenges":
        return
    st.subheader("Authenticator setup")
    st.caption("Local demo · Start setup and add the demo account to your authenticator app. "
               "Request code opens a verification challenge. Enter the current six-digit code from the app.")
    try:
        url = urlsplit(base)
        allowed = (
            url.scheme == "http" and url.hostname in {"127.0.0.1", "localhost", "::1"}
            and url.username is None and url.password is None
            and url.path in {"", "/"} and not url.query and not url.fragment
            and url.port is not None
        )
        host = st.context.headers.get("Host", "").lower()
        local_ui = bool(re.fullmatch(r"(?:localhost|127[.]0[.]0[.]1|\[::1\])(?::[0-9]+)?", host))
    except ValueError:
        allowed = local_ui = False
    if not allowed or not local_ui or not key:
        st.info("Open the dashboard on localhost, then configure the local gateway and API key in the sidebar.")
        return
    if not auth.can("mfa:test"):
        st.info("Your role can review MFA activity but cannot run authenticator setup.")
        return

    if "mfa_demo_session" not in st.session_state:
        st.session_state.mfa_demo_session = {
            "username": "demo-mfa-" + secrets.token_hex(6),
            "token": secrets.token_urlsafe(32),
        }
    session = st.session_state.mfa_demo_session
    st.caption("Test account: " + session["username"])

    # يرسل طلبات التحقق للبوابة المحلية دون متابعة إعادة التوجيه، ويعرض نتيجة مفهومة.
    def post(path, payload):
        try:
            response = requests.post(
                base + path,
                headers={"X-API-Key": key},
                json=payload,
                timeout=5,
                allow_redirects=False,
            )
            if response.status_code != 200:
                hints = {
                    401: "Check the API key or enter a fresh authenticator code.",
                    409: "An enrollment may already exist. Try Request code, or wait for pending setup to expire.",
                    410: "This request expired. Request a new code challenge.",
                    429: "Too many attempts. Wait five minutes.",
                    503: "The gateway cannot reach its MFA storage.",
                }
                st.error(hints.get(response.status_code, f"Gateway returned HTTP {response.status_code}."))
                return None
            result = response.json()
            if not isinstance(result, dict):
                raise ValueError("Unexpected response")
            return result
        except (requests.RequestException, ValueError):
            st.error("Could not complete the request to the local gateway.")
            return None

    buttons = st.columns([1.15, 1.2, 1.55, 7.0])
    if buttons[0].button("Start setup"):
        data = post("/iam/mfa/enroll", session)
        if data and data.get("challenge_id") and data.get("secret"):
            st.session_state.mfa_demo_pending = (base, "enroll", data["challenge_id"], data["secret"])
    if buttons[1].button("Request code"):
        data = post("/iam/mfa/challenge", session)
        if data and data.get("challenge_id"):
            st.session_state.mfa_demo_pending = (base, "session", data["challenge_id"], None)
    if buttons[2].button("Check verification"):
        data = post("/iam/mfa/status", session)
        if data:
            stat = st.columns(3)
            stat[0].metric(":material/verified_user: Authenticator enrolled",
                           "Yes" if data.get("enrolled", False) else "No", border=True)
            stat[1].metric(":material/passkey: This session verified",
                           "Yes" if data.get("session_verified", False) else "No", border=True)
            stat[2].metric(":material/timer: Seconds remaining",
                           f"{int(data.get('remaining_seconds', 0))} s", border=True)

    pending = st.session_state.get("mfa_demo_pending")
    if pending and pending[0] == base:
        _, purpose, challenge_id, secret = pending
        secret_slot = st.empty()
        if secret:
            with secret_slot.container():
                st.write("In your authenticator, add a time-based account using the setup key below. Do not share this key.")
                st.text_input("Authenticator setup key", value=secret, type="password", disabled=True)
        else:
            st.write("Enter a fresh six-digit code from the account you added.")
        with st.form("mfa_verify_" + challenge_id, clear_on_submit=True):
            code = st.text_input("Six-digit authenticator code", type="password", max_chars=6)
            submitted = st.form_submit_button("Verify code")
        if submitted:
            if not re.fullmatch(r"[0-9]{6}", code):
                st.error("Enter six digits.")
            else:
                data = post("/iam/verify-otp/", {**session, "challenge_id": challenge_id, "code": code})
                if data and data.get("verified") is True:
                    st.session_state.pop("mfa_demo_pending", None)
                    secret_slot.empty()
                    if purpose == "enroll":
                        st.success("Authenticator enrolled. Wait for the next code, then use Request code to verify this session.")
                    else:
                        st.success("This session is verified for up to five minutes.")


def ueba_v2_panel(events):
    st.divider()
    st.subheader("UEBA v2 — Monitoring comparison")

    st.caption(
        "The existing model controls the IAM decision. "
        "UEBA v2 only records an anomaly assessment."
    )

    rows = []

    for event in events:
        if not isinstance(event, dict):
            continue

        if event.get("kind") != "IAM":
            continue

        cached = event.get("cached") is True

        if origin == "New evaluations" and cached:
            continue

        if origin == "Cached retries" and not cached:
            continue

        search_text = " ".join(
            str(event.get(name) or "")
            for name in ["ip_address", "username", "decision"]
        )

        if (
            query.strip()
            and query.strip().casefold()
            not in search_text.casefold()
        ):
            continue

        v2 = event.get("ueba_v2")

        if not isinstance(v2, dict):
            continue

        scored = (
            v2.get("status") == "scored"
            and type(v2.get("is_anomaly")) is bool
        )

        assessment = "Unavailable"

        if scored:
            assessment = (
                "Unusual activity"
                if v2["is_anomaly"]
                else "Below alert threshold"
            )

        rows.append({
            "Event ID": event.get("id"),
            "Event time UTC": event.get("timestamp"),
            "Account": event.get("username"),
            "IP": event.get("ip_address"),
            "Existing decision": event.get("decision"),
            "Existing source": event.get("detection_mode"),
            "Cached retry": cached,
            "V2 assessment": assessment,
            "Anomaly score": v2.get("anomaly_score"),
            "Threshold": v2.get("threshold"),
            "Requests / 60s": v2.get("requests_60s"),
            "IP changed": v2.get("ip_changed"),
            "V2 evaluation time": v2.get("timestamp"),
            "V2 timezone": v2.get("timezone"),
        })

    if not rows:
        ui.empty_state(
            "No matching v2 assessments",
            "No IAM events with a stored UEBA v2 assessment were found in the loaded window. "
            "Send a new IAM request after enabling v2.",
        )
        return

    comparison = pd.DataFrame(rows)

    evaluated = comparison["V2 assessment"].ne("Unavailable")
    unusual = comparison["V2 assessment"].eq("Unusual activity")

    left, middle, right = st.columns(3)

    left.metric(
        ":material/insights: V2 evaluations",
        int(evaluated.sum()),
        border=True,
        help="Evaluated IAM events in the filtered loaded results, including cached retries if selected.",
    )

    middle.metric(
        ":material/warning: V2 anomaly flags",
        int(unusual.sum()),
        border=True,
        help="Events above the monitor-only threshold. Unsupervised flags are not confirmed attacks.",
    )

    right.metric(
        ":material/help: V2 unavailable",
        int((~evaluated).sum()),
        border=True,
        help="Events where the v2 monitor could not produce a scored assessment.",
    )

    st.caption(
        "Counts cover the filtered loaded events, including cached retries if selected. "
        "They are separate from the global Redis counters."
    )

    st.dataframe(
        comparison,
        width="stretch",
        hide_index=True,
        height=min(440, max(140, 42 + 35 * len(comparison))),
        column_config={
            "Anomaly score": st.column_config.NumberColumn(format="%.4f"),
            "Threshold": st.column_config.NumberColumn(format="%.4f"),
            "Existing decision": st.column_config.TextColumn(width="small"),
            "Cached retry": st.column_config.CheckboxColumn(),
        },
    )

    export = comparison.apply(
        lambda column: column.map(safe_csv)
    )

    st.download_button(
        "Download UEBA comparison CSV",
        data=export.to_csv(index=False).encode("utf-8-sig"),
        file_name="sentinelx_ueba_comparison.csv",
        mime="text/csv",
        key="download_ueba_v2_comparison",
    )

    st.caption(
        "Anomaly scores are not attack probabilities. "
        "An unusual-activity flag does not confirm an attack. "
        "V2 uses server time and observed request history."
    )


dashboard()
mfa_demo()
whitelist_controls()
