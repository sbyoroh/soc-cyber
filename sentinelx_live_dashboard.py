# لوحة التحكم الموحدة للتنبيهات والجلسات وقائمة الثقة والتحقق الإضافي.
import os
import json
import math
import re
import secrets
from urllib.parse import urlsplit
import sys
import subprocess
import ipaddress
from pathlib import Path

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
    st.html('<div class="sx-brand"><span class="sx-mark">S</span>SentinelX</div>')
    page = st.radio("Workspace", list(ui.NAV), format_func=lambda name: f":material/{ui.NAV[name]}: {name}")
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
with st.container(horizontal=True):
    query = st.text_input("Search events",placeholder="IP, user, action or event ID",icon=":material/search:")
    period = st.selectbox("Time range",["Loaded history","Last hour","Last 24 hours","Last 7 days"])
    origin = st.selectbox("Evaluations",["All","New evaluations","Cached retries"])
    limit = st.selectbox("Event window",[100,250,500])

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
        return {}, str(error)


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
        return

    st.subheader("Network decision explanation")
    event_id = st.selectbox("SHAP event", list(explanations), format_func=lambda v: f"Event #{v}")
    result = explanations[event_id]
    labels = {"spkts": "Packet count", "sbytes": "Bytes sent", "rate": "Packet rate"}
    values = pd.Series(
        {labels.get(feature, feature): score for feature, score in result["contributions"].items()},
        name="SHAP contribution",
        dtype=float,
    ).sort_values()
    strongest = values.abs().idxmax()
    direction = "raised" if values[strongest] > 0 else "lowered" if values[strongest] < 0 else "did not change"
    st.write(f"{strongest} {direction} the model score for event #{event_id}.")
    if result.get("unit") == "log odds" and isinstance(result.get("base_value"), (float,int)):
        margin = float(result["base_value"]) + float(values.sum())
        if math.isfinite(margin):
            probability = 1 / (1 + math.exp(-max(-700,min(700,margin))))
            st.metric("XGBoost attack-class probability",f"{probability:.1%}",
                      help="Computed from the model baseline and stored SHAP values. This score is specific to the prediction.")
    st.caption(
        "Positive bars raise the model's suspicion; negative bars lower it. "
        "Values are in log-odds, not percentages or proof of an attack."
    )
    st.bar_chart(values, horizontal=True)
    st.dataframe(values.to_frame(), width="stretch")
    if len(explanations) > 1:
        impacts = pd.DataFrame([e["contributions"] for e in explanations.values()]).abs().mean().sort_values()
        ui.render_chart("Mean absolute feature contribution",go.Figure(go.Bar(
            x=impacts.values,y=[labels.get(f,f) for f in impacts.index],orientation="h",marker_color=ui.SKY)))


def infrastructure(health, error):
    ready, ready_error = api("/ready")
    st.subheader("Infrastructure health")
    states = {
        "FastAPI": "Reachable" if not error else "Unavailable",
        "Redis":ready.get("redis","Readiness unavailable"),
        "AI detection engine":health.get("network_detection_mode","Unknown"),
        "IAM gateway":health.get("identity_detection_mode","Unknown"),
        "RabbitMQ":("Configured · no probe" if health.get("rabbitmq_enabled") else "Disabled") if not error else "Unknown",
        "MongoDB":"Legacy service · outside unified gateway",
    }
    if ready_error:
        st.warning("Gateway readiness could not be confirmed.")
    st.dataframe(pd.DataFrame(states.items(),columns=["Service","Observed state"]),hide_index=True,width="stretch")


@st.fragment(
    run_every="10s" if live and page not in {"Settings","MFA Challenges","Threat Investigation"} else None
)
def dashboard():
    auth.guard_fragment()
    if not key:
        st.warning("Enter the gateway API key.")
        return

    health, health_error = api("/") if page in {"Overview","Settings"} else ({}, None)
    stats, stats_error = api("/stats") if page == "Overview" else ({}, None)
    payload, events_error = api(f"/events?limit={limit}")

    for error in [health_error, stats_error, events_error]:
        if error:
            st.error(error)

    rows = payload.get("events", [])

    if not isinstance(rows, list) or any(
        not isinstance(row, dict) for row in rows
    ):
        st.error("Invalid event response")
        return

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
            selected[["ip_address", "username", "decision", "event_id"]]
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
        )

        script = (
            Path(__file__).resolve().parent / "simulate_attack.py"
        )

        st.write(
            "Run the existing four-request model/Redis simulation "
            "from this dashboard."
        )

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
        st.metric("Recorded step-up decisions",len(challenges) if not events_error else "—",border=True)
        if not challenges.empty:
            ui.investigation(challenges)
    elif page == "Explainable AI (XAI)":
        st.markdown("### XGBoost network detection")
        visible_ids = set(selected.id)
        if not any(row.get("id") in visible_ids and row.get("shap") for row in rows):
            st.info("No stored feature contributions in the selected events. Offline evaluation is available below.")
        show_soc_shap(rows,selected.id)
        show_network_model_comparison()
    elif page == "UEBA Analytics":
        visible_ids = set(selected.id)
        ueba_v2_panel([r for r in rows if r.get("id") in visible_ids])
    else:
        st.caption(f"{len(selected):,} matching events · Latest {limit} records · UTC")
        blocked = selected.decision.isin(["Blacklist","RedisBlocked"])
        flagged = blocked | selected.status.eq("Malicious") | selected.decision.eq("MFARequired")
        if page == "Overview":
            cards = st.columns(3)
            exact = len(table) < limit
            cards[0].metric(":material/receipt_long: Security events" if exact else ":material/receipt_long: Loaded events",
                            len(table) if not events_error else "—",border=True,
                            chart_data=table.dropna(subset=["time"]).groupby(table.time.dt.floor("D")).size().tolist() or None,
                            chart_type="bar")
            cards[1].metric(":material/radar: Detected threats",stats.get("threats_detected","—"),border=True,help="Global Redis counter")
            cards[2].metric(":material/gpp_bad: Policy blocks",stats.get("threats_blocked","—"),border=True,help="Global Redis enforcement counter")
            cards = st.columns(3)
            cards[0].metric(":material/group: Active sessions","—",help="The gateway has no active session inventory.",border=True)
            cards[1].metric(":material/passkey: MFA requests",int(selected.decision.eq("MFARequired").sum()) if not events_error else "—",
                            border=True,help="Step-up decisions in the filtered event window.")
            cards[2].metric(":material/person_off: High-risk accounts",stats.get("high_risk","—"),border=True,
                            help="Distinct accounts with active restrictions in Redis. Session count is unavailable.")
        if page in {"Overview","Security Operations Center","Reports"}:
            left,right = st.columns([1.6,1])
            with left: selected = ui.timeline(selected)
            with right: ui.distribution("Recorded actions",selected.decision)
        if page in {"Security Operations Center","Threat Detection","Reports"}:
            left,right = st.columns(2)
            with left: ui.distribution("Flagged event classifications",selected.loc[flagged,"classification"])
            with right:
                counts = selected.loc[flagged,"ip_address"].value_counts().head(8).sort_values()
                if not counts.empty:
                    ui.render_chart("Most active flagged sources",go.Figure(go.Bar(x=counts.values,y=counts.index,orientation="h",marker_color=ui.SKY)))
            ui.distribution("Risk severity",selected.loc[flagged,"severity"],{"High":ui.RED,"Medium":ui.AMBER,"Low":ui.GREEN,"Unscored":ui.BLUE})
        if page == "Network Monitoring":
            selected = ui.timeline(selected,traffic=True)
            show_soc_shap(rows, selected.id)
        if page == "Zero-Trust IAM":
            st.caption("Risk policy · 0–49 allow · 50–84 step-up MFA · 85–100 block. Verified MFA can satisfy a step-up.")
            left,right = st.columns(2)
            with left: ui.distribution("Authentication risk",selected.severity,{"High":ui.RED,"Medium":ui.AMBER,"Low":ui.GREEN})
            with right: ui.distribution("Access decisions",selected.decision,{"Blacklist":ui.RED,"MFARequired":ui.AMBER,"Allow":ui.GREEN})
        if page == "Blacklisted IPs":
            selected = selected[selected.decision.eq("RedisBlocked")]
            st.caption("Recorded IP block decisions. Current expiry and live membership are unavailable.")
        if page == "Threat Detection":
            selected = selected[flagged]
        st.subheader("Event investigation" if page == "Threat Investigation" else "Security events")
        ui.investigation(selected)
        export = selected.drop(columns=["time"]).apply(lambda col:col.map(safe_csv))
        st.download_button("Export filtered events",export.to_csv(index=False).encode("utf-8-sig"),
                           "sentinelx_events.csv","text/csv",disabled=selected.empty)
        if page == "Reports":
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
    if page != "MFA Challenges":
        return

    if not key:
        return

    st.subheader("Manage trusted IPs")

    st.caption(
        "Whitelisted requests are still evaluated, but are not "
        "blocked or sent to SOAR. Sensor monitoring is unaffected."
    )

    with st.form("whitelist_manage"):
        address = st.text_input("IPv4 or IPv6 address")
        operation = st.selectbox(
            "Operation",
            ["Add", "Remove", "Test model"],
        )
        submitted = st.form_submit_button("Apply")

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
            st.error(f"Whitelist request failed: {error}")

    message = st.session_state.get("whitelist_message")
    if message and message[0] == base:
        st.success(message[1])

    result = st.session_state.get("whitelist_result")
    if result and result[0] == base:
        st.json(result[1])

    payload, error = api("/whitelist/list")

    if error:
        st.warning(error)
        return

    entries = payload.get("whitelist", [])

    if entries:
        st.dataframe(
            entries,
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("No trusted IPs configured.")

    st.caption(
        "Test model sends demo features to the API, "
        "not attack packets."
    )

    st.caption(
        "An existing Redis block is bypassed while the whitelist "
        "entry exists; it may apply again after removal. "
        "No OS firewall rules are changed."
    )


# يعرض خطوات تسجيل حساب تجريبي والتحقق منه على الجهاز المحلي فقط.
def mfa_demo():
    if page != "MFA Challenges":
        return
    st.subheader("Authenticator setup (local demo)")
    st.caption("Start setup and add the demo account to your authenticator app. Request code opens a verification challenge. Enter the current six-digit code from the app on your phone.")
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

    buttons = st.columns(3)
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
            st.write({
                "Authenticator enrolled": data.get("enrolled", False),
                "This session verified": data.get("session_verified", False),
                "Seconds remaining": data.get("remaining_seconds", 0),
            })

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
        st.info(
            "No matching IAM events with a stored v2 assessment "
            "were found in the loaded window. "
            "Send a new IAM request after enabling v2."
        )
        return

    comparison = pd.DataFrame(rows)

    evaluated = comparison["V2 assessment"].ne("Unavailable")
    unusual = comparison["V2 assessment"].eq("Unusual activity")

    left, middle, right = st.columns(3)

    left.metric(
        "V2 evaluations in loaded results",
        int(evaluated.sum()),
    )

    middle.metric(
        "V2 anomaly flags in loaded results",
        int(unusual.sum()),
    )

    right.metric(
        "V2 unavailable in loaded results",
        int((~evaluated).sum()),
    )

    st.caption(
        "These counts cover the filtered loaded events, "
        "including cached retries if selected. "
        "They are separate from the global Redis counters."
    )

    st.dataframe(
        comparison,
        width="stretch",
        hide_index=True,
        column_config={
            "Anomaly score": st.column_config.NumberColumn(
                format="%.4f"
            ),
            "Threshold": st.column_config.NumberColumn(
                format="%.4f"
            ),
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
