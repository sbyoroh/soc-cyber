"""
SentinelX — SOC & Zero-Trust IAM Dashboard
Requirements:
    pip install streamlit pymongo pandas requests streamlit-autorefresh plotly
Run:
    streamlit run dashboard.py
"""

from __future__ import annotations

import ipaddress
import os
from datetime import datetime
from typing import Any

import pandas as pd
import requests
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go
from pymongo import MongoClient, DESCENDING
from streamlit_autorefresh import st_autorefresh


# ============================================================
# 1. CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="SentinelX | Cyber Command",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

MONGO_URI = os.getenv("MONGODB_URI", "mongodb://127.0.0.1:27017/")
DB_NAME = os.getenv("MONGODB_DATABASE", "soc_database")
ALERTS_COLLECTION = os.getenv("SOC_ALERTS_COLLECTION", "security_alerts")
IAM_COLLECTION = os.getenv("IAM_SESSIONS_COLLECTION", "iam_sessions")
API_BASE = os.getenv("SENTINELX_API_URL", "http://127.0.0.1:8000").rstrip("/")
REQUEST_TIMEOUT = float(os.getenv("API_TIMEOUT_SECONDS", "4"))

# ============================================================
# 2. UI STYLING (Enterprise Dark Mode)
# ============================================================

st.markdown(
    """
    <style>
    /* Main Background & Text */
    .stApp {
        background-color: #0B0F19;
        color: #F8FAFC;
    }
    
    /* Headers */
    h1, h2, h3 {
        color: #E2E8F0 !important;
        font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
    }
    h1 {
        background: linear-gradient(90deg, #38BDF8, #818CF8);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        font-weight: 800 !important;
    }

    /* Metric Cards */
    [data-testid="stMetric"] {
        background: linear-gradient(145deg, #111827 0%, #1E293B 100%);
        border: 1px solid #334155;
        border-left: 4px solid #38BDF8;
        padding: 15px 20px;
        border-radius: 8px;
        box-shadow: 0 4px 15px rgba(0, 0, 0, 0.3);
        transition: transform 0.2s ease-in-out;
    }
    [data-testid="stMetric"]:hover {
        transform: translateY(-3px);
        border-left-color: #6366F1;
    }
    [data-testid="stMetricValue"] {
        color: #38BDF8 !important;
        font-weight: 700 !important;
    }

    /* DataFrames */
    div[data-testid="stDataFrame"] {
        border-radius: 8px;
        border: 1px solid #334155;
        overflow: hidden;
    }

    /* Tabs */
    button[data-baseweb="tab"] {
        color: #94A3B8 !important;
        font-weight: 600 !important;
    }
    button[data-baseweb="tab"][aria-selected="true"] {
        color: #38BDF8 !important;
    }
    div[data-baseweb="tab-highlight"] {
        background-color: #38BDF8 !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

st.title("🛡️ SentinelX Cyber Command")
st.caption(
    "Advanced Network Threat Monitoring | Zero-Trust IAM Evaluation | XAI Forensics"
)

# ============================================================
# 3. DATABASE CONNECTION & API HELPERS
# ============================================================

@st.cache_resource(show_spinner=False)
def get_db():
    client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=2500, connectTimeoutMS=2500)
    client.admin.command("ping")
    return client[DB_NAME]

# يقرأ سجلات المجموعة المطلوبة من قاعدة البيانات لعرضها في اللوحة.
@st.cache_data(ttl=5, show_spinner=False)
def load_collection(collection_name: str, limit: int = 500) -> tuple[pd.DataFrame, str | None]:
    try:
        db = get_db()
        documents = list(db[collection_name].find({}, {"_id": 0}).sort("timestamp", DESCENDING).limit(limit))
        return pd.DataFrame(documents), None
    except Exception as exc:
        return pd.DataFrame(), f"{type(exc).__name__}: {exc}"

# يجلب بيانات اللوحة من البوابة مع معالجة فشل الاتصال.
def api_get(path: str):
    try:
        response = requests.get(f"{API_BASE}{path}", timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        payload = response.json() if "application/json" in response.headers.get("Content-Type", "") else response.text
        return payload if isinstance(payload, dict) else {"data": payload}, None
    except requests.RequestException as exc:
        return None, str(exc)

# يرسل طلب تعديل إلى البوابة ويعيد نتيجة الطلب للواجهة.
def api_post(path: str, payload: dict[str, Any]):
    try:
        response = requests.post(f"{API_BASE}{path}", json=payload, timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        result = response.json() if "application/json" in response.headers.get("Content-Type", "") else response.text
        return result if isinstance(result, dict) else {"data": result}, None
    except requests.RequestException as exc:
        return None, str(exc)

# يختار أول اسم عمود موجود حتى تعمل اللوحة مع الصيغ المختلفة للسجلات.
def first_existing(dataframe: pd.DataFrame, candidates: list[str]) -> str | None:
    for column in candidates:
        if column in dataframe.columns:
            return column
    return None

# يحوّل قيم الوقت إلى صيغة قابلة للفرز والرسم.
def normalize_time(dataframe: pd.DataFrame) -> pd.DataFrame:
    if dataframe.empty:
        return dataframe
    time_column = first_existing(dataframe, ["timestamp", "created_at", "event_time", "time"])
    if time_column:
        dataframe = dataframe.copy()
        dataframe["_event_time"] = pd.to_datetime(dataframe[time_column], errors="coerce", utc=True)
    return dataframe

# يعد السجلات ذات القيمة المطلوبة حتى لو كان العمود مفقودًا.
def matching_count(dataframe: pd.DataFrame, column: str | None, pattern: str) -> int:
    if not column or dataframe.empty:
        return 0
    return int(dataframe[column].astype(str).str.contains(pattern, case=False, na=False, regex=True).sum())

# Helper to style Plotly figures consistently
def style_plotly_dark(fig):
    fig.update_layout(
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        font=dict(color='#E2E8F0'),
        margin=dict(t=40, b=20, l=20, r=20),
        xaxis=dict(gridcolor='#1E293B', zerolinecolor='#334155'),
        yaxis=dict(gridcolor='#1E293B', zerolinecolor='#334155')
    )
    return fig

# ============================================================
# 4. SIDEBAR
# ============================================================

with st.sidebar:
    st.header("⚙️ Control Panel")
    auto_refresh = st.toggle("Live Auto-Refresh (10s)", value=True)
    max_rows = st.selectbox("Max records loaded", [100, 250, 500, 1000], index=1)
    
    st.divider()
    st.subheader("Whitelist Manager")
    ip_input = st.text_input("IPv4/IPv6 Address", placeholder="192.168.1.50")
    if st.button("➕ Authorize IP", use_container_width=True):
        try:
            normalized_ip = str(ipaddress.ip_address(ip_input.strip()))
            result, error = api_post("/whitelist/add", {"ip_address": normalized_ip})
            if error:
                st.error(f"Failed: {error}")
            else:
                st.success(result.get("message", "IP Authorized."))
                st.cache_data.clear()
        except ValueError:
            st.error("Invalid IP address format.")
            
    if st.button("🔄 Force Sync Data", use_container_width=True):
        st.cache_data.clear()
        st.rerun()

# ============================================================
# 5. LOAD DATA
# ============================================================

alerts_df, alerts_error = load_collection(ALERTS_COLLECTION, max_rows)
iam_df, iam_error = load_collection(IAM_COLLECTION, max_rows)

# يحوّل سجلات الشبكة والهوية إلى جداول لاستخدامها في المؤشرات والرسوم.
alerts_df = normalize_time(alerts_df)
iam_df = normalize_time(iam_df)

health_payload, api_error = api_get("/")
whitelist_payload, whitelist_error = api_get("/whitelist/list")

ip_col = first_existing(alerts_df, ["ip_address", "srcip", "source_ip", "src_ip"])
threat_col = first_existing(alerts_df, ["threat_type", "attack_cat", "classification", "status"])
action_col = first_existing(alerts_df, ["action_taken", "action", "response_action"])

recent_df = alerts_df.copy()
if not alerts_df.empty and "_event_time" in alerts_df.columns:
    cutoff = pd.Timestamp.now(tz="UTC") - pd.Timedelta(hours=24)
    recent_df = alerts_df[alerts_df["_event_time"] >= cutoff]

# ============================================================
# 6. TABS & NAVIGATION
# ============================================================

overview_tab, incidents_tab, iam_tab, xai_tab, system_tab = st.tabs([
    "📊 SOC Overview", "🚨 Incident Explorer", "🔐 Zero-Trust IAM", "🧠 XAI Forensics", "⚙️ System Health"
])

# ------------------------------------------------------------
# 7. SOC OVERVIEW (Graphical UI)
# ------------------------------------------------------------
with overview_tab:
    if alerts_error:
        st.error(f"Database Error: {alerts_error}")

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Intercepts", f"{len(alerts_df):,}")
    m2.metric("Active Threats (24h)", f"{len(recent_df):,}")
    m3.metric("Hostile Nodes (IPs)", f"{alerts_df[ip_col].nunique() if ip_col and not alerts_df.empty else 0:,}")
    m4.metric("IPS Mitigations", f"{matching_count(alerts_df, action_col, r'block|deny|quarantine'):,}")

    st.markdown("<br>", unsafe_allow_html=True)
    col_table, col_charts = st.columns([1.5, 1])

    with col_table:
        st.subheader("🔴 Live Threat Stream")
        if alerts_df.empty:
            st.info("No alert records detected. Telemetry is clean.")
        else:
            vis_cols = [c for c in ["timestamp", ip_col, threat_col, action_col, "top_reason"] if c in alerts_df.columns]
            st.dataframe(alerts_df[vis_cols].head(15), use_container_width=True, hide_index=True, height=450)

    with col_charts:
        if threat_col and not alerts_df.empty:
            counts = alerts_df[threat_col].fillna("Unknown").value_counts().reset_index()
            counts.columns = ['Threat', 'Count']
            fig_donut = px.pie(counts, names='Threat', values='Count', hole=0.6, title="Threat Classification")
            fig_donut.update_traces(marker=dict(colors=px.colors.sequential.Agsunset))
            st.plotly_chart(style_plotly_dark(fig_donut), use_container_width=True)
        else:
            st.info("Awaiting threat classification data.")

# ------------------------------------------------------------
# 8. INCIDENT EXPLORER
# ------------------------------------------------------------
with incidents_tab:
    st.subheader("Incident Search & Export")
    if alerts_df.empty:
        st.info("No incidents available.")
    else:
        f1, f2, f3 = st.columns(3)
        ip_query = f1.text_input("IP Filter (e.g., 192.168)", "")
        t_opts = sorted(alerts_df[threat_col].dropna().astype(str).unique()) if threat_col else []
        sel_threats = f2.multiselect("Threat Type", t_opts)
        a_opts = sorted(alerts_df[action_col].dropna().astype(str).unique()) if action_col else []
        sel_actions = f3.multiselect("Response Action", a_opts)

        f_df = alerts_df.copy()
        if ip_query and ip_col:
            f_df = f_df[f_df[ip_col].astype(str).str.contains(ip_query, case=False, na=False)]
        if sel_threats and threat_col:
            f_df = f_df[f_df[threat_col].astype(str).isin(sel_threats)]
        if sel_actions and action_col:
            f_df = f_df[f_df[action_col].astype(str).isin(sel_actions)]

        st.caption(f"Matches found: **{len(f_df):,}**")
        st.dataframe(f_df, use_container_width=True, hide_index=True, height=350)
        
        st.download_button("⬇️ Download CSV", data=f_df.to_csv(index=False).encode("utf-8-sig"), file_name="incidents.csv", mime="text/csv")

# ------------------------------------------------------------
# 9. ZERO-TRUST IAM / UEBA (Graphical UI)
# ------------------------------------------------------------
with iam_tab:
    st.subheader("Identity & Behavioral Analytics (UEBA)")
    if iam_df.empty:
        st.info(f"No session records in '{IAM_COLLECTION}'. Awaiting IAM telemetry.")
    else:
        score_col = first_existing(iam_df, ["risk_score", "risk", "anomaly_score"])
        dec_col = first_existing(iam_df, ["decision", "action_taken", "status"])
        usr_col = first_existing(iam_df, ["username", "user_id", "subject"])

        m1, m2, m3 = st.columns(3)
        m1.metric("Total IAM Evaluations", f"{len(iam_df):,}")
        m2.metric("MFA Step-Up Challenges", f"{matching_count(iam_df, dec_col, r'mfa|step|challenge'):,}")
        m3.metric("Blacklisted Tokens", f"{matching_count(iam_df, dec_col, r'block|blacklist|critical'):,}")

        c1, c2 = st.columns([1, 1.2])
        with c1:
            if score_col:
                iam_df[score_col] = pd.to_numeric(iam_df[score_col], errors="coerce")
                fig_hist = px.histogram(iam_df, x=score_col, nbins=20, title="Risk Score Distribution", color_discrete_sequence=['#38BDF8'])
                st.plotly_chart(style_plotly_dark(fig_hist), use_container_width=True)
                
        with c2:
            if dec_col:
                d_counts = iam_df[dec_col].fillna("Unknown").value_counts().reset_index()
                d_counts.columns = ['Decision', 'Count']
                color_map = {"Allow": "#10B981", "Step-Up MFA": "#F59E0B", "Blacklist": "#F43F5E"}
                fig_dec = px.pie(d_counts, names='Decision', values='Count', title="Session Resolution", color='Decision', color_discrete_map=color_map)
                st.plotly_chart(style_plotly_dark(fig_dec), use_container_width=True)

        st.subheader("Session Log")
        iam_vis = [c for c in ["timestamp", usr_col, "ip_address", score_col, dec_col, "reasons", "reason"] if c in iam_df.columns]
        st.dataframe(iam_df[iam_vis], use_container_width=True, hide_index=True)

# ------------------------------------------------------------
# 10. AI EXPLANATIONS (SHAP Graphics)
# ------------------------------------------------------------
with xai_tab:
    st.subheader("XAI Forensics & SHAP Inspection")
    if alerts_df.empty:
        st.info("No events available for XAI inspection.")
    else:
        exp_col = first_existing(alerts_df, ["explanation", "shap_values", "feature_importance"])
        if not exp_col:
            st.info("No SHAP explanations found in the database records.")
        else:
            explained_df = alerts_df.dropna(subset=[exp_col])
            if explained_df.empty:
                st.info("Explanation fields are empty in current records.")
            else:
                # يجهّز وصفًا مقروءًا للحدث من الحقول المتاحة في سجل الجلسة.
                def format_evt(idx):
                    row = explained_df.iloc[idx]
                    return f"{row.get('timestamp', '')} | IP: {row.get(ip_col, 'Unknown')} | {row.get(threat_col, 'Alert')}"
                
                sel_idx = st.selectbox("Select Intercepted Event", range(len(explained_df)), format_func=format_evt)
                row = explained_df.iloc[sel_idx]
                exp_data = row[exp_col]

                col_shap, col_raw = st.columns([1.5, 1])
                
                with col_shap:
                    st.markdown("### Feature Attribution (Impact on AI Decision)")
                    if isinstance(exp_data, dict) and exp_data:
                        # Extract features and their numerical SHAP values
                        features = list(exp_data.keys())
                        try:
                            values = [float(v) for v in exp_data.values()]
                            colors = ['#F43F5E' if v > 0 else '#38BDF8' for v in values]
                            
                            fig_bar = go.Figure(go.Bar(
                                x=values, y=features, orientation='h', 
                                marker_color=colors, text=[f"{v:+.3f}" for v in values], textposition="auto"
                            ))
                            fig_bar.update_layout(xaxis_title="SHAP Value (Red = Malicious, Blue = Safe)")
                            st.plotly_chart(style_plotly_dark(fig_bar), use_container_width=True)
                        except Exception:
                            st.error("Stored explanation format is not numeric (cannot render chart).")
                    else:
                        st.info("Explanation data is not in dictionary format for visualization.")

                with col_raw:
                    st.markdown("### Threat Context")
                    st.json({k: v for k, v in row.to_dict().items() if k not in [exp_col, "_id", "_event_time"]})

# ------------------------------------------------------------
# 11. SYSTEM HEALTH
# ------------------------------------------------------------
with system_tab:
    st.subheader("Diagnostics")
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Database Links**")
        st.success(f"SOC Alerts Collection: {ALERTS_COLLECTION} OK") if not alerts_error else st.error(f"Alerts Error: {alerts_error}")
        st.success(f"IAM Sessions Collection: {IAM_COLLECTION} OK") if not iam_error else st.warning(f"IAM Error: {iam_error}")
    with c2:
        st.markdown("**API Status**")
        st.success("API Gateway Online") if not api_error else st.warning(f"API Offline: {api_error}")
        if whitelist_payload:
            with st.expander("Active Whitelist"):
                st.json(whitelist_payload)

# ------------------------------------------------------------
# 12. AUTO REFRESH
# ------------------------------------------------------------
if auto_refresh:
    st_autorefresh(interval=10_000, limit=None, key="soc_refresh")
    st.caption(f"Sync active. Last ping: {datetime.now().strftime('%H:%M:%S')}")