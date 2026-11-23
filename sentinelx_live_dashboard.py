import os
from datetime import datetime, timezone

import pandas as pd
import requests
import streamlit as st

st.set_page_config(page_title="SentinelX Live", layout="wide")
st.title("SentinelX - Live Redis Dashboard")
base = os.getenv("SENTINELX_API_URL", "http://127.0.0.1:8001").rstrip("/")
key = os.getenv("SENTINELX_API_KEY", "")

with st.sidebar:
    st.header("Event filters")
    query = st.text_input("Search IP, username or decision")
    kind = st.selectbox("Event type", ["All", "IAM", "Network"])
    origin = st.selectbox("Evaluation", ["All", "New evaluations", "Cached retries"])
    limit = st.selectbox("Latest records to load", [100, 250, 500])
    live = st.toggle("Update every 2 seconds", value=True)
    st.button("Refresh now")


def filter_events(events, query, kind, origin):
    table = pd.DataFrame(events)
    if table.empty:
        return table
    if kind != "All":
        table = table[table["kind"] == kind]
    if origin != "All":
        cached = table["cached"].fillna(False).astype(bool)
        table = table[cached if origin == "Cached retries" else ~cached]
    if table.empty:
        return table
    if query.strip():
        text = table.reindex(columns=["ip_address", "username", "decision"]).fillna("").astype(str).agg(" ".join, axis=1)
        table = table[text.str.contains(query.strip(), case=False, regex=False)]
    return table


def csv_safe(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


@st.fragment(run_every="2s" if live else None)
def dashboard():
    if not key:
        st.error("SENTINELX_API_KEY is missing.")
        return
    try:
        headers = {"X-API-Key": key}
        response = requests.get(base + "/stats", headers=headers, timeout=5)
        response.raise_for_status()
        stats = response.json()
        names = ["threats_detected", "threats_blocked", "high_risk"]
        if not isinstance(stats, dict):
            raise ValueError("Invalid statistics")
        values = [stats[name] for name in names]
        if any(type(value) is not int or value < 0 for value in values):
            raise ValueError("Invalid counters")
        response = requests.get(base + f"/events?limit={limit}", headers=headers, timeout=5)
        response.raise_for_status()
        events = response.json()["events"]
        if not isinstance(events, list) or any(not isinstance(row, dict) for row in events):
            raise ValueError("Invalid events")
        table = filter_events(events, query, kind, origin)
    except (requests.RequestException, ValueError, KeyError, TypeError) as error:
        st.error(f"Could not load gateway data: {error}")
        return

    st.success("Connected - live Redis counters and event history")
    labels = ["Detected attacks", "Redis policy blocks", "High-risk accounts"]
    for column, label, value in zip(st.columns(3), labels, values):
        column.metric(label, value)
    st.caption("Redis policy blocks do not confirm OS firewall enforcement.")
    st.subheader("Event history")
    st.caption(f"Showing {len(table)} matches from {len(events)} loaded events (latest {limit}). Timestamps are UTC.")
    st.caption("Filters affect this table and CSV export; the counters above remain global.")
    if table.empty:
        st.info("No events match the selected filters.")
    else:
        st.dataframe(table, use_container_width=True, hide_index=True)
    export = table.apply(lambda column: column.map(csv_safe))
    st.download_button("Download filtered CSV", data=export.to_csv(index=False).encode("utf-8-sig"), file_name="sentinelx_events.csv", mime="text/csv", disabled=table.empty)
    st.caption("Last successful update: " + datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))


dashboard()
