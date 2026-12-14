"""Presentation components for the SentinelX analyst console."""
from html import escape

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

SKY, GREEN, AMBER, RED, BLUE = "#38BDF8", "#10B981", "#F59E0B", "#EF4444", "#8998F9"
COLORS = [SKY, BLUE, GREEN, AMBER, RED]
NAV = {
    "Overview": "space_dashboard", "Security Operations Center": "shield",
    "Threat Detection": "radar", "Network Monitoring": "hub",
    "Threat Investigation": "manage_search", "Explainable AI (XAI)": "neurology",
    "Zero-Trust IAM": "verified_user", "UEBA Analytics": "insights",
    "MFA Challenges": "passkey", "Blacklisted IPs": "block",
    "Security Logs": "receipt_long", "Reports": "assessment", "Settings": "tune",
}


def design():
    st.html("""<style>
    .stApp {font-family:Inter,"Segoe UI",sans-serif}
    .stMainBlockContainer {max-width:1600px;padding:2.2rem clamp(1rem,2.6vw,3rem) 4rem}
    [data-testid="stSidebar"] {background:#0C131F;border-right:1px solid #263448}
    [data-testid="stSidebar"] [data-testid="stSidebarUserContent"] {padding-top:1rem}
    [data-testid="stSidebar"] [role="radiogroup"] {gap:2px}
    [data-testid="stSidebar"] [role="radiogroup"] label {border-radius:6px;padding:4px 8px;transition:background .15s}
    [data-testid="stSidebar"] [role="radiogroup"] label:hover {background:#162438}
    [data-testid="stSidebar"] [role="radiogroup"] label>div:first-child:not(:last-child) {width:0;min-width:0;margin:0;opacity:0}
    [data-testid="stSidebar"] [role="radiogroup"] label:focus-within {outline:1px solid #38bdf8}
    [data-testid="stSidebar"] label:has(input:checked) {background:#142C40;color:#7CD5FF}
    [data-testid="stMetric"] {background:#111827}
    [data-testid="stMetricLabel"] p {white-space:normal}
    [data-testid="stMetric"] {height:100%}
    [data-testid="stMetricValue"],code {font-family:"JetBrains Mono",Consolas,monospace}
    [data-testid="stVerticalBlockBorderWrapper"] {background:#101826}
    .sx-brand {display:flex;align-items:center;gap:.6rem;font-size:1.5rem;font-weight:650;letter-spacing:-1px}
    .st-key-analyst_login {max-width:440px;margin:clamp(2rem,8vh,7rem) auto;padding:2rem;background:#111827;border:1px solid #294052;border-radius:16px}
    .st-key-analyst_login h1 {font-size:1.9rem}
    .sx-mark {background:#38BDF8;color:#080D17;clip-path:polygon(50% 0,95% 17%,87% 70%,50% 100%,13% 70%,5% 17%);padding:2px 8px;font:bold 23px Consolas}
    .sx-hero {position:relative;overflow:hidden;border:1px solid #294052;border-radius:14px;
    background-color:#0D1927;background-image:radial-gradient(#234053 0.85px,transparent 1px);background-size:16px 16px;
    padding:24px 30px;isolation:isolate}
    .sx-hero h1 {font-size:clamp(1.65rem,3vw,3.1rem);font-weight:600;letter-spacing:-.055em;padding:.35rem 0;line-height:1.13}
    .sx-hero small,.sx-brandline {font:600 .67rem "JetBrains Mono",Consolas,monospace;letter-spacing:.13em;color:#79CFF1}
    .sx-hero p {color:#B1C5D5;margin:0}
    .sx-orb {position:absolute;right:4%;top:-39px;width:235px;height:235px;border-radius:50%;border:1px solid #3888a6;transform:rotate(-24deg);z-index:-1}
    .sx-orb i {position:absolute;inset:0;border:1px solid #27627d;border-radius:50%}
    @media(max-width:1100px){.sx-orb{opacity:.5;right:-65px}}
    @media(max-width:800px){.sx-orb{opacity:.23;right:-100px}.sx-hero{padding:18px}.stMainBlockContainer{padding-top:3rem}}
    </style>""")


def hero(page):
    rings = "".join(f'<i style="transform:scaleX({n})"></i><i style="transform:scaleY({n})"></i>' for n in (.18,.38,.59,.78,.92))
    title = "Security command center" if page == "Overview" else page
    st.html(f'<section class="sx-hero"><div aria-hidden="true" class="sx-orb">{rings}</div>'
            f'<small>SENTINELX / {escape(page.upper())}</small><h1>{escape(title)}</h1>'
            '<p>Intelligent Detection. Adaptive Defense.</p></section>')


def render_chart(title, fig, selectable=False):
    with st.container(border=True):
        st.markdown(f"#### {title}")
        fig.update_layout(height=225, margin=dict(l=8,r=10,t=10,b=8),
                          paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                          font=dict(color="#B9CCDC",family="Inter, Segoe UI, sans-serif"),
                          showlegend=True, legend=dict(orientation="h",y=-.18))
        fig.update_xaxes(gridcolor="#233043")
        fig.update_yaxes(gridcolor="#233043")
        return st.plotly_chart(fig,theme=None,width="stretch",config={"displayModeBar":False},
                               on_select="rerun" if selectable else "ignore",
                               selection_mode="points",key=f"chart_{title}")


def distribution(title, series, palette=None):
    counts = series.dropna().value_counts()
    if counts.empty:
        st.info(f"No observations for {title.lower()} in this window.")
        return
    colors = [palette.get(v, SKY) for v in counts.index] if palette else COLORS
    fig = go.Figure(go.Pie(labels=counts.index, values=counts.values, hole=.75,
                           marker=dict(colors=colors),textinfo="none",sort=False,
                           hovertemplate="%{label}<br>%{value} events · %{percent}<extra></extra>"))
    fig.add_annotation(text=f"<b>{counts.sum():,}</b>",x=.5,y=.5,font_size=26,showarrow=False)
    render_chart(title, fig)


def timeline(frame, traffic=False):
    fig = go.Figure()
    data = frame.dropna(subset=["time"])
    if traffic:
        data = data[data["detection_mode"].eq("sensor")].dropna(subset=["sbytes"])
    if data.empty:
        st.info("No sensor byte counts in this window." if traffic else "No timestamped events in this window.")
        return frame
    span = data.time.max() - data.time.min()
    frequency = "D" if span.days >= 3 else ("h" if span.total_seconds()>7200 else "min")
    for i,(kind,part) in enumerate(data.groupby("kind")):
        grouped = part.groupby(part.time.dt.floor(frequency))
        values = grouped.sbytes.sum() if traffic else grouped.size()
        fig.add_bar(x=values.index,y=values.values,name=kind,marker_color=COLORS[i%len(COLORS)],
                    customdata=[[kind, stamp.isoformat()] for stamp in values.index],
                    hovertemplate="%{x}<br>%{y:,}<extra>%{fullData.name}</extra>")
    fig.update_layout(barmode="stack",yaxis_title="Bytes" if traffic else "Events",xaxis_title="UTC")
    state = render_chart("Captured network traffic" if traffic else "Security event timeline",fig,selectable=True)
    points = [p["customdata"] for p in state.selection.points if p.get("customdata")]
    if points:
        buckets = frame.time.dt.floor(frequency)
        mask = pd.Series(False,index=frame.index)
        for kind, stamp in points:
            mask |= frame.kind.eq(kind) & buckets.eq(pd.Timestamp(stamp))
        st.caption("Showing the selected time buckets. Double-click the chart to clear.")
        return frame[mask]
    return frame


def risk_band(score):
    if pd.isna(score):
        return "Unscored"
    return "High" if score >= 85 else "Medium" if score >= 50 else "Low"


def investigation(frame):
    if frame.empty:
        st.info("No events match these filters.")
        return
    cols = st.columns([2,1,1])
    order = cols[0].selectbox("Sort events", ["Newest first","Oldest first","Highest risk"])
    size = cols[1].selectbox("Rows per page",[10,25,50])
    pages = (len(frame)+size-1)//size
    current = cols[2].selectbox("Page",range(1,pages+1))
    ordered = frame.sort_values("risk_score" if order=="Highest risk" else "time",
                                ascending=order=="Oldest first",na_position="last",kind="stable")
    batch = ordered.iloc[(current-1)*size:current*size]
    fields = {"id":"Event","timestamp":"Timestamp · UTC","ip_address":"Source IP","classification":"Classification",
              "severity":"Severity","risk_score":"Risk score","engine":"Detection source","decision":"Action"}
    st.dataframe(batch[list(fields)].rename(columns=fields),hide_index=True,width="stretch")
    with st.expander("Investigate an event"):
        eid = st.selectbox("Event record",batch.id.tolist(),format_func=lambda v:f"Event #{v}")
        event = batch[batch.id.eq(eid)].iloc[0]
        st.markdown("**Recorded decision**")
        st.text(f"{event.decision}   /   {event.engine}")
        if pd.notna(event.risk_score):
            st.progress(max(0,min(int(event.risk_score),100)),text=f"Recorded risk · {int(event.risk_score)} / 100")
        details = event.reindex(["event_id","username","status","cached","mfa_verified","step_up_reasons","model_observation","spkts","sbytes","rate","window_seconds"]).dropna()
        st.table(pd.DataFrame({"Field":details.index,"Value":[str(v) for v in details]}))
