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
    "Zero-Trust IAM": "verified_user", "Active Sessions": "group",
    "UEBA Analytics": "insights", "MFA Challenges": "passkey",
    "Blacklisted IPs": "block", "Security Logs": "receipt_long",
    "Reports": "assessment", "Users & Roles": "manage_accounts",
    "Settings": "tune",
}


def design():
    st.html("""<style>
    :root {
      --sx-bg:#080D17; --sx-sidebar:#0B121E; --sx-surface:#0E1826; --sx-surface-2:#0B1420;
      --sx-border:#1E2E41; --sx-border-strong:#2A4057; --sx-text:#E7F0FA;
      --sx-muted:#8DA2B8; --sx-subtle:#71879C; --sx-sky:#38BDF8; --sx-green:#10B981;
      --sx-amber:#F59E0B; --sx-red:#EF4444; --sx-blue:#8998F9;
      --sx-mono:"JetBrains Mono",Consolas,"SFMono-Regular",monospace;
      --sx-sans:Inter,"Segoe UI",system-ui,-apple-system,sans-serif;
    }
    html, body, .stApp {font-family:var(--sx-sans)}
    .stApp {background:var(--sx-bg);color:var(--sx-text)}
    header[data-testid="stHeader"] {background:transparent;height:2.1rem}
    .stMainBlockContainer {max-width:1560px;padding:1.05rem clamp(1rem,2.2vw,2.4rem) 3rem}
    [data-testid="stSidebar"] {background:var(--sx-sidebar);border-right:1px solid #1A293B}
    [data-testid="stSidebar"] [data-testid="stSidebarUserContent"] {padding:.85rem .8rem 1.5rem}
    [data-testid="stSidebar"] [data-testid="stVerticalBlock"] {gap:.5rem}
    [data-testid="stSidebar"] [data-testid="stWidgetLabel"] p {font-size:.68rem;font-weight:550;color:#7C93A9}

    /* Sidebar brand and navigation */
    .sx-brand {display:flex;align-items:center;gap:.62rem;padding:.2rem .25rem .85rem;border-bottom:1px solid #1A293B;margin-bottom:.15rem}
    .sx-brand-copy {display:flex;flex-direction:column;line-height:1.1;min-width:0}
    .sx-brand-name {font-size:1.06rem;font-weight:680;letter-spacing:-.025em;color:#EFF6FD}
    .sx-brand-sub {font:600 .53rem var(--sx-mono);letter-spacing:.15em;color:#6C859C;margin-top:3px}
    .sx-mark {display:grid;place-items:center;width:29px;height:29px;flex:0 0 29px;background:var(--sx-sky);
      color:#071019;clip-path:polygon(50% 0,95% 17%,87% 70%,50% 100%,13% 70%,5% 17%);font:700 14px var(--sx-mono);padding:0}
    .sx-nav-label {font:600 .58rem var(--sx-mono);letter-spacing:.14em;color:#5F778D;text-transform:uppercase;padding:.35rem .3rem .05rem}
    [data-testid="stSidebar"] [role="radiogroup"] {gap:1px}
    [data-testid="stSidebar"] [role="radiogroup"] label {display:flex;align-items:center;gap:.5rem;margin:0;padding:6px 9px;
      min-height:31px;border-radius:6px;color:#94A9BE;font-size:.8rem;font-weight:500;cursor:pointer;
      transition:background .12s ease,color .12s ease}
    [data-testid="stSidebar"] [role="radiogroup"] label>div:first-child:not(:last-child) {width:0;min-width:0;margin:0;opacity:0}
    [data-testid="stSidebar"] [role="radiogroup"] label p {font-size:.8rem;font-weight:500;line-height:1.25}
    [data-testid="stSidebar"] [role="radiogroup"] label:hover {background:#121F30;color:#D9E9F7}
    [data-testid="stSidebar"] [role="radiogroup"] label:focus-within {outline:1px solid #38bdf8;outline-offset:-1px}
    [data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) {background:#122A3C;color:#E0F4FF;box-shadow:inset 2px 0 0 var(--sx-sky)}
    [data-testid="stSidebar"] [role="radiogroup"] [data-testid="stIconMaterial"] {font-size:17px;color:#7D95AB}
    [data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) [data-testid="stIconMaterial"] {color:var(--sx-sky)}
    [data-testid="stSidebar"] [data-testid="stExpander"] {background:#0D1624;border:1px solid #1C2B3E;border-radius:7px}
    [data-testid="stSidebar"] [data-testid="stExpander"] summary {font-size:.74rem;font-weight:550;color:#AFC2D5;padding:.35rem .55rem}
    [data-testid="stSidebar"] [data-testid="stExpander"] [data-testid="stExpanderDetails"] {padding:.15rem .55rem .45rem}
    [data-testid="stSidebar"] [data-testid="stToggle"] label p {font-size:.74rem;color:#A5B9CC}

    /* Page header */
    .sx-hero {position:relative;overflow:hidden;border:1px solid #213247;border-radius:9px;
      background-color:#0C1624;background-image:radial-gradient(rgba(49,83,108,.32) .7px,transparent .8px);background-size:15px 15px;
      padding:13px 18px;margin-bottom:2px;isolation:isolate;display:flex;align-items:center;justify-content:space-between;gap:18px;min-height:78px}
    .sx-hero-copy {min-width:0}
    .sx-hero small {display:block;font:600 .59rem var(--sx-mono);line-height:1.35;letter-spacing:.14em;color:#6EB8D8}
    .sx-hero h1 {font-size:clamp(1.25rem,1.8vw,1.5rem);font-weight:620;letter-spacing:-.025em;margin:.14rem 0 .1rem;line-height:1.15;color:#EEF6FD;padding:0}
    .sx-hero p {font-size:.75rem;line-height:1.4;color:#8FA7BC;margin:0}
    .sx-hero-meta {display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end;position:relative;z-index:1}
    .sx-tag {font:600 .56rem var(--sx-mono);letter-spacing:.08em;color:#8FA8BE;border:1px solid #243A50;background:#0E1928;padding:4px 7px;border-radius:4px;white-space:nowrap}
    .sx-tag strong {color:#BFE9FA;font-weight:600}
    .sx-orb {position:absolute;right:9%;top:-68px;width:185px;height:185px;border-radius:50%;border:1px solid #2D5E78;transform:rotate(-24deg);z-index:-1;opacity:.55}
    .sx-orb i {position:absolute;inset:0;border:1px solid #214A61;border-radius:50%}
    @media(max-width:1050px){.sx-orb{opacity:.35;right:-45px}}
    @media(max-width:760px){.sx-hero{padding:14px 16px;align-items:flex-start;flex-direction:column;gap:10px}.sx-hero-meta{justify-content:flex-start}.sx-orb{opacity:.2;right:-95px}}

    /* Status strip and section labels */
    .sx-statusbar {display:flex;flex-wrap:wrap;gap:6px 18px;align-items:center;padding:5px 2px 8px;font-size:.69rem;color:#8196AB}
    .sx-status-item {display:inline-flex;align-items:center;gap:6px;white-space:nowrap}
    .sx-status-item strong {font-weight:600;color:#BFD1E2}
    .sx-dot {display:inline-block;width:6px;height:6px;border-radius:50%;background:#10B981}
    .sx-dot.warn {background:#F59E0B}.sx-dot.bad {background:#EF4444}.sx-dot.neutral {background:#60788F}
    .sx-section {display:flex;align-items:center;gap:9px;margin:10px 0 7px;font:600 .6rem var(--sx-mono);letter-spacing:.13em;color:#748BA1;text-transform:uppercase}
    .sx-section:after {content:"";height:1px;flex:1;background:#1A293B}

    /* Metric cards */
    [data-testid="stMetric"] {background:var(--sx-surface);border:1px solid var(--sx-border);border-radius:7px;padding:11px 13px 10px;height:100%;box-shadow:none}
    [data-testid="stMetric"]:hover {border-color:var(--sx-border-strong)}
    [data-testid="stMetricLabel"] p {font-size:.69rem!important;font-weight:550;line-height:1.35;white-space:normal;color:#8FA4B9}
    [data-testid="stMetricLabel"] [data-testid="stIconMaterial"] {font-size:15px;color:#78B6D6;vertical-align:-2px}
    [data-testid="stMetricValue"] {font-family:var(--sx-mono);font-size:1.38rem;font-weight:600;color:#ECF4FC;line-height:1.22;margin-top:2px;overflow-wrap:anywhere}
    [data-testid="stMetricValue"] > div {font-size:inherit;font-weight:inherit}
    [data-testid="stMetric"] [data-testid="stTooltipIcon"] {opacity:.5}

    /* Panels, forms and expanders */
    [data-testid="stVerticalBlockBorderWrapper"] {background:var(--sx-surface);border-color:var(--sx-border);border-radius:8px;box-shadow:none}
    [data-testid="stVerticalBlockBorderWrapper"] [data-testid="stVerticalBlock"] {gap:.45rem}
    .sx-panel-head {display:flex;align-items:center;justify-content:space-between;gap:10px;padding:0 1px}
    .sx-panel-title {font-size:.83rem;font-weight:600;color:#DCE9F6;letter-spacing:-.005em}
    [data-testid="stForm"] {border:1px solid var(--sx-border);border-radius:8px;background:#0D1624;padding:12px 14px}
    [data-testid="stExpander"] {border:1px solid #1D2E41;border-radius:7px;background:#0D1624;box-shadow:none}
    [data-testid="stExpander"] summary {font-size:.77rem;font-weight:550;color:#B5C8DA;padding:.4rem .7rem}
    [data-testid="stExpander"] summary:hover {color:#E4F1FC}
    [data-testid="stExpander"] [data-testid="stExpanderDetails"] {padding:.3rem .7rem .55rem}

    /* Inputs and controls */
    [data-testid="stWidgetLabel"] p {font-size:.72rem;font-weight:550;color:#8EA3B8}
    .st-key-filter_bar {background:#0D1624;border:1px solid var(--sx-border);border-radius:8px;padding:10px 12px 8px!important;gap:.6rem}
    .st-key-filter_bar [data-testid="stWidgetLabel"] p {font-size:.61rem;font-weight:600;letter-spacing:.07em;text-transform:uppercase;color:#748BA1}
    .st-key-filter_bar [data-testid="stTextInput"], .st-key-filter_bar [data-testid="stSelectbox"] {min-width:150px}
    [data-baseweb="input"], [data-baseweb="base-input"] {background:var(--sx-surface-2)!important;color:#E6F0FA}
    [data-baseweb="input"] {border:1px solid #22344A;border-radius:6px;min-height:35px}
    [data-baseweb="input"]:focus-within {border-color:#38BDF8}
    [data-baseweb="input"] input {font-size:.78rem;color:#E6F0FA}
    [data-baseweb="input"] input::placeholder {color:#5D7388}
    div[data-baseweb="select"] > div {background:var(--sx-surface-2)!important;border-color:#22344A!important;border-radius:6px;min-height:35px;font-size:.78rem;color:#DFEBF6}
    div[data-baseweb="select"] svg {fill:#8096AB}
    [data-baseweb="popover"] [role="listbox"] {background:#0E1826;border:1px solid #243A50}
    [data-baseweb="popover"] [role="option"] {font-size:.78rem}

    /* Buttons */
    .stButton > button, .stDownloadButton > button, [data-testid="stFormSubmitButton"] > button {
      border-radius:6px;border:1px solid #293C51;background:#111D2E;color:#D9E7F5;font-size:.77rem;font-weight:550;
      min-height:33px;padding:.28rem .78rem;box-shadow:none;transition:background .12s,border-color .12s,color .12s}
    .stButton > button:hover, .stDownloadButton > button:hover, [data-testid="stFormSubmitButton"] > button:hover {
      border-color:#3D5873;background:#152538;color:#F1F8FE}
    .stButton > button:focus-visible, .stDownloadButton > button:focus-visible, [data-testid="stFormSubmitButton"] > button:focus-visible {
      outline:2px solid #38BDF8;outline-offset:1px}
    .stButton > button[kind="primary"], .stButton > button[data-testid="stBaseButton-primary"],
    [data-testid="stFormSubmitButton"] > button[kind="primary"], [data-testid="stFormSubmitButton"] > button[data-testid="stBaseButton-primary"],
    [data-testid="stFormSubmitButton"] > button[kind="primaryFormSubmit"], [data-testid="stFormSubmitButton"] > button[data-testid="stBaseButton-primaryFormSubmit"] {
      background:var(--sx-sky);border-color:var(--sx-sky);color:#06101B;font-weight:650}
    .stButton > button[kind="primary"]:hover, [data-testid="stFormSubmitButton"] > button[kind="primary"]:hover,
    [data-testid="stFormSubmitButton"] > button[kind="primaryFormSubmit"]:hover {
      background:#63CCFA;border-color:#63CCFA;color:#06101B}
    .stButton > button:disabled, [data-testid="stFormSubmitButton"] > button:disabled {opacity:.42}
    .stButton > button [data-testid="stIconMaterial"] {font-size:16px}
    [data-testid="stSidebar"] .stButton > button {width:100%;justify-content:flex-start}

    /* Tables and dataframes */
    [data-testid="stDataFrame"] {border:1px solid #1D2D40;border-radius:7px;overflow:hidden;background:#0C1522}
    [data-testid="stTable"] table {font-size:.75rem;width:100%;border-collapse:collapse}
    [data-testid="stTable"] thead th {background:#0C1522;color:#8BA1B7;font-size:.64rem;font-weight:600;letter-spacing:.05em;text-transform:uppercase;border-bottom:1px solid #22354A;padding:7px 9px}
    [data-testid="stTable"] tbody td {background:#0E1826;color:#C7D7E6;border-bottom:1px solid #182738;padding:7px 9px;font-size:.75rem}
    [data-testid="stTable"] tbody tr:last-child td {border-bottom:none}

    /* Text, links and alerts */
    [data-testid="stMain"] h2 {font-size:1.12rem!important;font-weight:620!important;letter-spacing:-.015em;color:#E8F1FA;padding-top:.15rem!important}
    [data-testid="stMain"] h3 {font-size:1.02rem!important;font-weight:600!important;letter-spacing:-.01em;line-height:1.3;color:#DFEBF6;padding-top:0!important}
    [data-testid="stCaptionContainer"] p, .stCaption {font-size:.71rem!important;color:#7D92A7!important;line-height:1.45}
    [data-testid="stMarkdownContainer"] p {font-size:.79rem;line-height:1.5}
    [data-testid="stAlert"] {border-radius:6px;font-size:.77rem}
    [data-testid="stAlert"] p {font-size:.77rem;line-height:1.45}
    [data-testid="stProgress"] > div > div > div {background:var(--sx-sky)}
    hr {border-color:#1A293B!important;margin:12px 0!important}
    code {font-family:var(--sx-mono);font-size:.74rem}
    [data-testid="stJson"] {background:#0B1420;border:1px solid #1E2E41;border-radius:6px;font-size:.72rem}
    ::-webkit-scrollbar {width:8px;height:8px}
    ::-webkit-scrollbar-track {background:#0A111C}
    ::-webkit-scrollbar-thumb {background:#24384D;border-radius:4px}
    ::-webkit-scrollbar-thumb:hover {background:#334D67}

    /* Empty states and investigation details */
    .sx-empty {display:flex;flex-direction:column;align-items:center;justify-content:center;gap:4px;border:1px dashed #263C52;border-radius:7px;
      background:#0C1522;padding:20px 16px;text-align:center;margin:2px 0}
    .sx-empty svg {width:21px;height:21px;stroke:#5B7A96;fill:none;stroke-width:1.6;margin-bottom:2px}
    .sx-empty strong {font-size:.81rem;font-weight:600;color:#B9CCDE}
    .sx-empty span {font-size:.71rem;color:#7C91A6;max-width:58ch;line-height:1.45}
    .sx-result-bar {display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;font-size:.69rem;color:#7F95AA;padding:1px 1px 0}
    .sx-result-bar strong {color:#C7D9EA;font-weight:600}
    .sx-event-head {display:flex;flex-wrap:wrap;align-items:center;gap:7px;margin:1px 0 4px}
    .sx-event-id {font:600 .74rem var(--sx-mono);color:#BFD8EB}
    .sx-event-meta {font-size:.69rem;color:#8196AB}
    .sx-decision {font:600 .59rem var(--sx-mono);letter-spacing:.045em;padding:2px 6px;border-radius:4px;border:1px solid;white-space:nowrap}
    .sx-decision.allow {color:#6EE7B7;border-color:#17533F;background:#0B2A21}
    .sx-decision.step {color:#FCD34D;border-color:#5A4314;background:#2A200A}
    .sx-decision.block {color:#FCA5A5;border-color:#5D2222;background:#2A1111}
    .sx-decision.neutral {color:#9CB2C6;border-color:#2A3F54;background:#101C2B}
    .sx-explanation {border-left:2px solid #2D5E78;padding:6px 10px;background:#0B1624;border-radius:0 5px 5px 0;font-size:.75rem;color:#B6CADB;line-height:1.45;margin:3px 0}
    .sx-explanation b {color:#DCEAF6;font-weight:600}

    /* Login */
    .st-key-analyst_login {max-width:420px;margin:clamp(2rem,8vh,6rem) auto;padding:26px 26px 22px;background:#0E1826;border:1px solid #22364A;border-radius:10px}
    .st-key-analyst_login h1 {font-size:1.55rem;letter-spacing:-.02em}
    .st-key-analyst_login .sx-brand {border-bottom-color:#1B2B3D}
    @media(max-width:1024px){
      [data-testid="stMain"] [data-testid="stHorizontalBlock"]:not(.st-key-filter_bar) > [data-testid="stColumn"] {flex:1 1 calc(50% - 8px)!important;min-width:calc(50% - 8px)!important;max-width:none!important}
      .st-key-filter_bar > [data-testid="stElementContainer"] {flex:1 1 calc(50% - 6px)!important}
    }
    @media(max-width:560px){
      [data-testid="stMain"] [data-testid="stHorizontalBlock"]:not(.st-key-filter_bar) > [data-testid="stColumn"] {flex:1 1 100%!important;min-width:100%!important}
      .st-key-filter_bar > [data-testid="stElementContainer"] {flex:1 1 100%!important}
    }
    @media(max-width:800px){.stMainBlockContainer{padding-top:.85rem}}
    </style>""")


def hero(page):
    rings = "".join(f'<i style="transform:scaleX({n})"></i><i style="transform:scaleY({n})"></i>' for n in (.18,.38,.59,.78,.92))
    title = "Security command center" if page == "Overview" else page
    st.html(f'<section class="sx-hero"><div aria-hidden="true" class="sx-orb">{rings}</div>'
            f'<div class="sx-hero-copy"><small>SENTINELX / SOC OPERATIONS / {escape(page.upper())}</small>'
            f'<h1>{escape(title)}</h1><p>Intelligent Detection. Adaptive Defense.</p></div>'
            '<div class="sx-hero-meta"><span class="sx-tag">CONSOLE <strong>v1.2</strong></span>'
            '<span class="sx-tag">ZERO-TRUST <strong>IAM</strong></span></div></section>')


def section_label(label):
    st.markdown(f'<div class="sx-section">{escape(label)}</div>', unsafe_allow_html=True)


def status_strip(items):
    parts = "".join(
        f'<span class="sx-status-item"><i class="sx-dot {escape(state)}"></i>'
        f'{escape(label)} <strong>{escape(str(value))}</strong></span>'
        for state, label, value in items
    )
    st.markdown(f'<div class="sx-statusbar">{parts}</div>', unsafe_allow_html=True)


def empty_state(title, detail=""):
    st.markdown(
        '<div class="sx-empty" role="status">'
        '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/>'
        '<path d="M12 10.5v6M12 7.4v.2"/></svg>'
        f'<strong>{escape(title)}</strong>'
        + (f'<span>{escape(detail)}</span>' if detail else "")
        + "</div>",
        unsafe_allow_html=True,
    )


def render_chart(title, fig, selectable=False):
    with st.container(border=True):
        st.markdown(
            f'<div class="sx-panel-head"><span class="sx-panel-title">{escape(title)}</span></div>',
            unsafe_allow_html=True,
        )
        is_pie = any(isinstance(trace, go.Pie) for trace in fig.data)
        show_legend = len(fig.data) > 1 or is_pie
        top_legend = show_legend and not is_pie
        fig.update_layout(
            height=232,
            margin=dict(l=8, r=14, t=26 if top_legend else 6,
                        b=40 if (show_legend and is_pie) else 10),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            colorway=COLORS,
            font=dict(color="#A8BCD0", family="Inter, Segoe UI, sans-serif", size=11),
            showlegend=show_legend,
            legend=dict(orientation="h", yanchor="bottom",
                        y=1.01 if top_legend else -.2, x=0,
                        font=dict(size=10.5, color="#95AABD"), bgcolor="rgba(0,0,0,0)", itemsizing="constant"),
            hoverlabel=dict(bgcolor="#0B1421", bordercolor="#2B4258",
                            font=dict(color="#E6F0FA", family="Inter, Segoe UI, sans-serif", size=12)),
            bargap=.22,
        )
        fig.update_xaxes(gridcolor="#1A2A3C", zeroline=False, linecolor="#24374B", ticks="outside",
                         tickcolor="#24374B", tickfont=dict(color="#8096AB", size=10.5),
                         title_font=dict(size=10.5, color="#7C93A8"), automargin=True)
        fig.update_yaxes(gridcolor="#1A2A3C", zeroline=False, linecolor="#24374B", ticks="outside",
                         tickcolor="#24374B", tickfont=dict(color="#8096AB", size=10.5),
                         title_font=dict(size=10.5, color="#7C93A8"), automargin=True)
        return st.plotly_chart(fig, theme=None, width="stretch",
                               config={"displayModeBar": False, "displaylogo": False, "responsive": True},
                               on_select="rerun" if selectable else "ignore",
                               selection_mode="points", key=f"chart_{title}")


def distribution(title, series, palette=None):
    counts = series.dropna().value_counts()
    if counts.empty:
        empty_state(f"No {title.lower()} data", "This view will populate as matching events arrive in the selected window.")
        return
    colors = [palette.get(v, SKY) for v in counts.index] if palette else [COLORS[i % len(COLORS)] for i in range(len(counts))]
    fig = go.Figure(go.Pie(
        labels=counts.index, values=counts.values, hole=.72,
        marker=dict(colors=colors, line=dict(color="#0E1826", width=2)),
        textinfo="none", sort=False,
        hovertemplate="<b>%{label}</b><br>%{value:,} events · %{percent}<extra></extra>",
    ))
    fig.add_annotation(text=f"<b>{counts.sum():,}</b>", x=.5, y=.5, showarrow=False,
                       font=dict(size=20, color="#E7F1FB", family="JetBrains Mono, Consolas, monospace"))
    fig.add_annotation(text="EVENTS", x=.5, y=.385, showarrow=False,
                       font=dict(size=8.5, color="#7C93A8", family="JetBrains Mono, Consolas, monospace"))
    render_chart(title, fig)


def timeline(frame, traffic=False):
    fig = go.Figure()
    data = frame.dropna(subset=["time"])
    if traffic:
        data = data[data["detection_mode"].eq("sensor")].dropna(subset=["sbytes"])
    if data.empty:
        empty_state(
            "No sensor telemetry in this window" if traffic else "No timestamped events",
            "Adjust the time range or event filters, or send new activity to the gateway.",
        )
        return frame
    span = data.time.max() - data.time.min()
    frequency = "D" if span.days >= 3 else ("h" if span.total_seconds() > 7200 else "min")
    for i, (kind, part) in enumerate(data.groupby("kind")):
        grouped = part.groupby(part.time.dt.floor(frequency))
        values = grouped.sbytes.sum() if traffic else grouped.size()
        fig.add_bar(
            x=values.index, y=values.values, name=str(kind), marker_color=COLORS[i % len(COLORS)],
            marker_line_width=0,
            customdata=[[kind, stamp.isoformat()] for stamp in values.index],
            hovertemplate="<b>%{fullData.name}</b><br>%{x|%d %b %Y · %H:%M} UTC<br>%{y:,} "
                          + ("bytes" if traffic else "events") + "<extra></extra>",
        )
    fig.update_layout(barmode="stack", yaxis_title="Bytes" if traffic else "Events", xaxis_title=None)
    fig.update_xaxes(tickformat="%d %b" if frequency == "D" else "%H:%M\n%d %b")
    state = render_chart("Captured network traffic" if traffic else "Security event timeline", fig, selectable=True)
    points = [p["customdata"] for p in state.selection.points if p.get("customdata")]
    if points:
        buckets = frame.time.dt.floor(frequency)
        mask = pd.Series(False, index=frame.index)
        for kind, stamp in points:
            mask |= frame.kind.eq(kind) & buckets.eq(pd.Timestamp(stamp))
        st.caption("Filtered to the selected time buckets. Double-click the chart to clear the selection.")
        return frame[mask]
    return frame


def risk_band(score):
    if pd.isna(score):
        return "Unscored"
    return "High" if score >= 85 else "Medium" if score >= 50 else "Low"


def _decision_class(decision):
    if decision in {"Blacklist", "RedisBlocked", "Blocked"}:
        return "block"
    if decision in {"MFARequired", "Step-Up MFA"}:
        return "step"
    if decision in {"Allow", "Pass"}:
        return "allow"
    return "neutral"


def investigation(frame):
    if frame.empty:
        empty_state("No events match the current filters",
                    "Widen the time range, clear the search field, or reset the evaluation and severity filters.")
        return
    with st.container(key="event_toolbar"):
        cols = st.columns([2, 1, 1])
        order = cols[0].selectbox("Sort events", ["Newest first", "Oldest first", "Highest risk"])
        size = cols[1].selectbox("Rows per page", [10, 25, 50])
        pages = (len(frame) + size - 1) // size
        current = cols[2].selectbox("Page", range(1, pages + 1))
    ordered = frame.sort_values("risk_score" if order == "Highest risk" else "time",
                                ascending=order == "Oldest first", na_position="last", kind="stable")
    batch = ordered.iloc[(current - 1) * size:current * size]
    start = (current - 1) * size + 1
    end = start + len(batch) - 1
    st.markdown(
        f'<div class="sx-result-bar"><span>Showing <strong>{start:,}–{end:,}</strong> of '
        f'<strong>{len(frame):,}</strong> matching events</span>'
        f'<span>Order · <strong>{escape(order)}</strong></span></div>',
        unsafe_allow_html=True,
    )
    fields = {"id": "Event", "timestamp": "Timestamp · UTC", "ip_address": "Source IP",
              "classification": "Classification", "severity": "Severity",
              "risk_score": "Risk score", "engine": "Detection source", "decision": "Action"}
    display = batch[list(fields)].rename(columns=fields)
    st.dataframe(
        display, hide_index=True, width="stretch",
        height=min(460, max(140, 42 + 35 * len(batch))),
        column_config={
            "Event": st.column_config.NumberColumn("Event", width="small"),
            "Severity": st.column_config.TextColumn("Severity", width="small"),
            "Risk score": st.column_config.ProgressColumn("Risk score", min_value=0, max_value=100, format="%d"),
            "Action": st.column_config.TextColumn("Action", width="small"),
        },
    )
    with st.expander("Investigate an event"):
        eid = st.selectbox("Event record", batch.id.tolist(), format_func=lambda v: f"Event #{v}")
        event = batch[batch.id.eq(eid)].iloc[0]
        decision = str(event.decision) if pd.notna(event.decision) else "Unrecorded"
        engine = str(event.engine) if pd.notna(event.engine) else "Unknown source"
        timestamp = str(event.timestamp) if pd.notna(event.timestamp) else "—"
        st.markdown(
            f'<div class="sx-event-head"><span class="sx-event-id">Event #{escape(str(event.id))}</span>'
            f'<span class="sx-decision {_decision_class(decision)}">{escape(decision)}</span>'
            f'<span class="sx-event-meta">{escape(engine)} · {escape(timestamp)}</span></div>',
            unsafe_allow_html=True,
        )
        if pd.notna(event.risk_score):
            st.progress(max(0, min(int(event.risk_score), 100)),
                        text=f"Recorded risk · {int(event.risk_score)} / 100")
        explanation = event.get("explanation")
        if pd.notna(explanation) and str(explanation).strip():
            st.markdown(f'<div class="sx-explanation">{escape(str(explanation))}</div>', unsafe_allow_html=True)
        details = event.reindex([
            "event_id", "username", "status", "cached", "mfa_verified", "step_up_reasons",
            "risk_factors", "explanation", "model_observation", "spkts", "sbytes", "rate", "window_seconds",
        ]).dropna()
        st.table(pd.DataFrame({"Field": details.index, "Value": [str(v) for v in details]}))
