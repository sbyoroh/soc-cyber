# لوحة عرض تحليلية فيها رسوم توضيحية؛ بعض القيم هنا محاكاة وليست نتائج رصد فعلية.
import streamlit as st
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
import numpy as np
import random
from datetime import datetime, timedelta
import requests
import time

# رابط الـ Backend الخاص بك
API_BASE_URL = "http://127.0.0.1:8000"
# ==========================================
# 1. Page Config & CSS Theme
# ==========================================
st.set_page_config(page_title="SentinelX Analytics", layout="wide", initial_sidebar_state="collapsed")

st.markdown("""
<style>
    /* Dark Futuristic Theme */
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;600;800&display=swap');
    
    html, body, [class*="css"] {
        font-family: 'Inter', sans-serif;
    }
    
    .stApp {
        background: linear-gradient(135deg, #02111a 0%, #06283D 100%);
        color: #e2e8f0;
    }
    
    /* Remove padding */
    .block-container {
        padding-top: 1rem !important;
        padding-bottom: 0rem !important;
        max-width: 98% !important;
    }

    /* Custom Metric Cards */
    .metric-card {
        background: rgba(10, 25, 41, 0.7);
        border: 1px solid rgba(6, 182, 212, 0.2);
        border-radius: 12px;
        padding: 1.2rem;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.3);
        backdrop-filter: blur(10px);
        margin-bottom: 1rem;
        transition: 0.3s;
    }
    .metric-card:hover {
        border-color: rgba(6, 182, 212, 0.6);
        box-shadow: 0 0 15px rgba(6, 182, 212, 0.3);
    }
    .metric-title {
        color: #94a3b8;
        font-size: 0.85rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 1px;
        margin-bottom: 0.5rem;
    }
    .metric-value {
        color: #fff;
        font-size: 2.2rem;
        font-weight: 800;
        margin-bottom: 0.2rem;
    }
    .metric-trend.up { color: #10b981; font-size: 0.85rem; font-weight: 600; background: rgba(16, 185, 129, 0.1); padding: 2px 6px; border-radius: 4px; }
    .metric-trend.down { color: #ef4444; font-size: 0.85rem; font-weight: 600; background: rgba(239, 68, 68, 0.1); padding: 2px 6px; border-radius: 4px; }

    /* Progress Bars */
    .prog-bg { background: #1e293b; border-radius: 8px; height: 8px; width: 100%; margin-top: 5px; }
    .prog-fill-cyan { background: linear-gradient(90deg, #06b6d4, #22d3ee); height: 100%; border-radius: 8px; }
    .prog-fill-orange { background: linear-gradient(90deg, #f59e0b, #fbbf24); height: 100%; border-radius: 8px; }

    /* Hide Streamlit elements */
    header {visibility: hidden;}
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
</style>
""", unsafe_allow_html=True)

# ==========================================
# 2. Helper Functions for Styling
# ==========================================
def render_metric(title, value, trend, is_up=True):
    trend_class = "up" if is_up else "down"
    arrow = "↑" if is_up else "↓"
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-title">{title}</div>
        <div style="display: flex; justify-content: space-between; align-items: baseline;">
            <div class="metric-value">{value}</div>
            <div class="metric-trend {trend_class}">{arrow} {trend}</div>
        </div>
    </div>
    """, unsafe_allow_html=True)

# يوحّد ألوان وخطوط الرسوم مع التصميم الداكن للوحة.
def style_plotly(fig):
    fig.update_layout(
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        font=dict(color='#94a3b8', family="Inter"),
        margin=dict(t=20, b=20, l=10, r=10),
        xaxis=dict(showgrid=False, zeroline=False, visible=False),
        yaxis=dict(showgrid=False, zeroline=False, visible=False)
    )
    return fig

# ==========================================
# 3. Top Navigation Bar (Mockup)
# ==========================================
top_c1, top_c2, top_c3, top_c4, top_c5 = st.columns([2, 1, 1, 1, 2])
with top_c1:
    st.markdown("<h2 style='color:white; margin-top:0;'>⚄ SentinelX <span style='color:#06b6d4;'>Analytics</span></h2>", unsafe_allow_html=True)
with top_c2:
    st.selectbox("Team", ["Global SOC", "Red Team", "IAM Admins"], label_visibility="collapsed")
with top_c3:
    st.selectbox("Region", ["Global", "US-East", "EMEA"], label_visibility="collapsed")
with top_c4:
    st.selectbox("Time", ["Last 24 Hours", "Last 7 Days"], label_visibility="collapsed")
with top_c5:
    st.text_input("Search", placeholder="Search by IP, Hash, Event...", label_visibility="collapsed")

# ==========================================
# 4. Main Layout
# ==========================================
main_col, right_col = st.columns([3, 1.2])

with main_col:
    # --- GLOBE VISUALIZATION (Main Center) ---
    st.markdown("<h3 style='margin-bottom:0;'>Security Operations Center</h3><p style='color:#94a3b8; font-size:14px;'>Real-Time Threat Intelligence & Incident Monitoring</p>", unsafe_allow_html=True)
    
    # Generate random global threat data
    df_globe = pd.DataFrame({
        'lat': np.random.uniform(-60, 60, 200),
        'lon': np.random.uniform(-180, 180, 200),
        'magnitude': np.random.uniform(5, 15, 200)
    })
    
    fig_globe = go.Figure(data=go.Scattergeo(
        lon = df_globe['lon'], lat = df_globe['lat'],
        mode = 'markers',
        marker = dict(size = df_globe['magnitude'], color = '#22d3ee', opacity=0.7, line=dict(width=0))
    ))
    
    fig_globe.update_geos(
        projection_type="orthographic",
        showcoastlines=True, coastlinecolor="#0891b2",
        showland=True, landcolor="#042f2e",
        showocean=True, oceancolor="rgba(0,0,0,0)",
        showlakes=False, showcountries=False,
        bgcolor="rgba(0,0,0,0)"
    )
    fig_globe.update_layout(height=450, margin=dict(t=0,b=0,l=0,r=0), paper_bgcolor='rgba(0,0,0,0)')
    st.plotly_chart(fig_globe, use_container_width=True)

    # --- BOTTOM METRICS & CHARTS ---
    c1, c2, c3 = st.columns([1, 1, 2])
    
    with c1:
        render_metric("Security Score", "98%", "2.1%", True)
        render_metric("Protected Devices", "24,389", "18%", True)
        
    with c2:
        render_metric("Threats Blocked", "14,872", "312%", True)
        render_metric("Active Incidents", "38", "12%", False)
        
    with c3:
        st.markdown("""
        <div class="metric-card" style="height: 90%;">
            <div class="metric-title">Load Sequence / AI Analysis</div>
            <div style="color:#22d3ee; font-size:24px; font-weight:bold; margin-bottom:10px;">○ 161.35 <span style='font-size:12px; color:#94a3b8'>Alerts processed/min</span></div>
        </div>
        """, unsafe_allow_html=True)
        # Mock load sequence chart (تم تعديل freq إلى 'min')
        seq_data = pd.DataFrame({'time': pd.date_range(start='1/1/2024', periods=20, freq='min'), 'val': np.random.randint(50, 200, 20)})
        fig_seq = px.line(seq_data, x='time', y='val')
        fig_seq.update_traces(line_color='#06b6d4', fill='tozeroy', fillcolor='rgba(6, 182, 212, 0.1)')
        fig_seq = style_plotly(fig_seq)
        fig_seq.update_layout(height=120, margin=dict(t=0,b=0,l=0,r=0))
        st.plotly_chart(fig_seq, use_container_width=True)


with right_col:
    # --- 1. Global Threat Radar (Gauge) ---
    st.markdown('<div class="metric-card">', unsafe_allow_html=True)
    st.markdown('<div class="metric-title">Global Threat Radar</div>', unsafe_allow_html=True)
    fig_gauge = go.Figure(go.Indicator(
        mode = "gauge+number",
        value = 983,
        number = {'font': {'color': '#fff', 'size': 40}},
        title = {'text': "Active Threat Sources", 'font': {'color': '#94a3b8', 'size': 12}},
        gauge = {
            'axis': {'range': [0, 2000], 'visible': False},
            'bar': {'color': "#06b6d4", 'thickness': 0.75},
            'bgcolor': "rgba(255,255,255,0.05)",
            'bordercolor': "rgba(0,0,0,0)"
        }
    ))
    fig_gauge.update_layout(height=200, margin=dict(t=30, b=10, l=10, r=10), paper_bgcolor='rgba(0,0,0,0)')
    st.plotly_chart(fig_gauge, use_container_width=True)
    st.markdown('</div>', unsafe_allow_html=True)

    # --- 2. Attack Volume Trend (Bar Chart) ---
    st.markdown('<div class="metric-card">', unsafe_allow_html=True)
    st.markdown('<div class="metric-title">Attack Volume Trend</div>', unsafe_allow_html=True)
    vol_data = pd.DataFrame({'hr': [f"{i:02d}:00" for i in range(24)], 'vol': np.random.randint(1000, 5000, 24)})
    fig_vol = px.bar(vol_data, x='hr', y='vol')
    fig_vol.update_traces(marker_color='#06b6d4', opacity=0.8)
    fig_vol = style_plotly(fig_vol)
    fig_vol.update_layout(height=150)
    st.plotly_chart(fig_vol, use_container_width=True)
    st.markdown('</div>', unsafe_allow_html=True)

    # --- 3. AI Threat Detection Stats (UEBA) ---
    st.markdown("""
    <div class="metric-card">
        <div class="metric-title">AI Threat Detection (UEBA)</div>
        <div style="display:flex; justify-content: space-between; text-align:center; margin-top:15px;">
            <div><div style="color:#ef4444; font-size:12px;">High Risk</div><div style="color:#fff; font-size:24px; font-weight:bold;">89</div></div>
            <div><div style="color:#f59e0b; font-size:12px;">Medium</div><div style="color:#fff; font-size:24px; font-weight:bold;">215</div></div>
            <div><div style="color:#10b981; font-size:12px;">Low Risk</div><div style="color:#fff; font-size:24px; font-weight:bold;">1,203</div></div>
        </div>
    </div>
    """, unsafe_allow_html=True)

    # --- 4. AI Confidence Progress Bars (XGBoost) ---
    st.markdown("""
    <div class="metric-card">
        <div class="metric-title">AI Engine Confidence (XGBoost)</div>
        
        <div style="margin-top: 15px;">
            <div style="display:flex; justify-content:space-between; font-size:12px; color:#94a3b8;">
                <span>🛡️ Malware Classification</span> <span>97%</span>
            </div>
            <div class="prog-bg"><div class="prog-fill-cyan" style="width: 97%;"></div></div>
        </div>
        
        <div style="margin-top: 15px;">
            <div style="display:flex; justify-content:space-between; font-size:12px; color:#94a3b8;">
                <span>⚠️ Anomaly Detection (UEBA)</span> <span>94%</span>
            </div>
            <div class="prog-bg"><div class="prog-fill-orange" style="width: 94%;"></div></div>
        </div>
        
        <div style="margin-top: 15px;">
            <div style="display:flex; justify-content:space-between; font-size:12px; color:#94a3b8;">
                <span>🎯 Threat Attribution</span> <span>89%</span>
            </div>
            <div class="prog-bg"><div class="prog-fill-cyan" style="width: 89%;"></div></div>
        </div>
    </div>
    """, unsafe_allow_html=True)