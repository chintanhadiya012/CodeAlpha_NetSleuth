"""
app.py — NETSLEUTH – Live Network Traffic Analyzer (Enterprise SOC Dashboard).

Enterprise cybersecurity SaaS interface powered by Python, Scapy, Streamlit, Plotly, and Pandas.
Uses real captured packet metadata via sniffer.py and analyzer.py (never simulated data,
never collects payloads).
"""

from __future__ import annotations

from datetime import datetime
import html
import math
import os
from pathlib import Path
import textwrap
from typing import Any

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from analyzer import (
    DEFAULT_BUFFER_SIZE,
    PROTOCOL_CATEGORIES,
    AnomalyThresholds,
    PacketAnalyzer,
    export_to_csv,
    filter_packets,
    format_bytes,
    generate_session_report,
)


def _is_demo_mode() -> bool:
    """Determine whether Cloud Demo Mode is enabled via NETSLEUTH_DEMO_MODE."""
    raw = os.environ.get("NETSLEUTH_DEMO_MODE", "").strip().lower()
    if not raw:
        try:
            raw = str(st.secrets.get("NETSLEUTH_DEMO_MODE", "")).strip().lower()
        except Exception:
            raw = ""
    return raw in {"1", "true", "yes", "on"}


IS_DEMO_MODE = _is_demo_mode()

if IS_DEMO_MODE:
    from demo_simulator import (
        DemoNetworkInterface as NetworkInterface,
        DemoPacketSimulator as CaptureEngine,
        demo_check_capture_environment as check_capture_environment,
        demo_list_network_interfaces as list_network_interfaces,
    )
else:
    from sniffer import (
        NetworkInterface,
        PacketSniffer as CaptureEngine,
        check_capture_environment,
        list_network_interfaces,
    )

BASE_DIR = Path(__file__).resolve().parent
CAPTURES_DIR = Path(os.environ.get("NETSLEUTH_CAPTURES_DIR", str(BASE_DIR / "captures")))
REPORTS_DIR = Path(os.environ.get("NETSLEUTH_REPORTS_DIR", str(BASE_DIR / "reports")))

NAV_PAGES = [
    "Dashboard",
    "Live Monitoring",
    "Packet Explorer",
    "Traffic Analytics",
    "Reports & Exports",
    "Settings",
    "About Project",
]

# Enterprise SOC Color Tokens
COLOR_BG = "#080D18"
COLOR_SIDEBAR = "#0D1422"
COLOR_CARD = "#111C2E"
COLOR_GREEN = "#22C55E"
COLOR_BLUE = "#38BDF8"
COLOR_TEXT = "#F8FAFC"
COLOR_SECONDARY = "#94A3B8"
COLOR_BORDER = "#253247"
COLOR_WARNING = "#F59E0B"
COLOR_CRITICAL = "#EF4444"
COLOR_OTHER = "#8B5CF6"

PROTOCOL_COLORS = {
    "TCP": COLOR_BLUE,
    "UDP": COLOR_GREEN,
    "ICMP": COLOR_WARNING,
    "Other": COLOR_OTHER,
}

LUCIDE_SVGS = {
    "shield": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>',
    "activity": '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
    "radio": '<path d="M4.9 19.1C1 15.2 1 8.8 4.9 4.9"/><path d="M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5"/><circle cx="12" cy="12" r="2"/><path d="M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5"/><path d="M19.1 4.9C23 8.8 23 15.2 19.1 19.1"/>',
    "search": '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
    "chart": '<path d="M3 3v18h18"/><path d="M18 17V9"/><path d="M13 17V5"/><path d="M8 17v-3"/>',
    "file": '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>',
    "settings": '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
    "info": '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>',
    "network": '<rect x="16" y="16" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="9" y="2" width="6" height="6" rx="1"/><path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"/><path d="M12 12V8"/>',
    "clock": '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
    "alert": '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
    "layers": '<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>',
    "zap": '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
    "lock": '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
}


def lucide_icon(name: str, size: int = 16, color: str = "currentColor") -> str:
    """Return a single-line inline Lucide SVG element."""
    paths = LUCIDE_SVGS.get(name, LUCIDE_SVGS["activity"])
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" '
        f'viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" '
        f'stroke-linecap="round" stroke-linejoin="round" '
        f'style="vertical-align:-0.16em;flex-shrink:0;">{paths}</svg>'
    )


def _render_html(markup: str, target: Any = None) -> None:
    """
    Collapse multi-line HTML into a single unindented line before passing to st.markdown.

    Prevents CommonMark from interpreting 4+ leading spaces or blank lines inside
    multi-line f-strings as indented <pre><code> source blocks.
    """
    compact = " ".join(line.strip() for line in markup.splitlines() if line.strip())
    container = target if target is not None else st
    container.markdown(compact, unsafe_allow_html=True)


SOC_CSS = f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&display=swap');

html, body, [class*="css"], .stApp {{
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    color: {COLOR_TEXT};
}}
.stApp {{
    background-color: {COLOR_BG};
    background-image:
        radial-gradient(circle at 88% 8%, rgba(56, 189, 248, 0.08) 0%, transparent 38%),
        radial-gradient(circle at 12% 92%, rgba(34, 197, 94, 0.05) 0%, transparent 40%);
}}
header[data-testid="stHeader"] {{
    background: rgba(8, 13, 24, 0.9) !important;
    border-bottom: 1px solid {COLOR_BORDER};
    backdrop-filter: blur(8px);
}}
section[data-testid="stSidebar"] {{
    background-color: {COLOR_SIDEBAR};
    border-right: 1px solid {COLOR_BORDER};
}}
section[data-testid="stSidebar"] .block-container {{
    padding-top: 1.15rem !important;
    padding-bottom: 1.25rem !important;
}}
.main .block-container, div[data-testid="stMainBlockContainer"] {{
    padding-top: 3.85rem !important;
    padding-bottom: 2.25rem !important;
    padding-left: 1.75rem !important;
    padding-right: 1.75rem !important;
    max-width: 100% !important;
}}
hr {{
    margin: 0.75rem 0 !important;
    border-color: {COLOR_BORDER} !important;
}}

/* Top Bar */
.ns-topbar {{
    background-color: {COLOR_CARD};
    border: 1px solid {COLOR_BORDER};
    border-radius: 12px;
    padding: 0.72rem 1.1rem;
    margin-bottom: 0.9rem;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.75rem;
}}
.ns-brand {{
    display: flex;
    align-items: center;
    gap: 0.68rem;
}}
.ns-brand-badge {{
    width: 36px;
    height: 36px;
    border-radius: 9px;
    background: linear-gradient(135deg, rgba(56,189,248,0.22), rgba(34,197,94,0.16));
    border: 1px solid rgba(56,189,248,0.45);
    display: flex;
    align-items: center;
    justify-content: center;
    color: {COLOR_BLUE};
}}
.ns-brand-name {{
    font-size: 1rem;
    font-weight: 800;
    letter-spacing: 0.06em;
    color: {COLOR_TEXT};
    line-height: 1.15;
}}
.ns-brand-tag {{
    font-size: 0.73rem;
    color: {COLOR_SECONDARY};
    font-weight: 500;
}}
.ns-meta-cluster {{
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.5rem;
}}
.ns-chip {{
    display: inline-flex;
    align-items: center;
    gap: 0.42rem;
    padding: 0.36rem 0.78rem;
    border-radius: 999px;
    font-size: 0.75rem;
    font-weight: 600;
    background-color: rgba(8, 13, 24, 0.75);
    border: 1px solid {COLOR_BORDER};
    color: {COLOR_TEXT};
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}}
.ns-chip-secondary {{
    color: {COLOR_SECONDARY};
    font-family: 'JetBrains Mono', 'Consolas', monospace;
    font-size: 0.72rem;
}}
.ns-pill-live {{
    background: rgba(34, 197, 94, 0.14);
    border: 1px solid rgba(34, 197, 94, 0.55);
    color: {COLOR_GREEN};
    font-weight: 700;
    letter-spacing: 0.04em;
}}
.ns-pill-idle {{
    background: rgba(148, 163, 184, 0.10);
    border: 1px solid {COLOR_BORDER};
    color: {COLOR_SECONDARY};
    font-weight: 700;
    letter-spacing: 0.04em;
}}
.ns-pill-demo {{
    background: rgba(245, 158, 11, 0.16);
    border: 1px solid rgba(245, 158, 11, 0.55);
    color: {COLOR_WARNING};
    font-weight: 800;
    letter-spacing: 0.05em;
}}
.ns-demo-banner {{
    background: linear-gradient(90deg, rgba(245, 158, 11, 0.14), rgba(56, 189, 248, 0.10));
    border: 1px solid rgba(245, 158, 11, 0.45);
    border-left: 4px solid {COLOR_WARNING};
    border-radius: 10px;
    padding: 0.65rem 1rem;
    margin-bottom: 0.85rem;
    font-size: 0.81rem;
    color: #FDE68A;
    display: flex;
    align-items: center;
    gap: 0.55rem;
    flex-wrap: wrap;
}}
.pulse-dot {{
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background-color: {COLOR_GREEN};
    box-shadow: 0 0 10px {COLOR_GREEN};
    display: inline-block;
    animation: socPulse 1.4s infinite;
}}
.idle-dot {{
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background-color: {COLOR_SECONDARY};
    display: inline-block;
}}
@keyframes socPulse {{
    0% {{ opacity: 1; transform: scale(1); }}
    50% {{ opacity: 0.45; transform: scale(1.22); }}
    100% {{ opacity: 1; transform: scale(1); }}
}}

/* Hero Panel */
.ns-hero-wrap {{
    background: linear-gradient(135deg, {COLOR_CARD} 0%, #15233A 100%);
    border: 1px solid {COLOR_BORDER};
    border-left: 4px solid {COLOR_BLUE};
    border-radius: 12px;
    padding: 1.05rem 1.3rem;
    margin-bottom: 0.45rem;
}}
.ns-hero-kicker {{
    display: inline-flex;
    align-items: center;
    gap: 0.4rem;
    font-size: 0.71rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: {COLOR_BLUE};
    margin-bottom: 0.25rem;
}}
.ns-hero-title {{
    font-size: clamp(1.3rem, 2vw, 1.7rem);
    font-weight: 800;
    color: {COLOR_TEXT};
    margin: 0;
    letter-spacing: -0.01em;
    line-height: 1.2;
}}
.ns-hero-sub {{
    font-size: 0.88rem;
    color: {COLOR_SECONDARY};
    margin: 0.28rem 0 0 0;
}}

/* Four Equal-Sized Responsive KPI Cards */
.kpi-grid {{
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 0.85rem;
    margin-top: 0.65rem;
    margin-bottom: 0.8rem;
    align-items: stretch;
}}
@media (max-width: 1080px) {{
    .kpi-grid {{
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }}
}}
@media (max-width: 600px) {{
    .kpi-grid {{
        grid-template-columns: 1fr;
    }}
}}
.kpi-card {{
    background-color: {COLOR_CARD};
    border: 1px solid {COLOR_BORDER};
    border-radius: 12px;
    padding: 1rem 1.1rem;
    min-height: 124px;
    height: 100%;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    box-sizing: border-box;
    transition: border-color 0.2s ease, transform 0.2s ease, box-shadow 0.2s ease;
}}
.kpi-card:hover {{
    border-color: {COLOR_BLUE};
    transform: translateY(-2px);
    box-shadow: 0 8px 20px rgba(8, 13, 24, 0.5);
}}
.kpi-top {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 0.5rem;
}}
.kpi-label {{
    font-size: 0.72rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: {COLOR_SECONDARY};
}}
.kpi-icon-wrap {{
    width: 30px;
    height: 30px;
    border-radius: 8px;
    display: flex;
    align-items: center;
    justify-content: center;
}}
.kpi-value {{
    font-family: 'JetBrains Mono', 'Consolas', monospace;
    font-size: 1.75rem;
    font-weight: 700;
    color: {COLOR_TEXT};
    line-height: 1.15;
    margin: 0.35rem 0 0.25rem 0;
}}
.kpi-sub {{
    font-size: 0.75rem;
    color: {COLOR_SECONDARY};
    line-height: 1.3;
}}

/* Secondary Telemetry Strip */
.tele-strip {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
    gap: 0.75rem;
    margin-bottom: 0.9rem;
}}
.tele-item {{
    background-color: {COLOR_CARD};
    border: 1px solid {COLOR_BORDER};
    border-radius: 10px;
    padding: 0.65rem 0.9rem;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.5rem;
}}
.tele-label {{
    font-size: 0.72rem;
    color: {COLOR_SECONDARY};
    font-weight: 600;
}}
.tele-val {{
    font-family: 'JetBrains Mono', 'Consolas', monospace;
    font-size: 0.84rem;
    font-weight: 700;
    color: {COLOR_TEXT};
    text-align: right;
}}

/* Sidebar Status Card */
.sidebar-status-box {{
    border-radius: 10px;
    padding: 0.65rem 0.85rem;
    margin: 0.45rem 0 0.65rem 0;
    font-size: 0.79rem;
    line-height: 1.45;
}}
.sidebar-status-live {{
    background: rgba(34, 197, 94, 0.12);
    border: 1px solid rgba(34, 197, 94, 0.45);
    color: #DCFCE7;
}}
.sidebar-status-idle {{
    background: {COLOR_CARD};
    border: 1px solid {COLOR_BORDER};
    color: {COLOR_SECONDARY};
}}

/* Section Header */
.ns-section-head {{
    display: flex;
    align-items: center;
    gap: 0.5rem;
    font-size: 0.85rem;
    font-weight: 700;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: {COLOR_TEXT};
    border-bottom: 1px solid {COLOR_BORDER};
    padding-bottom: 0.4rem;
    margin: 0.95rem 0 0.75rem 0;
}}

/* Anomaly Card */
.anomaly-card {{
    background-color: {COLOR_CARD};
    border: 1px solid {COLOR_BORDER};
    border-radius: 12px;
    padding: 0.82rem 1.05rem;
    margin-bottom: 0.65rem;
}}
.anomaly-normal {{ border-left: 4px solid {COLOR_GREEN}; }}
.anomaly-elevated {{ border-left: 4px solid {COLOR_WARNING}; }}
.anomaly-alert {{ border-left: 4px solid {COLOR_CRITICAL}; }}
.anomaly-title {{
    font-size: 0.86rem;
    font-weight: 800;
    margin: 0;
    display: flex;
    align-items: center;
    gap: 0.45rem;
}}
.anomaly-desc {{
    font-size: 0.8rem;
    color: {COLOR_SECONDARY};
    margin: 0.24rem 0 0 0;
}}
.anomaly-info {{ border-left: 4px solid {COLOR_BLUE}; }}
.anomaly-low {{ border-left: 4px solid #0EA5E9; }}

/* Investigation Panel Cards */
.inv-panel {{
    background-color: {COLOR_CARD};
    border: 1px solid {COLOR_BORDER};
    border-radius: 12px;
    padding: 1rem 1.15rem;
    margin-bottom: 0.65rem;
}}
.inv-header {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.5rem;
    margin-bottom: 0.7rem;
}}
.inv-title {{
    font-size: 0.94rem;
    font-weight: 800;
    color: {COLOR_TEXT};
    display: flex;
    align-items: center;
    gap: 0.45rem;
}}
.inv-badges {{
    display: flex;
    align-items: center;
    gap: 0.45rem;
    flex-wrap: wrap;
}}
.sev-badge {{
    padding: 0.18rem 0.6rem;
    border-radius: 999px;
    font-size: 0.7rem;
    font-weight: 800;
    letter-spacing: 0.05em;
    text-transform: uppercase;
}}
.sev-info {{ background: rgba(56,189,248,0.14); color: {COLOR_BLUE}; border: 1px solid rgba(56,189,248,0.45); }}
.sev-low {{ background: rgba(14,165,233,0.14); color: #7DD3FC; border: 1px solid rgba(14,165,233,0.45); }}
.sev-medium {{ background: rgba(245,158,11,0.16); color: {COLOR_WARNING}; border: 1px solid rgba(245,158,11,0.50); }}
.sev-high {{ background: rgba(239,68,68,0.16); color: #FCA5A5; border: 1px solid rgba(239,68,68,0.55); }}
.inv-time {{
    font-family: 'JetBrains Mono', 'Consolas', monospace;
    font-size: 0.73rem;
    color: {COLOR_SECONDARY};
}}
.inv-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
    gap: 0.6rem;
    margin-bottom: 0.7rem;
}}
.inv-field {{
    background: rgba(8, 13, 24, 0.65);
    border: 1px solid {COLOR_BORDER};
    border-radius: 8px;
    padding: 0.5rem 0.7rem;
}}
.inv-field-label {{
    font-size: 0.67rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: {COLOR_SECONDARY};
    margin-bottom: 0.2rem;
}}
.inv-field-val {{
    font-family: 'JetBrains Mono', 'Consolas', monospace;
    font-size: 0.78rem;
    color: {COLOR_TEXT};
    word-break: break-word;
}}
.inv-evidence {{
    background: rgba(8, 13, 24, 0.5);
    border-left: 3px solid {COLOR_BLUE};
    border-radius: 6px;
    padding: 0.55rem 0.75rem;
    font-size: 0.8rem;
    color: {COLOR_TEXT};
    margin-bottom: 0.6rem;
}}
.inv-steps-title {{
    font-size: 0.73rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: {COLOR_SECONDARY};
    margin-bottom: 0.28rem;
}}
.inv-steps {{
    margin: 0;
    padding-left: 1.15rem;
    font-size: 0.79rem;
    color: {COLOR_SECONDARY};
    line-height: 1.5;
}}

/* Recent Activity Feed */
.activity-card {{
    background-color: {COLOR_CARD};
    border: 1px solid {COLOR_BORDER};
    border-radius: 12px;
    padding: 0.75rem 0.95rem;
    min-height: 265px;
}}
.activity-row {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 0.44rem 0;
    border-bottom: 1px solid rgba(37, 50, 71, 0.55);
    font-size: 0.78rem;
    gap: 0.5rem;
}}
.activity-row:last-child {{
    border-bottom: none;
}}
.activity-flow {{
    font-family: 'JetBrains Mono', 'Consolas', monospace;
    color: {COLOR_TEXT};
    font-size: 0.75rem;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}}
.activity-meta {{
    color: {COLOR_SECONDARY};
    font-family: 'JetBrains Mono', 'Consolas', monospace;
    font-size: 0.72rem;
    white-space: nowrap;
}}
.proto-tag {{
    display: inline-block;
    padding: 0.12rem 0.45rem;
    border-radius: 6px;
    font-size: 0.68rem;
    font-weight: 700;
}}

/* Empty State Card */
.empty-card {{
    background-color: {COLOR_CARD};
    border: 1px dashed {COLOR_BORDER};
    border-radius: 12px;
    padding: 1.4rem 1.15rem;
    text-align: center;
    color: {COLOR_SECONDARY};
    min-height: 150px;
    display: flex;
    flex-direction: column;
    justify-content: center;
    align-items: center;
}}
.empty-card-title {{
    color: {COLOR_TEXT};
    font-weight: 700;
    font-size: 0.92rem;
    margin: 0.4rem 0 0.2rem 0;
}}
</style>
"""


def _init_session_state() -> None:
    """Initialize persistent Streamlit session state objects safely."""
    if "sniffer" not in st.session_state:
        st.session_state.sniffer = CaptureEngine()
    if "live_analyzer" not in st.session_state:
        analyzer = PacketAnalyzer(max_buffer_size=DEFAULT_BUFFER_SIZE)
        if IS_DEMO_MODE and hasattr(st.session_state.sniffer, "seed_initial_history"):
            st.session_state.sniffer.seed_initial_history(analyzer)
        st.session_state.live_analyzer = analyzer
    if "is_capturing" not in st.session_state:
        st.session_state.is_capturing = False
    if "interfaces" not in st.session_state:
        st.session_state.interfaces = list_network_interfaces()
    if "selected_iface_device" not in st.session_state:
        ifaces: list[NetworkInterface] = st.session_state.interfaces
        st.session_state.selected_iface_device = ifaces[0].device_name if ifaces else ""
    if "status_notice" not in st.session_state:
        st.session_state.status_notice = None
    if "last_csv_export" not in st.session_state:
        st.session_state.last_csv_export = None
    if "last_report_export" not in st.session_state:
        st.session_state.last_report_export = None
    if "anomaly_thresholds" not in st.session_state:
        st.session_state.anomaly_thresholds = AnomalyThresholds()
    if "explorer_page" not in st.session_state:
        st.session_state.explorer_page = 1


def _get_selected_interface() -> NetworkInterface | None:
    """Return the currently selected NetworkInterface object, if available."""
    target = st.session_state.selected_iface_device
    for iface in st.session_state.interfaces:
        if iface.device_name == target:
            return iface
    return None


def _get_selected_interface_label(short: bool = False) -> str:
    """Return a readable label for the currently selected network interface."""
    iface = _get_selected_interface()
    if iface is None:
        return st.session_state.selected_iface_device or "No interface selected"
    if short:
        ip_part = iface.ip_address or "No IP"
        return f"{iface.name} ({ip_part})"
    return iface.display_label


def _get_capture_duration_str(sniffer: CaptureEngine, analyzer: PacketAnalyzer, is_capturing: bool) -> str:
    """Compute real capture duration from active sniffer start or observed packet span."""
    if is_capturing and sniffer.started_at is not None:
        seconds = max(0, int((datetime.now() - sniffer.started_at).total_seconds()))
    elif analyzer.session_start and analyzer.last_packet_time:
        seconds = max(0, int((analyzer.last_packet_time - analyzer.session_start).total_seconds()))
    else:
        return "00:00"
    mins, secs = divmod(seconds, 60)
    hours, mins = divmod(mins, 60)
    if hours:
        return f"{hours:02d}:{mins:02d}:{secs:02d}"
    return f"{mins:02d}:{secs:02d}"


def _handle_start_capture() -> None:
    """Start live packet capture cleanly on the selected adapter."""
    sniffer: CaptureEngine = st.session_state.sniffer
    ok, msg = sniffer.start(st.session_state.selected_iface_device)
    if ok:
        st.session_state.is_capturing = True
        st.session_state.status_notice = ("success", msg)
    else:
        st.session_state.is_capturing = False
        st.session_state.status_notice = ("error", msg)


def _handle_stop_capture() -> None:
    """Stop live packet capture and drain remaining queued metadata."""
    sniffer: CaptureEngine = st.session_state.sniffer
    ok, msg = sniffer.stop()
    st.session_state.is_capturing = False
    st.session_state.live_analyzer.drain_queue(sniffer.packet_queue)
    st.session_state.status_notice = ("success" if ok else "warning", msg)


def _render_section_heading(title: str, icon_name: str, color: str = COLOR_BLUE) -> None:
    """Render a consistent enterprise section divider with a Lucide icon."""
    _render_html(
        f'<div class="ns-section-head">{lucide_icon(icon_name, 15, color)}'
        f"<span>{html.escape(title)}</span></div>"
    )


def _render_top_bar(is_capturing: bool) -> None:
    """Render the top bar with logo, branding, live status, selected interface, and date/time."""
    iface_label = html.escape(_get_selected_interface_label(short=True))
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    demo_pill = (
        f'<span class="ns-chip ns-pill-demo">{lucide_icon("alert", 13, COLOR_WARNING)}'
        "<span>DEMO MODE &ndash; SIMULATED DATA</span></span>"
        if IS_DEMO_MODE
        else ""
    )
    if is_capturing:
        live_label = "SIMULATION ACTIVE" if IS_DEMO_MODE else "LIVE CAPTURE"
        status_html = (
            f'<span class="ns-chip ns-pill-live">'
            f'<span class="pulse-dot"></span>{live_label}</span>'
        )
    else:
        status_html = (
            '<span class="ns-chip ns-pill-idle">'
            '<span class="idle-dot"></span>STANDBY</span>'
        )

    _render_html(
        f"""
        <div class="ns-topbar">
            <div class="ns-brand">
                <div class="ns-brand-badge">{lucide_icon("shield", 18, COLOR_BLUE)}</div>
                <div>
                    <div class="ns-brand-name">NETSLEUTH</div>
                    <div class="ns-brand-tag">Live Network Traffic Analyzer</div>
                </div>
            </div>
            <div class="ns-meta-cluster">
                {demo_pill}
                {status_html}
                <span class="ns-chip">{lucide_icon("network", 14, COLOR_BLUE)}<span>{iface_label}</span></span>
                <span class="ns-chip ns-chip-secondary">{lucide_icon("clock", 14, COLOR_SECONDARY)}<span>{now_str}</span></span>
            </div>
        </div>
        """
    )


def _render_capture_controls(
    is_capturing: bool,
    has_ifaces: bool,
    show_hero: bool = True,
) -> None:
    """
    Render the single authoritative Start/Stop capture control pair in the main dashboard.
    Never duplicated in the sidebar.
    """
    if show_hero:
        col_hero, col_ctrl = st.columns([3.0, 1.3], vertical_alignment="center")
        with col_hero:
            _render_html(
                f"""
                <div class="ns-hero-wrap">
                    <div class="ns-hero-kicker">{lucide_icon("radio", 13, COLOR_BLUE)}REAL-TIME PACKET TELEMETRY</div>
                    <h1 class="ns-hero-title">Network Intelligence Center</h1>
                    <p class="ns-hero-sub">Monitor, analyze and understand your network traffic in real time</p>
                </div>
                """
            )
        with col_ctrl:
            c1, c2 = st.columns(2)
            with c1:
                if st.button(
                    "Start Capture",
                    key="main_start_btn",
                    type="primary",
                    width="stretch",
                    disabled=is_capturing or not has_ifaces,
                    help="Start real-time packet metadata capture on the selected interface.",
                ):
                    _handle_start_capture()
                    st.rerun()
            with c2:
                if st.button(
                    "Stop Capture",
                    key="main_stop_btn",
                    width="stretch",
                    disabled=not is_capturing,
                    help="Stop packet capture and flush remaining queued metadata.",
                ):
                    _handle_stop_capture()
                    st.rerun()
    else:
        c_msg, c1, c2 = st.columns([2.8, 0.9, 0.9], vertical_alignment="center")
        with c_msg:
            state_txt = "Capture active on selected interface." if is_capturing else "Capture standby."
            st.caption(f"{state_txt} Use Start/Stop controls to manage the live capture session.")
        with c1:
            if st.button(
                "Start Capture",
                key="main_start_btn",
                type="primary",
                width="stretch",
                disabled=is_capturing or not has_ifaces,
            ):
                _handle_start_capture()
                st.rerun()
        with c2:
            if st.button(
                "Stop Capture",
                key="main_stop_btn",
                width="stretch",
                disabled=not is_capturing,
            ):
                _handle_stop_capture()
                st.rerun()


def _render_primary_kpis(
    metrics: dict[str, Any],
    duration_str: str,
    anomaly_status: str,
) -> None:
    """Render 4 equal-sized responsive KPI cards + secondary telemetry strip."""
    total_pkts = metrics["total_packets"]
    denom = max(1, total_pkts)
    tcp_pct = (metrics["tcp_packets"] / denom) * 100.0 if total_pkts else 0.0
    udp_pct = (metrics["udp_packets"] / denom) * 100.0 if total_pkts else 0.0
    icmp_pct = (metrics["icmp_packets"] / denom) * 100.0 if total_pkts else 0.0

    cards = [
        (
            "TOTAL PACKETS",
            f"{total_pkts:,}",
            f"{metrics['current_pps']:,} pkt/s &bull; Buffer {metrics['buffered_packets']:,}/{metrics['max_buffer_size']:,}",
            "layers",
            COLOR_BLUE,
        ),
        (
            "TCP PACKETS",
            f"{metrics['tcp_packets']:,}",
            f"{tcp_pct:.1f}% share &bull; {format_bytes(metrics['tcp_bytes'])}",
            "activity",
            COLOR_BLUE,
        ),
        (
            "UDP PACKETS",
            f"{metrics['udp_packets']:,}",
            f"{udp_pct:.1f}% share &bull; {format_bytes(metrics['udp_bytes'])}",
            "zap",
            COLOR_GREEN,
        ),
        (
            "ICMP PACKETS",
            f"{metrics['icmp_packets']:,}",
            f"{icmp_pct:.1f}% share &bull; {format_bytes(metrics['icmp_bytes'])}",
            "radio",
            COLOR_WARNING,
        ),
    ]

    cards_html = "".join(
        f'<div class="kpi-card">'
        f'<div class="kpi-top">'
        f'<span class="kpi-label">{label}</span>'
        f'<span class="kpi-icon-wrap" style="border:1px solid {color}44;background:{color}1A;">'
        f'{lucide_icon(icon_name, 15, color)}</span>'
        f"</div>"
        f'<div class="kpi-value">{value}</div>'
        f'<div class="kpi-sub">{sub}</div>'
        f"</div>"
        for label, value, sub, icon_name, color in cards
    )
    _render_html(f'<div class="kpi-grid">{cards_html}</div>')

    strip_items = [
        ("Traffic Volume", f"{format_bytes(metrics['total_bytes'])}"),
        ("Live Bandwidth", f"{metrics['current_kbps']:,.2f} KB/s"),
        ("Other Protocols", f"{metrics['other_packets']:,}"),
        ("Capture Duration", duration_str),
        ("Traffic Posture", anomaly_status.upper()),
    ]
    strip_html = "".join(
        f'<div class="tele-item"><span class="tele-label">{lbl}</span>'
        f'<span class="tele-val">{val}</span></div>'
        for lbl, val in strip_items
    )
    _render_html(f'<div class="tele-strip">{strip_html}</div>')


def _apply_soc_plot_layout(fig: go.Figure, title: str, height: int = 300) -> go.Figure:
    """Apply consistent enterprise dark SOC styling to Plotly charts."""
    fig.update_layout(
        title=dict(text=title, font=dict(family="Inter, sans-serif", size=14, color=COLOR_TEXT)),
        template="plotly_dark",
        paper_bgcolor=COLOR_CARD,
        plot_bgcolor=COLOR_CARD,
        height=height,
        margin=dict(l=18, r=18, t=44, b=26),
        font=dict(family="Inter, sans-serif", color=COLOR_SECONDARY, size=12),
        hovermode="x unified",
        uirevision="netsleuth_soc_v1",
        legend=dict(
            bgcolor="rgba(13, 20, 34, 0.85)",
            bordercolor=COLOR_BORDER,
            borderwidth=1,
            font=dict(color=COLOR_TEXT, size=11),
        ),
    )
    return fig


def _empty_chart(title: str, message: str, height: int = 300) -> go.Figure:
    """Return a clean dark empty-state Plotly figure."""
    fig = go.Figure()
    fig.add_annotation(
        text=message,
        showarrow=False,
        font=dict(family="Inter, sans-serif", color=COLOR_SECONDARY, size=13),
    )
    fig.update_xaxes(visible=False)
    fig.update_yaxes(visible=False)
    return _apply_soc_plot_layout(fig, title, height=height)


def _render_core_charts(analyzer: PacketAnalyzer, is_capturing: bool, key_prefix: str) -> None:
    """Render PPS Line, Traffic Volume, Protocol Donut, and TCP vs UDP Comparison charts."""
    proto_df = analyzer.get_protocol_distribution()
    pps_df = analyzer.get_pps_timeline(is_capturing=is_capturing, window_seconds=60)
    tcp_udp_df = analyzer.get_tcp_udp_comparison()

    r1_c1, r1_c2 = st.columns(2)
    with r1_c1:
        if pps_df.empty:
            fig_pps = _empty_chart(
                "Packets Per Second (PPS)",
                "Start capture to stream real-time packet rates",
            )
        else:
            fig_pps = go.Figure()
            fig_pps.add_trace(
                go.Scatter(
                    x=pps_df["Time"],
                    y=pps_df["Total PPS"],
                    mode="lines+markers",
                    name="Packets / sec",
                    line=dict(color=COLOR_BLUE, width=2.5, shape="spline"),
                    marker=dict(size=4, color=COLOR_BLUE),
                    fill="tozeroy",
                    fillcolor="rgba(56, 189, 248, 0.14)",
                    hovertemplate="%{y:,} pkt/s<extra></extra>",
                )
            )
            fig_pps.update_xaxes(title_text="Time (HH:MM:SS)", gridcolor=COLOR_BORDER, nticks=8)
            fig_pps.update_yaxes(title_text="Packets / sec", gridcolor=COLOR_BORDER, rangemode="tozero")
            _apply_soc_plot_layout(fig_pps, "Packets Per Second (PPS)")
        st.plotly_chart(fig_pps, width="stretch", key=f"{key_prefix}_pps")

    with r1_c2:
        if pps_df.empty:
            fig_vol = _empty_chart(
                "Traffic Volume & Bandwidth (KB/s)",
                "Start capture to measure live bandwidth",
            )
        else:
            fig_vol = go.Figure()
            fig_vol.add_trace(
                go.Scatter(
                    x=pps_df["Time"],
                    y=pps_df["KB/s"],
                    mode="lines+markers",
                    name="Bandwidth (KB/s)",
                    line=dict(color=COLOR_GREEN, width=2.5, shape="spline"),
                    marker=dict(size=4, color=COLOR_GREEN),
                    fill="tozeroy",
                    fillcolor="rgba(34, 197, 94, 0.14)",
                    hovertemplate="%{y:,.2f} KB/s<extra></extra>",
                )
            )
            fig_vol.update_xaxes(title_text="Time (HH:MM:SS)", gridcolor=COLOR_BORDER, nticks=8)
            fig_vol.update_yaxes(title_text="KB / sec", gridcolor=COLOR_BORDER, rangemode="tozero")
            _apply_soc_plot_layout(fig_vol, "Traffic Volume & Bandwidth (KB/s)")
        st.plotly_chart(fig_vol, width="stretch", key=f"{key_prefix}_bw")

    r2_c1, r2_c2 = st.columns(2)
    with r2_c1:
        non_zero = proto_df[proto_df["Packets"] > 0]
        if non_zero.empty:
            fig_pie = _empty_chart("Protocol Distribution", "No packets captured yet", height=295)
        else:
            fig_pie = px.pie(
                non_zero,
                names="Protocol",
                values="Packets",
                hole=0.55,
                color="Protocol",
                color_discrete_map=PROTOCOL_COLORS,
            )
            fig_pie.update_traces(
                textposition="inside",
                textinfo="percent+label",
                marker=dict(line=dict(color=COLOR_CARD, width=2)),
                hovertemplate="%{label}: %{value:,} packets (%{percent})<extra></extra>",
            )
            _apply_soc_plot_layout(fig_pie, "Protocol Distribution", height=295)
            fig_pie.update_layout(hovermode="closest")
        st.plotly_chart(fig_pie, width="stretch", key=f"{key_prefix}_pie")

    with r2_c2:
        if tcp_udp_df["Packets"].sum() == 0:
            fig_cmp = _empty_chart("TCP vs UDP Comparison", "No TCP or UDP packets captured yet", height=295)
        else:
            tcp_udp_kb = [round(b / 1024.0, 2) for b in tcp_udp_df["Total Bytes"]]
            fig_cmp = go.Figure()
            fig_cmp.add_trace(
                go.Bar(
                    x=tcp_udp_df["Protocol"],
                    y=tcp_udp_df["Packets"],
                    name="Packets",
                    marker_color=[COLOR_BLUE, COLOR_GREEN],
                    text=tcp_udp_df["Packets"],
                    textposition="auto",
                )
            )
            fig_cmp.add_trace(
                go.Bar(
                    x=tcp_udp_df["Protocol"],
                    y=tcp_udp_kb,
                    name="Volume (KB)",
                    marker_color=["rgba(56,189,248,0.45)", "rgba(34,197,94,0.45)"],
                    text=[f"{v:,.1f} KB" for v in tcp_udp_kb],
                    textposition="auto",
                )
            )
            fig_cmp.update_layout(barmode="group")
            fig_cmp.update_xaxes(title_text="Protocol", gridcolor=COLOR_BORDER)
            fig_cmp.update_yaxes(title_text="Count / KB", gridcolor=COLOR_BORDER, rangemode="tozero")
            _apply_soc_plot_layout(fig_cmp, "TCP vs UDP Comparison", height=295)
        st.plotly_chart(fig_cmp, width="stretch", key=f"{key_prefix}_cmp")


def _render_anomaly_panel(analyzer: PacketAnalyzer, is_capturing: bool) -> dict[str, Any]:
    """Render the explainable anomaly status banner and professional investigation panels."""
    thresholds: AnomalyThresholds = st.session_state.anomaly_thresholds
    assessment = analyzer.evaluate_traffic_anomalies(thresholds=thresholds, is_capturing=is_capturing)
    status = assessment["overall_status"]
    alerts: list[dict[str, Any]] = assessment.get("alerts", [])

    severity_styles = {
        "High": ("anomaly-alert", COLOR_CRITICAL, "alert", "sev-high"),
        "Medium": ("anomaly-elevated", COLOR_WARNING, "alert", "sev-medium"),
        "Low": ("anomaly-low", "#38BDF8", "alert", "sev-low"),
        "Informational": ("anomaly-info", COLOR_BLUE, "info", "sev-info"),
    }

    if status in severity_styles:
        card_cls, color, icon_name, _ = severity_styles[status]
        badge = f"POTENTIALLY SUSPICIOUS ACTIVITY — {status.upper()} SEVERITY"
    else:
        card_cls, color, icon_name = "anomaly-normal", COLOR_GREEN, "shield"
        badge = "NORMAL TRAFFIC PROFILE"

    _render_html(
        f'<div class="anomaly-card {card_cls}">'
        f'<div class="anomaly-title" style="color:{color};">'
        f'{lucide_icon(icon_name, 16, color)}'
        f'<span>{badge} ({len(alerts)} Active Alert(s))</span>'
        f"</div>"
        f'<p class="anomaly-desc">{html.escape(assessment["summary"])}</p>'
        f"</div>"
    )

    if alerts:
        _render_section_heading("Investigation Panel — Triggered Alerts", "alert", COLOR_WARNING)
        for alert in alerts:
            sev = alert["severity"]
            border_cls, sev_color, sev_icon, sev_badge_cls = severity_styles.get(
                sev, ("anomaly-info", COLOR_BLUE, "info", "sev-info")
            )

            dst_ips = alert["destination_ips"]
            dst_ip_preview = ", ".join(dst_ips[:4]) + (f" (+{len(dst_ips) - 4} more)" if len(dst_ips) > 4 else "")
            if not dst_ip_preview:
                dst_ip_preview = "-"

            dst_ports = alert["destination_ports"]
            port_preview = ", ".join(str(p) for p in dst_ports[:8]) + (
                f" (+{len(dst_ports) - 8} more)" if len(dst_ports) > 8 else ""
            )
            if not port_preview:
                port_preview = "-"

            steps_html = "".join(f"<li>{html.escape(step)}</li>" for step in alert["recommended_steps"])
            unique_port_text = f"{alert['unique_port_count']:,}"
            explanation_text = html.escape(alert.get("explanation", ""))

            _render_html(
                f'<div class="inv-panel {border_cls}">'
                f'<div class="inv-header">'
                f'<div class="inv-title">{lucide_icon(sev_icon, 16, sev_color)}<span>{html.escape(alert["alert_name"])}</span></div>'
                f'<div class="inv-badges">'
                f'<span class="sev-badge {sev_badge_cls}">Severity: {html.escape(sev)}</span>'
                f'<span class="inv-time">{lucide_icon("clock", 12, COLOR_SECONDARY)} Detected: {html.escape(alert["detection_time"])}</span>'
                f"</div>"
                f"</div>"
                f'<div class="inv-grid">'
                f'<div class="inv-field"><div class="inv-field-label">Triggered Rule</div><div class="inv-field-val">{html.escape(alert["triggered_rule"])}</div></div>'
                f'<div class="inv-field"><div class="inv-field-label">Source IP</div><div class="inv-field-val">{html.escape(alert["source_ip"])}</div></div>'
                f'<div class="inv-field"><div class="inv-field-label">Destination IP(s)</div><div class="inv-field-val">{html.escape(dst_ip_preview)}</div></div>'
                f'<div class="inv-field"><div class="inv-field-label">Observed Value</div><div class="inv-field-val">{html.escape(alert["observed_value"])} (Unique Ports: {unique_port_text})</div></div>'
                f'<div class="inv-field"><div class="inv-field-label">Destination Ports</div><div class="inv-field-val">{html.escape(port_preview)}</div></div>'
                f'<div class="inv-field"><div class="inv-field-label">Required Threshold</div><div class="inv-field-val">{html.escape(alert["threshold"])}</div></div>'
                f"</div>"
                f'<div class="inv-evidence"><strong>Evidence:</strong> {html.escape(alert["evidence"])}'
                f'<br><span style="color:{COLOR_SECONDARY};"><strong>Explanation:</strong> {explanation_text}</span></div>'
                f'<div class="inv-steps-title">Recommended Investigation Steps</div>'
                f'<ol class="inv-steps">{steps_html}</ol>'
                f"</div>"
            )

            with st.expander(
                f"Evidence Details — {alert['triggered_rule']} ({alert['source_ip']})",
                expanded=False,
            ):
                details = alert["details"]
                d1, d2 = st.columns(2)
                with d1:
                    st.markdown(f"**Observed Metric:** `{details.get('observed_metric', alert['observed_value'])}`")
                    st.markdown(f"**Configured Threshold:** `{details.get('configured_threshold', alert['threshold'])}`")
                    st.markdown(f"**Evaluation Window:** `{details.get('window_seconds', 60)} seconds`")
                    st.markdown(f"**Matching Metadata Packets:** `{details.get('sample_packet_count', 0):,}`")
                with d2:
                    all_dsts = details.get("all_destination_ips", [])
                    all_ports = details.get("all_destination_ports", [])
                    st.markdown(f"**All Destination IPs ({len(all_dsts)}):** `{', '.join(all_dsts) if all_dsts else 'None'}`")
                    st.markdown(
                        f"**All Destination Ports ({len(all_ports)}):** "
                        f"`{', '.join(str(p) for p in all_ports) if all_ports else 'None'}`"
                    )
                    recent_ts = details.get("recent_timestamps", [])
                    if recent_ts:
                        st.markdown(f"**Sample Packet Timestamps:** `{', '.join(recent_ts)}`")

    with st.expander(
        "View All Heuristic Rules & Thresholds",
        expanded=False,
    ):
        st.caption(
            "Rules evaluate L3/L4 metadata only and never automatically classify activity as malicious. "
            "Severity tiers: Informational, Low, Medium, High."
        )
        st.dataframe(pd.DataFrame(assessment["rules"]), width="stretch", hide_index=True)

    return assessment


def _render_top_ips_and_recent_activity(analyzer: PacketAnalyzer) -> None:
    """Render Top Source IPs, Top Destination IPs, and Recent Activity side-by-side."""
    _render_section_heading("Endpoint Intelligence & Recent Activity", "network", COLOR_BLUE)
    top_src, top_dst = analyzer.get_top_talkers(limit=7)
    recent_records = analyzer.get_recent_records(limit=7)

    c_src, c_dst, c_act = st.columns([1.0, 1.0, 1.15])

    with c_src:
        st.markdown("**Top Source IPs**")
        if top_src.empty:
            _render_html(
                f'<div class="empty-card">{lucide_icon("network", 22, COLOR_SECONDARY)}'
                '<div class="empty-card-title">No Source IPs Yet</div>'
                "Observed source addresses will appear here during capture.</div>"
            )
        else:
            st.dataframe(
                top_src[["Source IP", "Packets", "Volume", "Share (%)"]],
                width="stretch",
                hide_index=True,
                height=265,
                column_config={
                    "Packets": st.column_config.NumberColumn("Packets", format="%d"),
                    "Share (%)": st.column_config.NumberColumn("Share %", format="%.1f%%"),
                },
            )

    with c_dst:
        st.markdown("**Top Destination IPs**")
        if top_dst.empty:
            _render_html(
                f'<div class="empty-card">{lucide_icon("network", 22, COLOR_SECONDARY)}'
                '<div class="empty-card-title">No Destination IPs Yet</div>'
                "Observed target addresses will appear here during capture.</div>"
            )
        else:
            st.dataframe(
                top_dst[["Destination IP", "Packets", "Volume", "Share (%)"]],
                width="stretch",
                hide_index=True,
                height=265,
                column_config={
                    "Packets": st.column_config.NumberColumn("Packets", format="%d"),
                    "Share (%)": st.column_config.NumberColumn("Share %", format="%.1f%%"),
                },
            )

    with c_act:
        st.markdown("**Recent Activity**")
        if not recent_records:
            _render_html(
                f'<div class="empty-card">{lucide_icon("activity", 22, COLOR_SECONDARY)}'
                '<div class="empty-card-title">Awaiting Live Packets</div>'
                "Click <strong>Start Capture</strong> to stream recent metadata events.</div>"
            )
        else:
            rows_html = []
            for row in recent_records:
                proto = str(row["Protocol"])
                p_color = PROTOCOL_COLORS.get(proto, COLOR_OTHER)
                src = html.escape(str(row["Source IP"]))
                dst = html.escape(str(row["Destination IP"]))
                dp = html.escape(str(row["Destination Port"]))
                port_suffix = f":{dp}" if dp != "-" else ""
                ts = html.escape(str(row["Timestamp"]))
                sz = int(row["Packet Size (Bytes)"])
                rows_html.append(
                    f'<div class="activity-row">'
                    f'<span class="proto-tag" style="background:{p_color}22;color:{p_color};border:1px solid {p_color}55;">{proto}</span>'
                    f'<span class="activity-flow">{src} &rarr; {dst}{port_suffix}</span>'
                    f'<span class="activity-meta">{sz} B &bull; {ts}</span>'
                    f"</div>"
                )
            _render_html(f'<div class="activity-card">{"".join(rows_html)}</div>')


def _render_packet_explorer(analyzer: PacketAnalyzer, key_prefix: str, paginated: bool = True) -> pd.DataFrame:
    """Render searchable, filterable, paginated Packet Explorer with CSV export."""
    _render_section_heading("Packet Explorer", "search", COLOR_BLUE)

    c1, c2, c3, c4 = st.columns([1.4, 1.15, 1.15, 0.7])
    with c1:
        selected_protocols = st.multiselect(
            "Protocol Filter",
            options=list(PROTOCOL_CATEGORIES),
            default=list(PROTOCOL_CATEGORIES),
            key=f"{key_prefix}_proto",
            help="Filter packets by transport or network protocol.",
        )
    with c2:
        ip_query = st.text_input(
            "Source or Destination IP",
            placeholder="e.g. 192.168.1.5 or 8.8.8.8",
            key=f"{key_prefix}_ip",
            help="Match partial or full IP addresses in Source IP or Destination IP.",
        )
    with c3:
        search_query = st.text_input(
            "Search Metadata",
            placeholder="Search port, IP, timestamp, size...",
            key=f"{key_prefix}_search",
            help="Case-insensitive search across all packet metadata columns.",
        )
    with c4:
        page_size = st.selectbox(
            "Rows / Page" if paginated else "Max Rows",
            options=[25, 50, 100, 250],
            index=0 if not paginated else 1,
            key=f"{key_prefix}_page_size",
        )

    raw_df = analyzer.get_dataframe(newest_first=True)
    filtered_df = filter_packets(
        raw_df,
        protocols=selected_protocols,
        ip_query=ip_query,
        search_query=search_query,
    )

    total_matches = len(filtered_df)
    if paginated:
        total_pages = max(1, math.ceil(total_matches / page_size))
        page_input_key = f"{key_prefix}_page_input"
        if page_input_key not in st.session_state:
            st.session_state[page_input_key] = max(1, min(total_pages, int(st.session_state.explorer_page)))
        else:
            st.session_state[page_input_key] = max(1, min(total_pages, int(st.session_state[page_input_key])))
        st.session_state.explorer_page = int(st.session_state[page_input_key])

        def _go_prev() -> None:
            new_p = max(1, int(st.session_state[page_input_key]) - 1)
            st.session_state[page_input_key] = new_p
            st.session_state.explorer_page = new_p

        def _go_next() -> None:
            new_p = min(total_pages, int(st.session_state[page_input_key]) + 1)
            st.session_state[page_input_key] = new_p
            st.session_state.explorer_page = new_p

        def _sync_page_input() -> None:
            st.session_state.explorer_page = int(st.session_state[page_input_key])

        p_info, p_prev, p_num, p_next, p_csv = st.columns([2.1, 0.7, 0.9, 0.7, 1.3], vertical_alignment="center")
        with p_info:
            st.caption(
                f"Matched **{total_matches:,}** packets (of **{len(raw_df):,}** buffered) &bull; "
                f"Page **{st.session_state.explorer_page}** of **{total_pages}**"
            )
        with p_prev:
            st.button(
                "Previous",
                key=f"{key_prefix}_prev",
                width="stretch",
                disabled=st.session_state.explorer_page <= 1,
                on_click=_go_prev,
            )
        with p_num:
            st.number_input(
                "Page",
                min_value=1,
                max_value=total_pages,
                step=1,
                label_visibility="collapsed",
                key=page_input_key,
                on_change=_sync_page_input,
            )
        with p_next:
            st.button(
                "Next",
                key=f"{key_prefix}_next",
                width="stretch",
                disabled=st.session_state.explorer_page >= total_pages,
                on_click=_go_next,
            )
        with p_csv:
            st.download_button(
                label="Export Filtered CSV",
                data=filtered_df.to_csv(index=False).encode("utf-8"),
                file_name=f"netsleuth_packets_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
                width="stretch",
                disabled=filtered_df.empty,
                key=f"{key_prefix}_dl_csv",
            )

        start_idx = (st.session_state.explorer_page - 1) * page_size
        display_df = filtered_df.iloc[start_idx : start_idx + page_size]
    else:
        c_cap, c_dl = st.columns([3.2, 1.0], vertical_alignment="center")
        with c_cap:
            st.caption(
                f"Showing latest **{min(total_matches, page_size):,}** of **{total_matches:,}** matching packets."
            )
        with c_dl:
            st.download_button(
                label="Export CSV",
                data=filtered_df.to_csv(index=False).encode("utf-8"),
                file_name=f"netsleuth_packets_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
                width="stretch",
                disabled=filtered_df.empty,
                key=f"{key_prefix}_dl_csv_compact",
            )
        display_df = filtered_df.head(page_size)

    if display_df.empty:
        _render_html(
            f'<div class="empty-card">{lucide_icon("search", 22, COLOR_SECONDARY)}'
            '<div class="empty-card-title">No Matching Packet Metadata</div>'
            "Start packet capture or adjust your active protocol and IP filters.</div>"
        )
    else:
        st.dataframe(
            display_df,
            width="stretch",
            hide_index=True,
            height=370 if paginated else 290,
            column_config={
                "Timestamp": st.column_config.TextColumn("Timestamp", width="small"),
                "Source IP": st.column_config.TextColumn("Source IP", width="medium"),
                "Destination IP": st.column_config.TextColumn("Destination IP", width="medium"),
                "Protocol": st.column_config.TextColumn("Protocol", width="small"),
                "Source Port": st.column_config.TextColumn("Src Port", width="small"),
                "Destination Port": st.column_config.TextColumn("Dst Port", width="small"),
                "Packet Size (Bytes)": st.column_config.NumberColumn("Size (Bytes)", format="%d"),
            },
        )

    return filtered_df


def _render_reports_and_exports(analyzer: PacketAnalyzer, filtered_df: pd.DataFrame) -> None:
    """Render CSV metadata exports and downloadable Markdown session reports."""
    _render_section_heading("Reports & Exports", "file", COLOR_BLUE)
    st.info(
        "Metadata-Only Compliance: Exported CSVs and session reports contain packet header metadata "
        "and aggregate statistics exclusively. Packet payloads are never captured or exported."
    )

    full_df = analyzer.get_dataframe(newest_first=True)
    scope = st.radio(
        "CSV Export Scope",
        options=["All Buffered Packets", "Currently Filtered Packets"],
        horizontal=True,
        key="export_scope_radio",
    )
    target_df = full_df if scope == "All Buffered Packets" else filtered_df

    col_csv, col_rep = st.columns(2)
    with col_csv:
        st.markdown("**Packet Metadata CSV Export**")
        if st.button("Save Metadata CSV", key="save_csv_btn", width="stretch", disabled=target_df.empty):
            saved_path, csv_bytes = export_to_csv(target_df, output_dir=CAPTURES_DIR, prefix="netsleuth_capture")
            st.session_state.last_csv_export = (str(saved_path), csv_bytes, saved_path.name)
            st.success(f"Saved `{saved_path.name}` ({len(target_df):,} rows) to captures/.")

        if st.session_state.last_csv_export is not None:
            _, csv_bytes, file_name = st.session_state.last_csv_export
            st.download_button(
                label=f"Download {file_name}",
                data=csv_bytes,
                file_name=file_name,
                mime="text/csv",
                width="stretch",
                key="dl_saved_csv_btn",
            )
        elif not target_df.empty:
            st.download_button(
                label="Download Metadata CSV",
                data=target_df.to_csv(index=False).encode("utf-8"),
                file_name="netsleuth_capture_metadata.csv",
                mime="text/csv",
                width="stretch",
                key="dl_quick_csv_btn",
            )

    with col_rep:
        st.markdown("**SOC Session Summary Report**")
        if st.button("Generate Session Report", key="gen_report_btn", width="stretch", disabled=full_df.empty):
            report_mode = (
                "Cloud Demo Mode (Simulated Packet Data)"
                if IS_DEMO_MODE
                else "Live Capture (Real Network Traffic)"
            )
            report_prefix = "netsleuth_demo_report" if IS_DEMO_MODE else "netsleuth_report"
            report_path, report_text = generate_session_report(
                analyzer=analyzer,
                interface_label=_get_selected_interface_label(),
                mode_label=report_mode,
                output_dir=REPORTS_DIR,
                prefix=report_prefix,
                thresholds=st.session_state.anomaly_thresholds,
            )
            st.session_state.last_report_export = (str(report_path), report_text, report_path.name)
            st.success(f"Generated `{report_path.name}` in reports/.")

        if st.session_state.last_report_export is not None:
            _, report_text, report_name = st.session_state.last_report_export
            st.download_button(
                label=f"Download {report_name}",
                data=report_text.encode("utf-8"),
                file_name=report_name,
                mime="text/markdown",
                width="stretch",
                key="dl_report_btn",
            )
            with st.expander("Preview Session Report", expanded=True):
                st.markdown(report_text)


def _render_settings_page(sniffer: CaptureEngine, is_capturing: bool) -> None:
    """Render system diagnostics, Npcap status, and explainable anomaly rule thresholds."""
    _render_section_heading("System & Capture Diagnostics", "settings", COLOR_BLUE)
    if is_capturing:
        st.info("Live packet capture is active. Adapter selection is locked until capture stops.")

    env_ok, env_msg = check_capture_environment()
    if env_ok:
        st.success(f"Capture Environment Ready: {env_msg}")
    else:
        st.error(f"Capture Environment Issue: {env_msg}")

    if sniffer.last_error:
        st.warning(f"Most Recent Sniffer Notice: {sniffer.last_error}")

    ifaces: list[NetworkInterface] = st.session_state.interfaces
    if ifaces:
        dev_col_name = "Simulated Device ID" if IS_DEMO_MODE else "Scapy Device ID"
        iface_df = pd.DataFrame(
            [
                {
                    "Adapter Name": i.name,
                    "Description": i.description or "-",
                    "IP Address": i.ip_address or "None",
                    dev_col_name: i.device_name,
                }
                for i in ifaces
            ]
        )
        st.dataframe(iface_df, width="stretch", hide_index=True)
    else:
        st.error("No network interfaces detected. Verify Windows Npcap and adapter drivers.")

    _render_section_heading("Explainable Anomaly Rule Thresholds", "alert", COLOR_WARNING)
    cur: AnomalyThresholds = st.session_state.anomaly_thresholds
    t1, t2, t3 = st.columns(3)
    with t1:
        elevated_pps = st.number_input("Low PPS Threshold (pkt/s)", 20, 10000, cur.elevated_pps, 25, key="set_epps")
        high_pps = st.number_input("High PPS Threshold (pkt/s)", 50, 20000, cur.high_pps, 50, key="set_hpps")
    with t2:
        elevated_kbps = st.number_input("Low Bandwidth Threshold (KB/s)", 64, 100000, int(cur.elevated_kbps), 64, key="set_ekbps")
        high_kbps = st.number_input("High Bandwidth Threshold (KB/s)", 128, 200000, int(cur.high_kbps), 128, key="set_hkbps")
    with t3:
        port_fanout = st.number_input("Port Fan-Out Low (unique ports)", 5, 500, cur.port_fanout_threshold, 5, key="set_fanout")
        fanout_window = st.number_input("Fan-Out Window (seconds)", 10, 300, cur.fanout_window_seconds, 10, key="set_fwin")
        icmp_pps = st.number_input("ICMP Burst Low (pkt/s)", 5, 1000, cur.icmp_pps_threshold, 5, key="set_icmp")

    eff_high_pps = max(int(high_pps), int(elevated_pps) + 2)
    eff_med_pps = int(round((int(elevated_pps) + eff_high_pps) / 2.0))
    eff_high_kbps = max(int(high_kbps), int(elevated_kbps) + 2)
    eff_med_kbps = round((int(elevated_kbps) + eff_high_kbps) / 2.0, 1)
    st.session_state.anomaly_thresholds = AnomalyThresholds(
        elevated_pps=int(elevated_pps),
        high_pps=eff_high_pps,
        elevated_kbps=float(elevated_kbps),
        high_kbps=float(eff_high_kbps),
        port_fanout_threshold=int(port_fanout),
        fanout_window_seconds=int(fanout_window),
        icmp_pps_threshold=int(icmp_pps),
    )
    st.caption(
        f"Active tiers — PPS: Low >= {int(elevated_pps):,}, Med >= {eff_med_pps:,}, High >= {eff_high_pps:,} | "
        f"Bandwidth: Low >= {int(elevated_kbps):,}, Med >= {eff_med_kbps:,.1f}, High >= {eff_high_kbps:,} KB/s | "
        f"Fan-Out & ICMP: Med = 1.5x Low, High = 2x Low. Heuristic alerts do not confirm an attack."
    )

    _render_section_heading("Engine Telemetry", "layers", COLOR_BLUE)
    st.caption(
        f"Bounded buffer capacity: {DEFAULT_BUFFER_SIZE:,} packets • Queue drops: {sniffer.dropped_packets:,}"
    )


def _render_about_page() -> None:
    """Render project architecture, privacy guarantees, and stack overview."""
    _render_section_heading("About NetSleuth", "info", COLOR_BLUE)
    st.markdown(
        textwrap.dedent(
            """
            **NETSLEUTH — Live Network Traffic Analyzer** is an enterprise-inspired cybersecurity telemetry console
            developed for the **CodeAlpha Cybersecurity Internship**.

            #### Architecture & Data Pipeline
            1. **Background Capture (`sniffer.py`)**: Scapy `AsyncSniffer` captures live frames from the chosen
               network adapter and extracts strictly sanitized L2/L3/L4 header metadata into a thread-safe `queue.Queue`.
            2. **Bounded Analytics Engine (`analyzer.py`)**: `PacketAnalyzer` drains the queue on the UI thread into
               a fixed-capacity `collections.deque` (`5,000` records) and computes PPS, bandwidth (`KB/s`), protocol
               distribution, top talkers, and explainable threshold heuristics.
            3. **SOC Dashboard (`app.py`)**: Streamlit + Plotly render real-time dark-mode visualizations with
               1-second auto-refreshing fragments (`@st.fragment(run_every=1)`).

            #### Execution Modes
            - **Local Capture Mode (`NETSLEUTH_DEMO_MODE` unset/false):** Captures real live packet metadata from host adapters via Scapy `AsyncSniffer` and Npcap/libpcap.
            - **Cloud Demo Mode (`NETSLEUTH_DEMO_MODE=true`):** Uses simulated network packet metadata (`demo_simulator.py`) without importing or executing Scapy, enabling full dashboard demonstrations on Streamlit Community Cloud.

            #### Privacy & Integrity Commitments
            - **Metadata-Only Inspection:** Never reads, stores, logs, or exports `Raw` payloads, credentials, or user data.
            - **Transparent Labeling:** Cloud Demo Mode explicitly displays `DEMO MODE – SIMULATED DATA`; Local Mode uses real captured traffic only.
            - **Evidence-Based Anomaly Rules:** Normal traffic is never labeled malicious without measurable threshold evidence.

            #### Technology Stack
            `Python` &bull; `Scapy` &bull; `Streamlit` &bull; `Plotly` &bull; `Pandas`
            """
        ).strip()
    )


def _render_page_content(nav_page: str) -> None:
    """Drain live metadata queue and render the selected navigation page."""
    sniffer: CaptureEngine = st.session_state.sniffer
    analyzer: PacketAnalyzer = st.session_state.live_analyzer

    analyzer.drain_queue(sniffer.packet_queue)

    if st.session_state.is_capturing and not sniffer.is_running:
        st.session_state.is_capturing = False
        if sniffer.last_error:
            st.session_state.status_notice = ("error", sniffer.last_error)
        st.rerun()

    is_capturing = st.session_state.is_capturing
    has_ifaces = bool(st.session_state.interfaces)
    duration_str = _get_capture_duration_str(sniffer, analyzer, is_capturing)
    metrics = analyzer.get_metrics(is_capturing=is_capturing)
    anomaly_preview = analyzer.evaluate_traffic_anomalies(
        thresholds=st.session_state.anomaly_thresholds,
        is_capturing=is_capturing,
    )

    _render_top_bar(is_capturing=is_capturing)

    if IS_DEMO_MODE:
        _render_html(
            f'<div class="ns-demo-banner">'
            f'{lucide_icon("alert", 16, COLOR_WARNING)}'
            f"<span><strong>DEMO MODE &ndash; SIMULATED DATA:</strong> Displaying simulated packet metadata "
            f"for cloud demonstration. Real host packet capture via Scapy is disabled in this environment; "
            f"run NetSleuth locally for live network traffic monitoring.</span>"
            f"</div>"
        )

    if st.session_state.status_notice:
        level, msg = st.session_state.status_notice
        if level == "error":
            st.error(msg)
        elif level == "warning":
            st.warning(msg)
        else:
            st.success(msg)

    if nav_page == "Dashboard":
        _render_capture_controls(is_capturing=is_capturing, has_ifaces=has_ifaces, show_hero=True)
        _render_primary_kpis(metrics, duration_str, anomaly_preview["overall_status"])
        _render_anomaly_panel(analyzer, is_capturing=is_capturing)
        _render_section_heading("Traffic Telemetry & Protocol Analytics", "chart", COLOR_BLUE)
        _render_core_charts(analyzer, is_capturing=is_capturing, key_prefix="dash")
        _render_top_ips_and_recent_activity(analyzer)
        _render_packet_explorer(analyzer, key_prefix="dash_tbl", paginated=False)

    elif nav_page == "Live Monitoring":
        _render_capture_controls(is_capturing=is_capturing, has_ifaces=has_ifaces, show_hero=True)
        _render_primary_kpis(metrics, duration_str, anomaly_preview["overall_status"])
        _render_anomaly_panel(analyzer, is_capturing=is_capturing)
        _render_section_heading("Real-Time Throughput & Protocol Stream", "activity", COLOR_GREEN)
        _render_core_charts(analyzer, is_capturing=is_capturing, key_prefix="live_mon")
        _render_top_ips_and_recent_activity(analyzer)

    elif nav_page == "Packet Explorer":
        _render_capture_controls(is_capturing=is_capturing, has_ifaces=has_ifaces, show_hero=False)
        _render_primary_kpis(metrics, duration_str, anomaly_preview["overall_status"])
        _render_packet_explorer(analyzer, key_prefix="explorer", paginated=True)

    elif nav_page == "Traffic Analytics":
        _render_capture_controls(is_capturing=is_capturing, has_ifaces=has_ifaces, show_hero=False)
        _render_primary_kpis(metrics, duration_str, anomaly_preview["overall_status"])
        _render_anomaly_panel(analyzer, is_capturing=is_capturing)
        _render_section_heading("Protocol & Throughput Analytics", "chart", COLOR_BLUE)
        _render_core_charts(analyzer, is_capturing=is_capturing, key_prefix="analytics")

        c_left, c_right = st.columns([1.2, 1.0])
        with c_left:
            pps_df = analyzer.get_pps_timeline(is_capturing=is_capturing, window_seconds=60)
            if pps_df.empty:
                fig_multi = _empty_chart("Per-Protocol Rate Breakdown", "Awaiting captured packets")
            else:
                fig_multi = go.Figure()
                for col_name, label, color in (
                    ("TCP PPS", "TCP", COLOR_BLUE),
                    ("UDP PPS", "UDP", COLOR_GREEN),
                    ("ICMP PPS", "ICMP", COLOR_WARNING),
                    ("Other PPS", "Other", COLOR_OTHER),
                ):
                    fig_multi.add_trace(
                        go.Scatter(
                            x=pps_df["Time"],
                            y=pps_df[col_name],
                            mode="lines",
                            name=label,
                            line=dict(color=color, width=2),
                        )
                    )
                fig_multi.update_xaxes(title_text="Time", gridcolor=COLOR_BORDER, nticks=8)
                fig_multi.update_yaxes(title_text="Packets / sec", gridcolor=COLOR_BORDER, rangemode="tozero")
                _apply_soc_plot_layout(fig_multi, "Per-Protocol Packet Rate", height=300)
            st.plotly_chart(fig_multi, width="stretch", key="analytics_multi_pps")
        with c_right:
            st.markdown("**Protocol Distribution Breakdown**")
            proto_df = analyzer.get_protocol_distribution()
            st.dataframe(
                proto_df[["Protocol", "Packets", "Share (%)", "Volume", "Avg Size (B)"]],
                width="stretch",
                hide_index=True,
                height=270,
                column_config={
                    "Packets": st.column_config.NumberColumn("Packets", format="%d"),
                    "Share (%)": st.column_config.NumberColumn("Share %", format="%.1f%%"),
                    "Avg Size (B)": st.column_config.NumberColumn("Avg B", format="%.1f"),
                },
            )
        _render_top_ips_and_recent_activity(analyzer)

    elif nav_page == "Reports & Exports":
        _render_capture_controls(is_capturing=is_capturing, has_ifaces=has_ifaces, show_hero=False)
        _render_primary_kpis(metrics, duration_str, anomaly_preview["overall_status"])
        filtered_df = _render_packet_explorer(analyzer, key_prefix="rep_tbl", paginated=True)
        _render_reports_and_exports(analyzer, filtered_df=filtered_df)

    elif nav_page == "Settings":
        _render_settings_page(sniffer=sniffer, is_capturing=is_capturing)

    elif nav_page == "About Project":
        _render_about_page()


@st.fragment(run_every=1)
def _render_live_auto_fragment(nav_page: str) -> None:
    """1-second auto-refreshing fragment active during live packet capture."""
    _render_page_content(nav_page=nav_page)


def main() -> None:
    st.set_page_config(
        page_title="NETSLEUTH — Network Intelligence Center",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    _render_html(SOC_CSS)
    _init_session_state()

    sniffer: CaptureEngine = st.session_state.sniffer
    analyzer: PacketAnalyzer = st.session_state.live_analyzer

    with st.sidebar:
        _render_html(
            f'<div style="display:flex;align-items:center;gap:0.55rem;margin-bottom:0.15rem;">'
            f'{lucide_icon("shield", 21, COLOR_BLUE)}'
            f'<span style="font-size:1.12rem;font-weight:800;letter-spacing:0.06em;color:{COLOR_TEXT};">NETSLEUTH</span>'
            f"</div>"
        )
        st.caption("Enterprise SOC Traffic Telemetry")

        if IS_DEMO_MODE:
            demo_state = "LIVE SIMULATION" if st.session_state.is_capturing else "READY"
            elapsed = _get_capture_duration_str(sniffer, analyzer, st.session_state.is_capturing)
            _render_html(
                f'<div class="sidebar-status-box sidebar-status-idle" style="border-color:{COLOR_WARNING}66;">'
                f'<strong style="color:{COLOR_WARNING};">{lucide_icon("alert", 13, COLOR_WARNING)} DEMO MODE &ndash; SIMULATED DATA</strong><br>'
                f"Stream: <strong>{demo_state}</strong> &bull; Elapsed: <strong>{elapsed}</strong>"
                f"</div>"
            )
        elif st.session_state.is_capturing:
            elapsed = _get_capture_duration_str(sniffer, analyzer, True)
            _render_html(
                f'<div class="sidebar-status-box sidebar-status-live">'
                f'<strong>{lucide_icon("radio", 13, COLOR_GREEN)} LIVE MONITORING</strong><br>'
                f"Elapsed: <strong>{elapsed}</strong> &bull; Drops: <strong>{sniffer.dropped_packets:,}</strong>"
                f"</div>"
            )
        else:
            _render_html(
                f'<div class="sidebar-status-box sidebar-status-idle">'
                f'<strong>{lucide_icon("lock", 13, COLOR_SECONDARY)} STANDBY</strong><br>'
                "Select an adapter below, then start capture on the dashboard."
                "</div>"
            )

        nav_page = st.radio("Navigation", options=NAV_PAGES, index=0)

        st.divider()
        st.markdown("**Network Interface**")
        ifaces: list[NetworkInterface] = st.session_state.interfaces
        if st.button(
            "Refresh Interfaces",
            key="sidebar_refresh_btn",
            width="stretch",
            disabled=st.session_state.is_capturing,
        ):
            st.session_state.interfaces = list_network_interfaces()
            ifaces = st.session_state.interfaces
            if ifaces and st.session_state.selected_iface_device not in {i.device_name for i in ifaces}:
                st.session_state.selected_iface_device = ifaces[0].device_name
            st.rerun()

        if ifaces:
            short_label_map = {
                i.device_name: f"{i.name} • {i.ip_address or 'No IP'}"
                for i in ifaces
            }
            devices = [i.device_name for i in ifaces]
            current_idx = (
                devices.index(st.session_state.selected_iface_device)
                if st.session_state.selected_iface_device in devices
                else 0
            )
            chosen_device = st.selectbox(
                "Select Adapter",
                options=devices,
                format_func=lambda dev: short_label_map.get(dev, str(dev)),
                index=current_idx,
                disabled=st.session_state.is_capturing,
                help="Choose the host network adapter for live metadata capture.",
            )
            st.session_state.selected_iface_device = chosen_device
            selected_iface = _get_selected_interface()
            if selected_iface and selected_iface.description:
                st.caption(f"Adapter: {selected_iface.description}")
        else:
            st.error("No network interfaces detected.")

        st.divider()
        st.markdown("**Session Controls**")
        if IS_DEMO_MODE and hasattr(sniffer, "trigger_simulated_fanout_burst"):
            if st.button(
                "Simulate Fan-Out Event",
                key="sidebar_demo_burst_btn",
                width="stretch",
                help="Inject a simulated 24-port fan-out burst to preview the anomaly Investigation Panel.",
            ):
                pushed = sniffer.trigger_simulated_fanout_burst(port_count=24)
                analyzer.drain_queue(sniffer.packet_queue)
                st.session_state.status_notice = (
                    "warning",
                    f"Simulated {pushed} fan-out packets (DEMO MODE – SIMULATED DATA).",
                )
                st.rerun()

        if st.button(
            "Clear Session Buffer",
            key="sidebar_clear_btn",
            width="stretch",
            disabled=st.session_state.is_capturing,
            help="Reset buffered packet rows, charts, and counters.",
        ):
            analyzer.reset()
            sniffer.clear_queue()
            st.session_state.last_csv_export = None
            st.session_state.last_report_export = None
            st.session_state.explorer_page = 1
            for k in list(st.session_state.keys()):
                if str(k).endswith("_page_input"):
                    del st.session_state[k]
            st.session_state.status_notice = ("success", "Session buffer and metrics cleared.")
            st.rerun()

        st.caption(
            f"Buffer Cap: {DEFAULT_BUFFER_SIZE:,} packets\n\n"
            "Refresh: 1.0s during capture\n\n"
            "Privacy: Headers only (no payloads)"
        )

    live_auto_pages = {"Dashboard", "Live Monitoring"}
    if st.session_state.is_capturing and nav_page in live_auto_pages:
        _render_live_auto_fragment(nav_page=nav_page)
    else:
        _render_page_content(nav_page=nav_page)


if __name__ == "__main__":
    main()
