"""Modern Cyber-Ops Command Center styling for Streamlit."""

from __future__ import annotations

import streamlit as st

SOC_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;600&display=swap');

    :root {
        --bg-primary: #050912;
        --bg-secondary: #0a1222;
        --bg-card: rgba(13, 23, 42, 0.85);
        --border-subtle: rgba(56, 189, 248, 0.18);
        --accent-blue: #3b82f6;
        --accent-cyan: #06b6d4;
        --text-primary: #f1f5f9;
        --text-muted: #94a3b8;
    }

    html, body, [class*="css"] {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    }

    code, pre {
        font-family: 'JetBrains Mono', monospace !important;
    }

    .stApp {
        background:
            radial-gradient(circle at 15% 10%, rgba(6, 182, 212, 0.08) 0%, transparent 45%),
            radial-gradient(circle at 85% 20%, rgba(37, 99, 235, 0.10) 0%, transparent 45%),
            linear-gradient(180deg, #050912 0%, #070e1c 100%);
        color: var(--text-primary);
    }

    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #060b16 0%, #091224 100%) !important;
        border-right: 1px solid rgba(56, 189, 248, 0.16);
    }

    div[data-testid="stMetric"] {
        background: linear-gradient(160deg, rgba(15, 27, 49, 0.92), rgba(9, 17, 33, 0.96));
        border: 1px solid rgba(56, 189, 248, 0.22);
        border-top: 3px solid #06b6d4;
        border-radius: 12px;
        padding: 14px 16px;
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.4);
        transition: transform 0.15s ease, border-color 0.15s ease;
    }

    div[data-testid="stMetric"]:hover {
        transform: translateY(-2px);
        border-color: rgba(34, 211, 238, 0.55);
    }

    div[data-testid="stMetric"] label {
        color: #38bdf8 !important;
        font-weight: 600 !important;
        font-size: 0.80rem !important;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }

    div[data-testid="stMetricValue"] {
        color: #f8fafc !important;
        font-weight: 700 !important;
        font-size: 1.75rem !important;
    }

    .soc-banner {
        background: linear-gradient(90deg, rgba(6, 182, 212, 0.14), rgba(37, 99, 235, 0.12));
        border: 1px solid rgba(34, 211, 238, 0.4);
        border-left: 4px solid #22d3ee;
        border-radius: 10px;
        padding: 12px 18px;
        margin-bottom: 18px;
        backdrop-filter: blur(8px);
    }

    .soc-card {
        background: var(--bg-card);
        border: 1px solid var(--border-subtle);
        border-radius: 12px;
        padding: 16px 18px;
        margin-bottom: 12px;
        box-shadow: 0 6px 18px rgba(0, 0, 0, 0.28);
        backdrop-filter: blur(8px);
    }

    .pulse-dot {
        display: inline-block;
        width: 9px;
        height: 9px;
        border-radius: 50%;
        background: #10b981;
        box-shadow: 0 0 8px #10b981;
        margin-right: 6px;
    }

    .badge {
        display: inline-block;
        padding: 3px 10px;
        border-radius: 999px;
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.04em;
        text-transform: uppercase;
    }
    .badge-allow { background: rgba(16,185,129,0.16); color: #34d399; border: 1px solid rgba(16,185,129,0.5); }
    .badge-block { background: rgba(239,68,68,0.16); color: #f87171; border: 1px solid rgba(239,68,68,0.5); }
    .badge-approval { background: rgba(245,158,11,0.16); color: #fbbf24; border: 1px solid rgba(245,158,11,0.5); }
    .badge-info { background: rgba(6,182,212,0.16); color: #22d3ee; border: 1px solid rgba(6,182,212,0.5); }

    .stButton > button {
        border-radius: 9px;
        border: 1px solid rgba(56, 189, 248, 0.45);
        background: linear-gradient(135deg, #1d4ed8 0%, #0891b2 100%);
        color: #ffffff;
        font-weight: 600;
        transition: all 0.15s ease;
    }
    .stButton > button:hover {
        border-color: #22d3ee;
        background: linear-gradient(135deg, #2563eb 0%, #06b6d4 100%);
        box-shadow: 0 0 14px rgba(6, 182, 212, 0.35);
    }
</style>
"""


def apply_soc_theme() -> None:
    st.markdown(SOC_CSS, unsafe_allow_html=True)


def decision_badge(decision: str) -> str:
    d = (decision or "").upper()
    if d in ("ALLOW", "COMPLETED", "APPROVED", "CONSENSUS_REACHED", "VALID"):
        cls = "badge-allow"
    elif d in ("BLOCK", "REJECTED", "FAILED", "CRITICAL"):
        cls = "badge-block"
    elif d in ("HUMAN_APPROVAL", "PENDING", "PARTIAL", "CONFLICTING_FINDINGS", "HIGH", "SAFE_STOP"):
        cls = "badge-approval"
    else:
        cls = "badge-info"
    return f'<span class="badge {cls}">{d}</span>'
