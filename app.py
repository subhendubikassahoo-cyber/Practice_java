"""Streamlit SOC Dashboard entry point."""

from __future__ import annotations

import streamlit as st

from frontend.api_client import APIClient
from frontend.pages import (
    action_control_gate,
    agent_monitor,
    audit_log,
    evidence_explorer,
    human_approval,
    investigation_center,
    overview,
    scenario_lab,
)
from frontend.styles import apply_soc_theme

st.set_page_config(
    page_title="Governed Multi-Agent Cybersecurity SOC",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

apply_soc_theme()
api = APIClient()

with st.sidebar:
    st.markdown("## 🛡️ Governed SOC")
    st.caption("Context-Aware Action Control Gate")

    try:
        health = api.health()
        mode_lbl = "DEMO MODE (Deterministic)" if health.get("demo_mode") else "LLM + Governed Gate"
        conn_lbl = "Embedded Standalone" if api.is_embedded else "FastAPI Connected"
        st.success(f"{conn_lbl} | {mode_lbl}")
    except Exception as exc:
        st.error("Backend Unavailable")
        st.caption(f"Details: {exc}")
        st.stop()

    page = st.radio(
        "Navigation",
        [
            "Dashboard",
            "Agent Monitor",
            "Investigation Center",
            "Action Control Gate",
            "Human Approval Center",
            "Evidence Explorer",
            "Audit Log",
            "Scenario Lab",
        ],
    )

    st.divider()
    if st.button("Reset SIMULATED Entities", use_container_width=True):
        api.reset_simulated_entities()
        st.toast("Simulated users, devices, and logs reset to baseline.")

if page == "Dashboard":
    overview.render(api)
elif page == "Agent Monitor":
    agent_monitor.render(api)
elif page == "Investigation Center":
    investigation_center.render(api)
elif page == "Action Control Gate":
    action_control_gate.render(api)
elif page == "Human Approval Center":
    human_approval.render(api)
elif page == "Evidence Explorer":
    evidence_explorer.render(api)
elif page == "Audit Log":
    audit_log.render(api)
elif page == "Scenario Lab":
    scenario_lab.render(api)
