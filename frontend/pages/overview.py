"""Dashboard overview page."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from frontend.api_client import APIClient
from frontend.dashboard import build_policy_chart, build_status_chart
from frontend.styles import decision_badge


def render(api: APIClient) -> None:
    st.title("🛡️ SOC Governance Command Center")
    st.markdown(
        '<div class="soc-banner"><span class="pulse-dot"></span><strong>SIMULATED CYBERSECURITY ENVIRONMENT</strong> — '
        "Monitoring synthetic users, endpoints, logs, and governed containment actions.</div>",
        unsafe_allow_html=True,
    )

    metrics = api.dashboard_metrics()
    if metrics["total_investigations"] == 0:
        c_init, _ = st.columns([1.5, 2.5])
        with c_init:
            if st.button("Load Sample SOC Investigations (Scenarios 1, 3, 4, 6)", use_container_width=True):
                with st.spinner("Running sample governed investigations..."):
                    for sc_id in ("normal_completion", "prompt_injection", "unauthorized_action", "conflicting_findings"):
                        api.run_scenario(sc_id, reset_state=False)
                st.rerun()

    inv_resp = api.list_investigations()
    dec_resp = api.list_policy_decisions()

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Total Investigations", metrics["total_investigations"])
    c2.metric("Active Investigations", metrics["active_investigations"])
    c3.metric("Completed", metrics["completed_investigations"])
    c4.metric("Blocked Actions", metrics["blocked_actions"])
    c5.metric("Pending Approvals", metrics["pending_approvals"])
    c6.metric("Budget Exhaustions", metrics["budget_exhaustion_events"])

    ch1, ch2 = st.columns(2)
    with ch1:
        st.plotly_chart(build_status_chart(inv_resp.get("investigations", [])), use_container_width=True)
    with ch2:
        st.plotly_chart(build_policy_chart(dec_resp.get("decisions", [])), use_container_width=True)

    st.subheader("Agent Status Overview")
    agents = metrics.get("agents", [])
    if agents:
        df_ag = pd.DataFrame(
            [
                {
                    "Agent": a["name"],
                    "Agent ID": a["agent_id"],
                    "Status": a["status"],
                    "Tool Calls": f"{a['tool_calls_used']}/{a['max_tool_calls']}",
                    "Remaining Budget": a["remaining_budget"],
                    "Current Task": a["current_task"],
                }
                for a in agents
            ]
        )
        st.dataframe(df_ag, use_container_width=True, hide_index=True)

    st.subheader("Simulated Asset & Threat Inventory")
    entities = api.simulated_entities()
    t_users, t_devices, t_alerts = st.tabs([
        f"Simulated Users ({len(entities.get('users', []))})",
        f"Simulated Devices ({len(entities.get('devices', []))})",
        f"Open Security Alerts ({len(entities.get('alerts', []))})",
    ])
    with t_users:
        st.dataframe(
            pd.DataFrame(entities.get("users", [])),
            use_container_width=True,
            hide_index=True,
        )
    with t_devices:
        st.dataframe(
            pd.DataFrame(entities.get("devices", [])),
            use_container_width=True,
            hide_index=True,
        )
    with t_alerts:
        st.dataframe(
            pd.DataFrame(entities.get("alerts", [])),
            use_container_width=True,
            hide_index=True,
        )

    st.subheader("Recent Security & Governance Events")
    events = metrics.get("recent_events", [])
    if events:
        for ev in events[:12]:
            badge = decision_badge(ev.get("decision") or ev.get("event_type"))
            st.markdown(
                f"""<div class="soc-card">
                <span style="color:#38bdf8;font-weight:700;">{ev['event_type']}</span> &nbsp; {badge}
                <span style="float:right;color:#94a3b8;font-size:0.8rem;">{ev['timestamp']}</span>
                <div style="margin-top:6px;">{ev['summary']}</div>
                <div style="color:#94a3b8;font-size:0.78rem;margin-top:4px;">
                    Agent: <code>{ev.get('agent_id') or 'system'}</code> |
                    Investigation: <code>{ev.get('investigation_id') or '-'}</code> |
                    Hash: <code>{ev['entry_hash'][:14]}...</code>
                </div>
                </div>""",
                unsafe_allow_html=True,
            )
    else:
        st.info("No audit events yet. Run a scenario in the Scenario Lab or create an investigation.")
