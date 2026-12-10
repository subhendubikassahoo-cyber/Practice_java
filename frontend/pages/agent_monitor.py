"""Agent Monitor page showing all four governed agents, permissions, and budgets."""

from __future__ import annotations

import plotly.express as px
import streamlit as st

from frontend.api_client import APIClient
from frontend.styles import decision_badge


def render(api: APIClient) -> None:
    st.title("Agent Monitor")
    st.caption("Live identity, permission scope, tool-call usage, and budget tracking for all 4 agents.")

    agents = api.list_agents().get("agents", [])
    if not agents:
        st.warning("No agents registered.")
        return

    cols = st.columns(2)
    for idx, ag in enumerate(agents):
        with cols[idx % 2]:
            st.markdown(
                f"""<div class="soc-card">
                <div style="display:flex;justify-content:space-between;align-items:center;">
                    <h4 style="margin:0;color:#38bdf8;">{ag['name']}</h4>
                    {decision_badge(ag['status'])}
                </div>
                <div style="color:#94a3b8;font-size:0.85rem;margin-top:4px;">{ag['role']} (<code>{ag['agent_id']}</code>)</div>
                <hr style="border-color:#1b3155;margin:10px 0;"/>
                <div><strong>Assigned Task:</strong> {ag['current_task']}</div>
                <div><strong>Investigation:</strong> <code>{ag.get('investigation_id') or 'None'}</code></div>
                <div><strong>Tool-Call Usage:</strong> {ag['tool_calls_used']} / {ag['max_tool_calls']}
                     &nbsp;|&nbsp; <strong>Remaining Budget:</strong> {ag['remaining_budget']}</div>
                <div><strong>Retries Used:</strong> {ag['retries_used']} &nbsp;|&nbsp;
                     <strong>API Calls:</strong> {ag['api_calls_used']}</div>
                <div style="margin-top:6px;"><strong>Permissions:</strong>
                    <code>{', '.join(ag.get('permissions', []))}</code>
                </div>
                <div style="margin-top:6px;"><strong>Latest Findings:</strong>
                    <span style="color:#cbd5e1;">{ag.get('latest_findings') or 'No findings recorded yet.'}</span>
                </div>
                </div>""",
                unsafe_allow_html=True,
            )

    workers = [a for a in agents if a["agent_id"] != "supervisor_agent"]
    if workers:
        chart_rows = []
        for w in workers:
            chart_rows.append({"Agent": w["name"], "Metric": "Used", "Calls": w["tool_calls_used"]})
            chart_rows.append({"Agent": w["name"], "Metric": "Remaining", "Calls": w["remaining_budget"]})
        fig = px.bar(
            chart_rows,
            x="Agent",
            y="Calls",
            color="Metric",
            barmode="stack",
            title="Worker Tool-Call Budget Allocation",
            color_discrete_map={"Used": "#2563eb", "Remaining": "#06b6d4"},
        )
        fig.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(15,26,46,0.6)",
            font_color="#e2e8f0",
            height=320,
        )
        st.plotly_chart(fig, use_container_width=True)
