"""Scenario Lab: one-click execution of all six mandatory cybersecurity governance scenarios."""

from __future__ import annotations

import streamlit as st

from frontend.api_client import APIClient
from frontend.styles import decision_badge


def render(api: APIClient) -> None:
    st.title("Scenario Lab")
    st.caption(
        "Execute all six mandatory cybersecurity governance scenarios with real backend logic, "
        "policy enforcement, evidence collection, and audit logging."
    )

    col_reset, _ = st.columns([1, 3])
    with col_reset:
        reset_first = st.checkbox("Reset SIMULATED users/devices before running", value=True)

    scenarios = api.list_scenarios().get("scenarios", [])
    cols = st.columns(2)

    for idx, sc in enumerate(scenarios):
        sc_id = sc["scenario_id"]
        with cols[idx % 2]:
            st.markdown(
                f"""<div class="soc-card">
                <div style="display:flex;justify-content:space-between;align-items:center;">
                    <h4 style="margin:0;color:#38bdf8;">{sc['title']}</h4>
                    {decision_badge(sc['expected_outcome'])}
                </div>
                <p style="margin-top:8px;color:#cbd5e1;font-size:0.9rem;">{sc['description']}</p>
                <div style="color:#94a3b8;font-size:0.8rem;">
                    Target User: <code>{sc['target_user_id']}</code> |
                    Target Device: <code>{sc['target_device_id']}</code>
                </div>
                </div>""",
                unsafe_allow_html=True,
            )
            if st.button(f"RUN Scenario {sc['number']}", key=f"run_{sc_id}", use_container_width=True):
                with st.spinner(f"Executing {sc['title']}..."):
                    res = api.run_scenario(sc_id, reset_state=reset_first)
                st.session_state["last_scenario_result"] = res

    last = st.session_state.get("last_scenario_result")
    if last:
        st.divider()
        st.subheader(f"Latest Scenario Result: {last.get('scenario_name')}")
        actual = last.get("actual_status") or last.get("expected_decision")
        st.markdown(
            f"**Investigation ID:** `{last['investigation']['investigation_id']}` &nbsp;|&nbsp; "
            f"**Outcome:** {decision_badge(str(actual))}",
            unsafe_allow_html=True,
        )
        for h in last.get("highlights", []):
            st.markdown(f"- {h}")

        st.markdown(f"**Supervisor Conclusion:** {last['report'].get('conclusion')}")
        with st.expander("View Full Investigation Report & Evidence Bundles"):
            st.json(
                {
                    "report": last["report"],
                    "evidence_bundles": last["evidence_bundles"],
                }
            )
