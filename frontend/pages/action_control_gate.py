"""Action Control Gate page showing policy evaluations and interactive gate tester."""

from __future__ import annotations

import streamlit as st

from frontend.api_client import APIClient
from frontend.styles import decision_badge


def render(api: APIClient) -> None:
    st.title("Context-Aware Action Control Gate")
    st.caption(
        "Centralized, LLM-independent policy enforcement engine evaluating Agent Identity, Scope, "
        "Tool Permission, Supporting Evidence, Risk Level, Budget, and Idempotency."
    )

    decisions = api.list_policy_decisions().get("decisions", [])

    with st.expander("Test Action Control Gate Policy Evaluator (Live Backend Check)", expanded=False):
        invs = api.list_investigations().get("investigations", [])
        if invs:
            inv_id = st.selectbox("Investigation", [i["investigation_id"] for i in invs])
            audit_wos = api.query_audit({"event_type": "WORK_ORDER_ISSUED", "investigation_id": inv_id}).get("events", [])
            wo_options = {
                f"{e['agent_id']} ({e['details'].get('work_order_id')})": (
                    e["agent_id"],
                    e["details"].get("work_order_id"),
                )
                for e in audit_wos
            }
            if wo_options:
                sel_wo = st.selectbox("Select Issued WorkOrder", list(wo_options.keys()))
                ag_id, wo_id = wo_options[sel_wo]
                tool_name = st.selectbox(
                    "Requested Tool",
                    ["disable_account", "revoke_sessions", "isolate_device", "enable_account", "read_auth_logs"],
                )
                target_type = st.selectbox("Target Type", ["account", "device"])
                target_id = st.text_input("Target ID", value="USR-1001")
                ev_refs_raw = st.text_input("Evidence Refs (comma-separated)", value="")
                idem_key = st.text_input("Idempotency Key (optional)", value="")
                if st.button("Evaluate Policy Gate"):
                    refs = [x.strip() for x in ev_refs_raw.split(",") if x.strip()]
                    res = api.evaluate_policy(
                        {
                            "work_order_id": wo_id,
                            "agent_id": ag_id,
                            "tool_name": tool_name,
                            "target_type": target_type,
                            "target_id": target_id,
                            "evidence_refs": refs,
                            "idempotency_key": idem_key or None,
                        }
                    )
                    st.markdown(f"**Decision:** {decision_badge(res['decision'])} | Risk: `{res['risk_level']}`", unsafe_allow_html=True)
                    st.write(res["reason"])
                    st.json(res["checks"])
            else:
                st.info("No WorkOrders recorded for selected investigation yet.")
        else:
            st.info("Run an investigation first to populate WorkOrders.")

    st.subheader(f"Policy Decision History ({len(decisions)})")
    if not decisions:
        st.info("No policy decisions recorded yet. Run Scenario 1, 4, or 5 to see live Gate decisions.")
        return

    for d in decisions:
        st.markdown(
            f"""<div class="soc-card">
            <div style="display:flex;justify-content:space-between;align-items:center;">
                <span><strong>{d['decision_id']}</strong> &nbsp;|&nbsp; Agent: <code>{d['agent_id']}</code>
                &rarr; Tool: <code>{d['tool_name']}</code> on <code>{d['target_type']}:{d['target_id']}</code></span>
                <span>{decision_badge(d['risk_level'])} &nbsp; {decision_badge(d['decision'])}</span>
            </div>
            <div style="margin-top:8px;color:#cbd5e1;"><strong>Explanation:</strong> {d['reason']}</div>
            <div style="margin-top:4px;color:#94a3b8;font-size:0.82rem;">
                Evidence Refs: <code>{', '.join(d.get('evidence_refs', [])) or 'NONE'}</code> |
                Idempotency Key: <code>{d.get('idempotency_key') or '-'}</code> |
                Time: {d['created_at']}
            </div>
            </div>""",
            unsafe_allow_html=True,
        )
        with st.expander(f"Inspect 7 Policy Checks for {d['decision_id']}"):
            st.json(d.get("checks", []))
