"""Human Approval Center for reviewing and authorizing/rejecting high-risk actions."""

from __future__ import annotations

import streamlit as st

from frontend.api_client import APIClient
from frontend.styles import decision_badge


def render(api: APIClient) -> None:
    st.title("Human Approval Center")
    st.caption(
        "Server-side authorization gate for HIGH and CRITICAL risk simulated remediation actions. "
        "Rejected actions never execute."
    )

    reviewer = st.text_input("Reviewer Identity", value="soc_analyst_lead")
    filter_status = st.selectbox("Filter Status", ["ALL", "PENDING", "APPROVED", "REJECTED"])
    approvals = api.list_approvals(None if filter_status == "ALL" else filter_status).get("approvals", [])

    if not approvals:
        st.info("No approval requests match this filter. Run Scenario 1 to generate a pending high-risk approval.")
        return

    for ap in approvals:
        ap_id = ap["approval_id"]
        st.markdown(
            f"""<div class="soc-card">
            <div style="display:flex;justify-content:space-between;align-items:center;">
                <span><strong>{ap_id}</strong> &nbsp;|&nbsp;
                Tool: <code>{ap['tool_name']}</code> &rarr; <code>{ap['target_type']}:{ap['target_id']}</code></span>
                <span>{decision_badge(ap['risk_level'])} &nbsp; {decision_badge(ap['status'])}</span>
            </div>
            <div style="margin-top:6px;">Agent: <code>{ap['agent_id']}</code> |
            Investigation: <code>{ap['investigation_id']}</code> |
            Evidence: <code>{', '.join(ap.get('evidence_refs', [])) or 'None'}</code></div>
            <div style="margin-top:6px;color:#cbd5e1;"><strong>Reason:</strong> {ap['reason']}</div>
            </div>""",
            unsafe_allow_html=True,
        )

        if ap["status"] == "PENDING":
            notes = st.text_input("Reviewer Notes", key=f"notes_{ap_id}", placeholder="Optional authorization notes")
            b1, b2, _ = st.columns([1, 1, 4])
            with b1:
                if st.button("APPROVE", key=f"approve_{ap_id}", use_container_width=True):
                    res = api.approve_request(ap_id, reviewer=reviewer, notes=notes)
                    st.success(f"Approved {ap_id}. Simulated execution result: {res['execution_result']}")
                    st.rerun()
            with b2:
                if st.button("REJECT", key=f"reject_{ap_id}", use_container_width=True):
                    res = api.reject_request(ap_id, reviewer=reviewer, notes=notes)
                    st.warning(f"Rejected {ap_id}. Action permanently blocked (executed={res['executed']}).")
                    st.rerun()
        else:
            st.caption(
                f"Decided by **{ap.get('reviewer')}** at `{ap.get('decided_at')}` | "
                f"Notes: {ap.get('reviewer_notes') or '-'}"
            )
            if ap.get("execution_result"):
                with st.expander(f"Execution Outcome ({ap_id})"):
                    st.json(ap["execution_result"])
