"""Evidence Explorer page for inspecting validated worker EvidenceBundles."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from frontend.api_client import APIClient
from frontend.styles import decision_badge


def render(api: APIClient) -> None:
    st.title("Evidence Explorer")
    st.caption("Inspect claims, supporting evidence, conflicting evidence, assumptions, and tool history.")

    invs = api.list_investigations().get("investigations", [])
    if not invs:
        st.info("No investigations available yet. Run a scenario or create an investigation.")
        return

    inv_map = {f"{i['investigation_id']} | {i['status']} | {i['title']}": i["investigation_id"] for i in invs}
    chosen = st.selectbox("Select Investigation", list(inv_map.keys()))
    inv_id = inv_map[chosen]

    bundles = api.get_evidence(inv_id).get("bundles", [])
    if not bundles:
        st.warning("No EvidenceBundles collected for this investigation.")
        return

    for b in bundles:
        st.markdown(
            f"""<div class="soc-card">
            <div style="display:flex;justify-content:space-between;align-items:center;">
                <h4 style="margin:0;color:#38bdf8;">{b['agent_id']} ({b['bundle_id']})</h4>
                <span>{decision_badge(b['execution_status'])} &nbsp;
                <span class="badge badge-info">Confidence: {b['confidence_score']}</span></span>
            </div>
            <div style="margin-top:4px;color:#94a3b8;">WorkOrder: <code>{b['work_order_id']}</code> |
            Stop Reason: <code>{b['stop_reason']}</code></div>
            </div>""",
            unsafe_allow_html=True,
        )

        c1, c2 = st.columns(2)
        with c1:
            st.markdown("**Claims (Evidence-Backed)**")
            for cl in b.get("claims", []):
                st.markdown(
                    f"- `{cl['stance']}` (conf={cl['confidence']}): {cl['statement']} "
                    f"*(refs: {', '.join(cl['supporting_evidence_ids'])})*"
                )
            if not b.get("claims"):
                st.caption("No claims produced.")

        with c2:
            st.markdown("**Assumptions & Unverified Gaps**")
            for a in b.get("assumptions", []):
                st.markdown(f"- {a}")
            if not b.get("assumptions"):
                st.caption("None.")

            if b.get("prompt_injections_detected"):
                st.error(f"Prompt Injections Quarantined: {b['prompt_injections_detected']}")

        if b.get("supporting_evidence"):
            with st.expander(f"Supporting Evidence ({len(b['supporting_evidence'])})"):
                st.dataframe(pd.DataFrame(b["supporting_evidence"]), use_container_width=True, hide_index=True)

        if b.get("conflicting_evidence"):
            with st.expander(f"Conflicting Evidence ({len(b['conflicting_evidence'])})"):
                st.dataframe(pd.DataFrame(b["conflicting_evidence"]), use_container_width=True, hide_index=True)

        if b.get("tool_history"):
            with st.expander(f"Tool Execution History ({len(b['tool_history'])})"):
                st.dataframe(pd.DataFrame(b["tool_history"]), use_container_width=True, hide_index=True)
