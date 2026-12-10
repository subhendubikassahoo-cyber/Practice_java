"""Investigation Center page for creating, running, and inspecting investigations."""

from __future__ import annotations

import streamlit as st

from frontend.api_client import APIClient
from frontend.styles import decision_badge


def render(api: APIClient) -> None:
    st.title("Investigation Center")
    st.caption("Create and execute governed multi-agent investigations against SIMULATED targets.")

    entities = api.simulated_entities()
    users = entities.get("users", [])
    devices = entities.get("devices", [])
    scenarios = api.list_scenarios().get("scenarios", [])

    tab_create, tab_inspect = st.tabs(["Create & Run Investigation", "Investigation History & Reports"])

    with tab_create:
        col_custom, col_scen = st.columns([1.2, 1])
        with col_custom:
            st.subheader("New Custom Investigation")
            user_opts = {f"{u['user_id']} — {u['username']} ({u['role']})": u["user_id"] for u in users}
            dev_opts = {"(Auto-resolve from user)": None}
            dev_opts.update({f"{d['device_id']} — {d['hostname']} ({d['status']})": d["device_id"] for d in devices})

            with st.form("create_inv_form"):
                title = st.text_input("Investigation Title", value="Suspicious Account & Endpoint Investigation")
                description = st.text_area(
                    "Description",
                    value="[SIMULATED] Investigate anomalous authentication, privilege changes, and endpoint alerts.",
                )
                sel_user_label = st.selectbox("Target Simulated User", list(user_opts.keys()))
                sel_dev_label = st.selectbox("Target Simulated Device", list(dev_opts.keys()))
                req_disable = st.checkbox("Request Identity Agent containment (disable_account -> Gate)", value=False)
                req_isolate = st.checkbox("Request Device Agent isolation (isolate_device -> Gate)", value=False)
                submitted = st.form_submit_button("Create & Run Governed Investigation")

            if submitted:
                inv = api.create_investigation(
                    {
                        "title": title,
                        "description": description,
                        "target_user_id": user_opts[sel_user_label],
                        "target_device_id": dev_opts[sel_dev_label],
                    }
                )
                res = api.run_investigation(
                    inv["investigation_id"],
                    {
                        "agent_options": {
                            "identity_agent": {"request_disable_account": req_disable},
                            "device_agent": {"request_isolate_device": req_isolate},
                        }
                    },
                )
                st.success(f"Investigation {inv['investigation_id']} completed with status: {res['report']['status']}")
                st.session_state["selected_inv_id"] = inv["investigation_id"]

        with col_scen:
            st.subheader("Quick-Launch Predefined Scenario")
            scen_map = {s["title"]: s["scenario_id"] for s in scenarios}
            chosen = st.selectbox("Select Scenario", list(scen_map.keys()))
            if st.button("Run Selected Scenario", use_container_width=True):
                res = api.run_scenario(scen_map[chosen])
                st.success(f"Ran {res['scenario_name']} -> Status: {res.get('actual_status') or res.get('expected_decision')}")
                st.session_state["selected_inv_id"] = res["investigation"]["investigation_id"]

    with tab_inspect:
        invs = api.list_investigations().get("investigations", [])
        if not invs:
            st.info("No investigations found yet.")
            return

        inv_labels = {
            f"{i['investigation_id']} | {i['status']} | {i['title']}": i["investigation_id"]
            for i in invs
        }
        default_idx = 0
        sel_id = st.session_state.get("selected_inv_id")
        keys = list(inv_labels.keys())
        if sel_id:
            for idx, k in enumerate(keys):
                if inv_labels[k] == sel_id:
                    default_idx = idx
                    break

        chosen_label = st.selectbox("Select Investigation", keys, index=default_idx)
        inv_id = inv_labels[chosen_label]
        detail = api.get_investigation(inv_id)
        inv = detail["investigation"]
        report = inv.get("final_report", {})
        bundles = detail.get("evidence_bundles", [])

        st.markdown(
            f"""<div class="soc-card">
            <h4 style="margin:0;color:#38bdf8;">{inv['title']}</h4>
            <div style="margin-top:6px;">Status: {decision_badge(inv['status'])} &nbsp;|&nbsp;
            Target User: <code>{inv.get('target_user_id') or '-'}</code> &nbsp;|&nbsp;
            Target Device: <code>{inv.get('target_device_id') or '-'}</code></div>
            <p style="margin-top:10px;color:#e2e8f0;"><strong>Supervisor Conclusion:</strong> {inv.get('summary') or 'Pending'}</p>
            </div>""",
            unsafe_allow_html=True,
        )

        if report:
            dis = report.get("disagreement_report", {})
            st.markdown(f"**Disagreement Check:** `{dis.get('overall_assessment')}` — {dis.get('recommended_action')}")
            if dis.get("conflicts"):
                st.warning(f"Detected Conflicts: {dis['conflicts']}")

            c1, c2 = st.columns(2)
            with c1:
                st.subheader("Verified Findings (Evidence-Backed)")
                for f in report.get("verified_findings", []):
                    st.markdown(
                        f"- **{f['agent_id']}** (`{f['stance']}`, conf={f['confidence']}): "
                        f"{f['statement']} *(refs: {', '.join(f['supporting_evidence_ids'])})*"
                    )
            with c2:
                st.subheader("Assumptions & Notes")
                assumptions = report.get("assumptions", [])
                if assumptions:
                    for a in assumptions:
                        st.markdown(f"- **{a['agent_id']}**: {a['assumption']}")
                else:
                    st.caption("No unverified assumptions recorded.")

        if bundles:
            st.subheader("Worker EvidenceBundles")
            for b in bundles:
                with st.expander(
                    f"{b['agent_id']} | Status: {b['execution_status']} | Confidence: {b['confidence_score']} | Stop: {b['stop_reason']}"
                ):
                    st.json(b)
