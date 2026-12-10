"""Append-only Audit Log viewer and SHA-256 hash-chain verifier."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from frontend.api_client import APIClient


def render(api: APIClient) -> None:
    st.title("Append-Only Audit Log")
    st.caption(
        "Tamper-evident SHA-256 hash-chained SQLite audit trail. "
        "Editing or deleting historical records is disabled in both the API and database triggers."
    )

    col_v1, col_v2 = st.columns([1, 3])
    with col_v1:
        if st.button("Verify Hash Chain Integrity", use_container_width=True):
            res = api.verify_audit()
            st.session_state["last_audit_verify"] = res
    with col_v2:
        v = st.session_state.get("last_audit_verify") or api.verify_audit()
        if v["valid"]:
            st.success(
                f"HASH CHAIN VALID — Checked {v['total_records']} record(s). "
                f"Latest hash: {v['latest_hash'][:18]}..."
            )
        else:
            st.error(f"HASH CHAIN TAMPERING DETECTED: {v['errors']}")

    f1, f2, f3, f4 = st.columns(4)
    with f1:
        event_type = st.text_input("Filter Event Type", value="")
    with f2:
        agent_id = st.selectbox("Filter Agent", ["", "supervisor_agent", "log_agent", "identity_agent", "device_agent"])
    with f3:
        decision = st.selectbox("Filter Decision", ["", "ALLOW", "BLOCK", "HUMAN_APPROVAL", "SAFE_STOP", "APPROVED", "REJECTED", "QUARANTINED_UNTRUSTED"])
    with f4:
        search = st.text_input("Keyword Search", value="")

    events = api.query_audit(
        {
            "event_type": event_type.strip(),
            "agent_id": agent_id,
            "decision": decision,
            "search": search.strip(),
            "limit": 200,
        }
    ).get("events", [])

    st.subheader(f"Audit Entries ({len(events)})")
    if not events:
        st.info("No audit entries match the current filters.")
        return

    df = pd.DataFrame(
        [
            {
                "Seq": e["seq"],
                "Event ID": e["event_id"],
                "Timestamp": e["timestamp"],
                "Event Type": e["event_type"],
                "Agent": e.get("agent_id") or "-",
                "Decision": e.get("decision") or "-",
                "Summary": e["summary"],
                "Entry Hash": e["entry_hash"][:16] + "...",
            }
            for e in events
        ]
    )
    st.dataframe(df, use_container_width=True, hide_index=True)

    with st.expander("Inspect Raw Audit Payload & Hash Linkage (Latest 15)"):
        for e in events[:15]:
            st.markdown(
                f"**#{e['seq']} {e['event_id']}** (`{e['event_type']}`) | "
                f"`prev={e['prev_hash'][:12]}...` -> `hash={e['entry_hash'][:12]}...`"
            )
            st.json(e["details"])
