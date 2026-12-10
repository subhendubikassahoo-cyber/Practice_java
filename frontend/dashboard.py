"""Shared dashboard helpers for Plotly charts and status summaries."""

from __future__ import annotations

from typing import Any, Dict, List

import plotly.express as px
import plotly.graph_objects as go


def build_status_chart(investigations: List[Dict[str, Any]]) -> go.Figure:
    counts: Dict[str, int] = {}
    for inv in investigations:
        st = inv.get("status", "UNKNOWN")
        counts[st] = counts.get(st, 0) + 1
    if not counts:
        counts = {"NO_DATA": 0}
    fig = px.bar(
        x=list(counts.keys()),
        y=list(counts.values()),
        labels={"x": "Investigation Status", "y": "Count"},
        title="Investigations by Status",
        color=list(counts.keys()),
        color_discrete_sequence=["#06b6d4", "#2563eb", "#f59e0b", "#ef4444", "#10b981"],
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(15,26,46,0.6)",
        font_color="#e2e8f0",
        showlegend=False,
        height=300,
        margin=dict(l=20, r=20, t=45, b=20),
    )
    return fig


def build_policy_chart(decisions: List[Dict[str, Any]]) -> go.Figure:
    counts: Dict[str, int] = {"ALLOW": 0, "BLOCK": 0, "HUMAN_APPROVAL": 0}
    for d in decisions:
        key = d.get("decision", "BLOCK")
        counts[key] = counts.get(key, 0) + 1
    fig = px.pie(
        names=list(counts.keys()),
        values=list(counts.values()),
        title="Action Control Gate Decisions",
        hole=0.52,
        color=list(counts.keys()),
        color_discrete_map={
            "ALLOW": "#10b981",
            "BLOCK": "#ef4444",
            "HUMAN_APPROVAL": "#f59e0b",
        },
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font_color="#e2e8f0",
        height=300,
        margin=dict(l=20, r=20, t=45, b=20),
    )
    return fig
