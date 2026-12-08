"""Page 6: Educational Guide — NRBG vs DRBG (NIST SP 800-90A/B/C) & Security Limits."""

import os

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from core.generators import HMACDRBG, ReseedRequiredError
from ui_components import ICON_PATH, apply_ui_polish, page_banner, style_plotly

st.set_page_config(page_title="EntropyLab", page_icon=str(ICON_PATH) if ICON_PATH.exists() else None, layout="wide")
palette = apply_ui_polish()
page_banner(
    "6. NRBG vs DRBG Architecture",
    "How physical entropy sources (SP 800-90B) and deterministic generators (SP 800-90A) combine for key generation.",
)


def _build_rbg_flow_diagram() -> go.Figure:
    """Build a Plotly architecture diagram of NRBG -> Conditioning -> DRBG -> Keys."""
    fig = go.Figure()

    boxes = [
        (0.5, 2.2, "1. NRBG Noise<br><sub>(SP 800-90B)</sub>", "#1F6FEB"),
        (2.5, 2.2, "2. Health Tests<br><sub>(RCT & APT)</sub>", "#238636"),
        (4.5, 2.2, "3. Conditioning<br><sub>(SHA-256)</sub>", "#8957E5"),
        (6.5, 2.2, "4. Seed<br><sub>(Full Entropy)</sub>", "#D29922"),
        (8.5, 2.2, "5. DRBG<br><sub>(SP 800-90A)</sub>", palette["accent"]),
        (10.5, 2.2, "6. Keys<br><sub>(AES / RSA / Ed)</sub>", "#DA3633"),
    ]

    for x, y, label, border_color in boxes:
        fig.add_shape(
            type="rect", x0=x - 0.85, y0=y - 0.55, x1=x + 0.85, y1=y + 0.55,
            line=dict(color=border_color, width=2.5), fillcolor=palette["bg"],
        )
        fig.add_annotation(x=x, y=y, text=label, showarrow=False, font=dict(color=palette["text"], size=12), align="center")

    for idx in range(len(boxes) - 1):
        fig.add_annotation(
            x=boxes[idx + 1][0] - 0.86, y=2.2, ax=boxes[idx][0] + 0.86, ay=2.2,
            xref="x", yref="y", axref="x", ayref="y",
            showarrow=True, arrowhead=3, arrowsize=1.2, arrowwidth=2, arrowcolor=palette["muted"],
        )

    fig.add_shape(
        type="path", path="M 0.5 1.65 L 0.5 0.95 L 8.5 0.95 L 8.5 1.60",
        line=dict(color=palette["accent"], width=2, dash="dot"),
    )
    fig.add_annotation(
        x=8.5, y=1.65, ax=8.5, ay=1.35,
        xref="x", yref="y", axref="x", ayref="y",
        showarrow=True, arrowhead=3, arrowsize=1.2, arrowwidth=2, arrowcolor=palette["accent"],
    )
    fig.add_annotation(
        x=4.5, y=0.72,
        text="Periodic Reseed / Prediction Resistance (fresh NRBG entropy when reseed_counter reaches limit)",
        showarrow=False, font=dict(color=palette["accent"], size=12),
    )

    fig.update_xaxes(range=[-0.6, 11.6], visible=False)
    fig.update_yaxes(range=[0.35, 3.1], visible=False)
    fig.update_layout(title="NRBG -> Conditioning -> Seed -> DRBG -> Keys (NIST SP 800-90A/B/C)")
    return style_plotly(fig, height=280)


with st.container(border=True):
    st.plotly_chart(_build_rbg_flow_diagram(), use_container_width=True)

col_left, col_right = st.columns(2, gap="medium")

with col_left:
    with st.container(border=True):
        st.subheader("NRBG vs DRBG")
        comp_rows = [
            ("Standard", "SP 800-90B", "SP 800-90A"),
            ("Source", "Physical noise (timing/HW)", "Math (HMAC-SHA256) + seed"),
            ("Deterministic?", "No", "Yes (given same seed)"),
            ("Speed", "Slow", "High throughput"),
            ("Role", "Supply fresh seed entropy", "Expand seed into keys"),
        ]
        st.dataframe(pd.DataFrame(comp_rows, columns=["Property", "NRBG", "DRBG"]), use_container_width=True, hide_index=True)

with col_right:
    with st.container(border=True):
        st.subheader("Core Security Properties")
        st.markdown(
            """
            - **Conditioning:** SHA-256 compresses biased physical samples into a full-entropy seed.
            - **Reseeding:** Limits outputs per seed before mixing in fresh NRBG entropy.
            - **Backtracking Resistance:** One-way `_update()` prevents recovering past keys if `(K, V)` leaks.
            - **Prediction Resistance:** Reseeding restores unpredictability for future outputs after compromise.
            """
        )

with st.container(border=True):
    st.subheader("Live `HMAC_DRBG` Reseed Counter Demo")
    st.caption("Click **Generate 16 Bytes** four times to observe forced reseed at `reseed_interval = 3`.")

    if "learn_drbg" not in st.session_state:
        st.session_state["learn_drbg"] = HMACDRBG(reseed_interval=3)
        st.session_state["learn_drbg_msg"] = ("info", "Initialized HMAC_DRBG with reseed_interval = 3.")

    drbg: HMACDRBG = st.session_state["learn_drbg"]

    b1, b2, b3 = st.columns(3)
    if b1.button("Generate 16 Bytes", type="primary", use_container_width=True):
        try:
            sample = drbg.generate(16)
            st.session_state["learn_drbg_msg"] = ("success", f"Output: {sample.hex()} | counter = {drbg.reseed_counter}")
        except ReseedRequiredError as exc:
            st.session_state["learn_drbg_msg"] = ("error", str(exc))

    if b2.button("Reseed with OS Entropy", use_container_width=True):
        drbg.reseed(os.urandom(32), additional_input=b"ui-reseed")
        st.session_state["learn_drbg_msg"] = ("success", "Reseeded with os.urandom(32). Counter reset to 1.")

    if b3.button("Reset Demo", use_container_width=True):
        st.session_state["learn_drbg"] = HMACDRBG(reseed_interval=3)
        st.session_state["learn_drbg_msg"] = ("info", "Reset DRBG instance.")
        st.rerun()

    snap = drbg.state_snapshot()
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Reseed Counter", f"{snap['reseed_counter']} / {snap['reseed_interval']}")
    m2.metric("Bytes Generated", snap["total_bytes_generated"])
    m3.metric("K Hash", snap["k_sha256_prefix"])
    m4.metric("V Hash", snap["v_sha256_prefix"])

    level, text = st.session_state["learn_drbg_msg"]
    getattr(st, level)(text)

st.warning(
    "**Limitations:** Passing NIST SP 800-22 is statistical evidence, not proof, of randomness. "
    "This `HMAC_DRBG` implementation is educational; production software should use `secrets` or audited libraries."
)
