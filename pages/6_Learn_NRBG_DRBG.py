"""Page 6: Educational Guide — NRBG vs DRBG (NIST SP 800-90A/B/C) & Security Limits."""

import os

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from core.generators import HMACDRBG, ReseedRequiredError
from ui_components import apply_ui_polish

st.set_page_config(page_title="EntropyLab", layout="wide")
apply_ui_polish()

st.title("6. Learn: NRBG vs DRBG & Cryptographic Randomness")
st.caption(
    "Understand how Non-Deterministic Random Bit Generators (SP 800-90B) and Deterministic "
    "Random Bit Generators (SP 800-90A) combine to generate safe cryptographic keys."
)


def _build_rbg_flow_diagram() -> go.Figure:
    """Build a Plotly dark-theme architecture diagram of NRBG -> Conditioning -> DRBG -> Keys."""
    fig = go.Figure()

    boxes = [
        (0.5, 2.2, "1. NRBG Noise Source<br><sub>(SP 800-90B: Timing/HW)</sub>", "#1F6FEB"),
        (2.5, 2.2, "2. Health Tests<br><sub>(RCT & APT Checks)</sub>", "#238636"),
        (4.5, 2.2, "3. Conditioning<br><sub>(SHA-256 / HMAC)</sub>", "#8957E5"),
        (6.5, 2.2, "4. Full-Entropy Seed<br><sub>(Entropy + Nonce)</sub>", "#D29922"),
        (8.5, 2.2, "5. DRBG Engine<br><sub>(SP 800-90A HMAC_DRBG)</sub>", "#00A884"),
        (10.5, 2.2, "6. Cryptographic Keys<br><sub>(AES, RSA, Ed25519, HKDF)</sub>", "#DA3633"),
    ]

    for x, y, label, border_color in boxes:
        fig.add_shape(
            type="rect",
            x0=x - 0.85,
            y0=y - 0.55,
            x1=x + 0.85,
            y1=y + 0.55,
            line=dict(color=border_color, width=2.5),
            fillcolor="#161B22",
        )
        fig.add_annotation(
            x=x,
            y=y,
            text=label,
            showarrow=False,
            font=dict(color="#F0F6FC", size=12),
            align="center",
        )

    for idx in range(len(boxes) - 1):
        fig.add_annotation(
            x=boxes[idx + 1][0] - 0.86,
            y=2.2,
            ax=boxes[idx][0] + 0.86,
            ay=2.2,
            xref="x",
            yref="y",
            axref="x",
            ayref="y",
            showarrow=True,
            arrowhead=3,
            arrowsize=1.2,
            arrowwidth=2,
            arrowcolor="#8B949E",
        )

    fig.add_shape(
        type="path",
        path="M 0.5 1.65 L 0.5 0.95 L 8.5 0.95 L 8.5 1.60",
        line=dict(color="#00D4AA", width=2, dash="dot"),
    )
    fig.add_annotation(
        x=8.5,
        y=1.65,
        ax=8.5,
        ay=1.35,
        xref="x",
        yref="y",
        axref="x",
        ayref="y",
        showarrow=True,
        arrowhead=3,
        arrowsize=1.2,
        arrowwidth=2,
        arrowcolor="#00D4AA",
    )
    fig.add_annotation(
        x=4.5,
        y=0.72,
        text="Periodic Reseed / Prediction Resistance (fresh NRBG entropy when reseed_counter reaches limit)",
        showarrow=False,
        font=dict(color="#00D4AA", size=12),
    )

    fig.update_xaxes(range=[-0.6, 11.6], visible=False)
    fig.update_yaxes(range=[0.35, 3.1], visible=False)
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="#0E1117",
        plot_bgcolor="#0E1117",
        height=290,
        margin=dict(l=10, r=10, t=25, b=10),
        title="End-to-End Cryptographic RBG Architecture (NIST SP 800-90A / 90B / 90C)",
    )
    return fig


with st.container(border=True):
    st.subheader("1. System Architecture Flow (NRBG -> Conditioning -> Seed -> DRBG -> Keys)")
    st.plotly_chart(_build_rbg_flow_diagram(), use_container_width=True)

col_left, col_right = st.columns(2, gap="medium")

with col_left:
    with st.container(border=True):
        st.subheader("2. NRBG vs DRBG Comparison")
        comp_rows = [
            ("Standard", "NIST SP 800-90B (Entropy Sources)", "NIST SP 800-90A (DRBG Mechanisms)"),
            ("Randomness Source", "Physical entropy (CPU jitter, hardware noise, interrupts)", "Deterministic math (HMAC-SHA256, Hash, AES-CTR) + secret seed"),
            ("Reproducible?", "No — non-deterministic", "Yes — same seed & inputs give same outputs"),
            ("Throughput", "Slow / limited by hardware rate", "Very fast once seeded"),
            ("Main Role", "Supply unpredictable seed & reseed entropy", "Stretch a short seed into unlimited key/nonce bits"),
            ("Primary Checks", "Min-entropy & health tests (RCT/APT)", "CAVP vectors, reseed counter, state wiping"),
        ]
        st.dataframe(
            pd.DataFrame(comp_rows, columns=["Property", "NRBG (True Entropy Source)", "DRBG (Cryptographic PRNG)"]),
            use_container_width=True,
            hide_index=True,
        )

with col_right:
    with st.container(border=True):
        st.subheader("3. Core Security Properties")
        st.markdown(
            """
            - **Conditioning:** Raw hardware jitter is biased; hashing with SHA-256 concentrates
              entropy into a uniform full-entropy seed.
            - **Reseeding (`reseed_counter`):** After `reseed_interval` requests, a DRBG requires
              fresh NRBG entropy to bound exposure from one seed.
            - **Backtracking Resistance (Forward Secrecy):** Stealing `(K, V)` *now* cannot reveal
              *past* keys because `HMAC_DRBG_Update` overwrites `(K, V)` via one-way HMAC.
            - **Prediction Resistance:** Stealing `(K, V)` *now* is neutralized once `reseed()`
              mixes in fresh NRBG entropy for future outputs.
            """
        )

with st.container(border=True):
    st.subheader("4. Interactive `HMAC_DRBG` State & Reseed Counter Demo")
    st.caption("Click **Generate 16 Bytes** 4 times to trigger the forced reseed limit (`reseed_interval = 3`).")

    if "learn_drbg" not in st.session_state:
        st.session_state["learn_drbg"] = HMACDRBG(reseed_interval=3)
        st.session_state["learn_drbg_msg"] = ("info", "Initialized educational HMAC_DRBG with reseed_interval = 3.")

    drbg: HMACDRBG = st.session_state["learn_drbg"]

    b1, b2, b3 = st.columns(3)
    if b1.button("Generate 16 Bytes", type="primary", use_container_width=True):
        try:
            sample = drbg.generate(16)
            st.session_state["learn_drbg_msg"] = (
                "success",
                f"Generated 16 bytes: {sample.hex()} | reseed_counter is now {drbg.reseed_counter}",
            )
        except ReseedRequiredError as exc:
            st.session_state["learn_drbg_msg"] = ("error", str(exc))

    if b2.button("Reseed with Fresh OS Entropy", use_container_width=True):
        drbg.reseed(os.urandom(32), additional_input=b"ui-reseed")
        st.session_state["learn_drbg_msg"] = (
            "success",
            "Reseeded with 256-bit os.urandom entropy! reseed_counter reset to 1.",
        )

    if b3.button("Reset Demo DRBG", use_container_width=True):
        st.session_state["learn_drbg"] = HMACDRBG(reseed_interval=3)
        st.session_state["learn_drbg_msg"] = ("info", "Reset DRBG instance.")
        st.rerun()

    snap = drbg.state_snapshot()
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Reseed Counter", f"{snap['reseed_counter']} / {snap['reseed_interval']}")
    m2.metric("Bytes Generated", snap["total_bytes_generated"])
    m3.metric("SHA-256(K) prefix", snap["k_sha256_prefix"])
    m4.metric("SHA-256(V) prefix", snap["v_sha256_prefix"])

    level, text = st.session_state["learn_drbg_msg"]
    if level == "success":
        st.success(text)
    elif level == "error":
        st.error(text)
    else:
        st.info(text)

st.warning(
    "**Honest Limitations:** (1) Passing NIST SP 800-22 or chi-square tests is statistical evidence, "
    "never proof of security (`MTGen` passes too). (2) Our `HMAC_DRBG` is educational; production "
    "software should always use audited OS CSPRNGs (`secrets`) or validated libraries (`cryptography`/OpenSSL)."
)
