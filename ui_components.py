"""Shared Streamlit UI styling and friendly layout helpers for EntropyLab.

Kept outside ``core/`` so core cryptographic and statistical modules remain
100% independent of Streamlit.
"""

from __future__ import annotations

import streamlit as st


def apply_ui_polish() -> None:
    """Apply consistent dark-theme spacing, subtle card styling, and sidebar badge."""
    st.markdown(
        """
        <style>
        .block-container {
            padding-top: 1.8rem;
            padding-bottom: 2.5rem;
        }
        div[data-testid="stMetric"] {
            background-color: #161B22;
            border: 1px solid #30363D;
            border-radius: 10px;
            padding: 12px 14px;
        }
        .step-pill {
            display: inline-block;
            padding: 3px 10px;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
            letter-spacing: 0.03em;
            margin-bottom: 0.4rem;
        }
        .pill-in { background: #1F3A5F; color: #79C0FF; border: 1px solid #388BFD; }
        .pill-proc { background: #2D224D; color: #D2A8FF; border: 1px solid #8957E5; }
        .pill-out { background: #12352C; color: #56D364; border: 1px solid #2EA043; }
        </style>
        """,
        unsafe_allow_html=True,
    )
    with st.sidebar:
        st.markdown("### EntropyLab")
        st.caption("CSPRNG, Key Management & Cryptanalysis Lab")
        st.divider()
        st.caption("Audit Rule: Keys, seeds & PEMs are never written to logs (SHA-256 fingerprints only).")


def step_header(step_num: int, title: str) -> None:
    """Render a color-coded Input / Processing / Output header badge."""
    css_class = {1: "pill-in", 2: "pill-proc", 3: "pill-out"}.get(step_num, "pill-in")
    label = {1: "STEP 1", 2: "STEP 2", 3: "STEP 3"}.get(step_num, f"STEP {step_num}")
    st.markdown(
        f'<span class="step-pill {css_class}">{label}</span>',
        unsafe_allow_html=True,
    )
    st.subheader(title)
