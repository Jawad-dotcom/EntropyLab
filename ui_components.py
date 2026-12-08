"""Shared Streamlit UI theming, logo branding, and layout helpers.

Kept outside ``core/`` so cryptographic, statistical, and attack modules
remain completely testable without Streamlit.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import streamlit as st

ASSETS_DIR: Path = Path(__file__).resolve().parent / "assets"
LOGO_PATH: Path = ASSETS_DIR / "entropylab_logo.svg"
ICON_PATH: Path = ASSETS_DIR / "entropylab_icon.svg"

THEMES: dict[str, dict[str, str]] = {
    "Obsidian Slate": {
        "bg": "#0E1117",
        "surface": "#161B22",
        "sidebar": "#0B0E14",
        "border": "#2B313B",
        "accent": "#00D4AA",
        "secondary": "#38BDF8",
        "text": "#E6EDF3",
        "muted": "#8B949E",
        "font": "'Inter', 'Segoe UI', sans-serif",
    },
    "Deep Ocean": {
        "bg": "#0A101D",
        "surface": "#111A2E",
        "sidebar": "#070C16",
        "border": "#223252",
        "accent": "#38BDF8",
        "secondary": "#818CF8",
        "text": "#E2E8F0",
        "muted": "#94A3B8",
        "font": "'Inter', 'Segoe UI', sans-serif",
    },
    "Phosphor Terminal": {
        "bg": "#080C0A",
        "surface": "#0E1511",
        "sidebar": "#050806",
        "border": "#1F3528",
        "accent": "#3FB950",
        "secondary": "#D29922",
        "text": "#D9F2DF",
        "muted": "#7D9B84",
        "font": "'Cascadia Code', 'Consolas', monospace",
    },
}


def get_theme_palette() -> dict[str, str]:
    """Return the active theme color dictionary stored in session state."""
    choice = st.session_state.get("ui_theme", "Obsidian Slate")
    return THEMES.get(choice, THEMES["Obsidian Slate"])


def apply_ui_polish() -> dict[str, str]:
    """Render sidebar logo, theme selector, and clean theme CSS."""
    if LOGO_PATH.exists() and ICON_PATH.exists():
        st.logo(str(LOGO_PATH), size="large", icon_image=str(ICON_PATH))

    with st.sidebar:
        st.selectbox(
            "Theme",
            list(THEMES.keys()),
            key="ui_theme",
            help="Switch interface color palette.",
        )

    palette = get_theme_palette()
    st.markdown(
        f"""
        <style>
        .stApp {{
            background-color: {palette['bg']};
            color: {palette['text']};
        }}
        section[data-testid="stSidebar"] {{
            background-color: {palette['sidebar']};
            border-right: 1px solid {palette['border']};
        }}
        .block-container {{
            padding-top: 1.5rem;
            padding-bottom: 2.2rem;
            max-width: 1320px;
        }}
        h1, h2, h3 {{
            font-family: {palette['font']};
            letter-spacing: -0.01em;
        }}
        div[data-testid="stMetric"] {{
            background-color: {palette['surface']};
            border: 1px solid {palette['border']};
            border-radius: 8px;
            padding: 12px 14px;
        }}
        div[data-testid="stVerticalBlockBorderWrapper"] {{
            border-color: {palette['border']} !important;
            background-color: {palette['surface']}40;
            border-radius: 10px;
        }}
        .stButton > button[kind="primary"] {{
            background-color: {palette['accent']};
            color: #081014;
            border: none;
            font-weight: 600;
        }}
        .step-tag {{
            display: inline-block;
            padding: 2px 9px;
            border-radius: 4px;
            font-size: 0.72rem;
            font-weight: 700;
            letter-spacing: 0.06em;
            text-transform: uppercase;
            background: {palette['surface']};
            color: {palette['accent']};
            border: 1px solid {palette['border']};
            margin-bottom: 0.35rem;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )

    with st.sidebar:
        st.divider()
        st.caption("CSPRNG: OS `secrets` | Audit: SHA-256 fingerprints only")

    return palette


def step_header(step_num: int, title: str) -> None:
    """Render a clean, understated Input / Processing / Output section header."""
    label = {1: "1 / Input", 2: "2 / Processing", 3: "3 / Output"}.get(
        step_num, f"Step {step_num}"
    )
    st.markdown(f'<span class="step-tag">{label}</span>', unsafe_allow_html=True)
    st.subheader(title)


def page_banner(title: str, subtitle: str) -> None:
    """Render a concise, engineering-style page header."""
    st.title(title)
    st.caption(subtitle)


def style_plotly(fig: Any, height: int = 280) -> Any:
    """Apply active theme background and accent styling to a Plotly figure."""
    palette = get_theme_palette()
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor=palette["surface"],
        plot_bgcolor=palette["bg"],
        font=dict(color=palette["text"]),
        height=height,
        margin=dict(l=20, r=20, t=42, b=20),
    )
    return fig
