"""Shared Streamlit UI theming, logo branding, and responsive layout helpers.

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
    "Pure Black (Hacker Ops)": {
        "bg": "#000000",
        "bg_pattern": "linear-gradient(rgba(0, 255, 102, 0.025) 1px, transparent 1px), linear-gradient(90deg, rgba(0, 255, 102, 0.025) 1px, transparent 1px)",
        "bg_size": "28px 28px",
        "surface": "#070B08",
        "sidebar": "#030504",
        "border": "#163822",
        "accent": "#00FF66",
        "secondary": "#00D4AA",
        "text": "#E2FCE9",
        "muted": "#6EE7B7",
        "font": "'Cascadia Code', 'JetBrains Mono', 'Consolas', monospace",
        "radius": "6px",
    },
    "Pure Black (Minimal)": {
        "bg": "#000000",
        "bg_pattern": "none",
        "bg_size": "auto",
        "surface": "#0A0A0A",
        "sidebar": "#050505",
        "border": "#222222",
        "accent": "#F0F6FC",
        "secondary": "#38BDF8",
        "text": "#F3F4F6",
        "muted": "#9CA3AF",
        "font": "'Inter', 'Segoe UI', sans-serif",
        "radius": "6px",
    },
    "Obsidian Slate": {
        "bg": "#0B0F17",
        "bg_pattern": "radial-gradient(circle at 18% 14%, rgba(0, 212, 170, 0.08), transparent 40%)",
        "bg_size": "100% 100%",
        "surface": "#121821",
        "sidebar": "#070A10",
        "border": "#253040",
        "accent": "#00D4AA",
        "secondary": "#38BDF8",
        "text": "#E6EDF3",
        "muted": "#8B949E",
        "font": "'Inter', 'Segoe UI', sans-serif",
        "radius": "8px",
    },
    "Deep Ocean": {
        "bg": "#060B16",
        "bg_pattern": "radial-gradient(circle at 20% 18%, rgba(56, 189, 248, 0.10), transparent 42%)",
        "bg_size": "100% 100%",
        "surface": "#0D1526",
        "sidebar": "#040811",
        "border": "#1B2B48",
        "accent": "#38BDF8",
        "secondary": "#818CF8",
        "text": "#E2E8F0",
        "muted": "#94A3B8",
        "font": "'Inter', 'Segoe UI', sans-serif",
        "radius": "8px",
    },
}


def get_theme_palette() -> dict[str, str]:
    """Return the active theme color dictionary stored in session state."""
    choice = st.session_state.get("ui_theme", "Pure Black (Hacker Ops)")
    return THEMES.get(choice, THEMES["Pure Black (Hacker Ops)"])


def apply_ui_polish() -> dict[str, str]:
    """Render sidebar logo, theme selector, seamless top bar, and responsive CSS."""
    if LOGO_PATH.exists() and ICON_PATH.exists():
        st.logo(str(LOGO_PATH), size="large", icon_image=str(ICON_PATH))

    with st.sidebar:
        st.selectbox(
            "Theme",
            list(THEMES.keys()),
            key="ui_theme",
            help="Switch between Pure Black Hacker Ops, Pure Black Minimal, Obsidian, or Deep Ocean.",
        )

    palette = get_theme_palette()
    bg_img = palette["bg_pattern"]
    st.markdown(
        f"""
        <style>
        /* Remove Streamlit's solid top header strip so background flows seamlessly */
        header[data-testid="stHeader"],
        .stAppHeader {{
            background: transparent !important;
            border-bottom: none !important;
            box-shadow: none !important;
        }}
        [data-testid="stToolbar"] {{
            background: transparent !important;
        }}
        [data-testid="stDecoration"] {{
            display: none !important;
        }}

        .stApp {{
            background-color: {palette['bg']};
            background-image: {bg_img};
            background-size: {palette['bg_size']};
            color: {palette['text']};
        }}
        section[data-testid="stSidebar"] {{
            background-color: {palette['sidebar']};
            border-right: 1px solid {palette['border']};
        }}
        .block-container {{
            padding-top: 2.3rem;
            padding-bottom: 2.4rem;
            padding-left: clamp(1rem, 2.5vw, 2.5rem);
            padding-right: clamp(1rem, 2.5vw, 2.5rem);
            max-width: 1360px;
        }}

        h1 {{
            font-family: {palette['font']};
            font-size: clamp(1.5rem, 2.6vw, 2.15rem) !important;
            letter-spacing: -0.01em;
            margin-top: 0 !important;
        }}
        h2, h3, h4 {{
            font-family: {palette['font']};
            letter-spacing: -0.01em;
        }}
        code, pre {{
            font-family: 'Cascadia Code', 'Consolas', monospace !important;
            max-width: 100%;
            overflow-x: auto;
        }}

        div[data-testid="stMetric"] {{
            background-color: {palette['surface']};
            border: 1px solid {palette['border']};
            border-radius: {palette['radius']};
            padding: 11px 14px;
            min-width: 0;
        }}
        div[data-testid="stMetricValue"] {{
            font-size: clamp(1.05rem, 1.9vw, 1.55rem) !important;
            white-space: normal !important;
            overflow-wrap: anywhere;
        }}
        div[data-testid="stMetricLabel"] {{
            white-space: normal !important;
        }}

        div[data-testid="stVerticalBlockBorderWrapper"] {{
            border-color: {palette['border']} !important;
            background-color: {palette['surface']};
            border-radius: {palette['radius']};
        }}
        div[data-testid="stVerticalBlockBorderWrapper"]:hover {{
            border-color: {palette['accent']} !important;
        }}
        .stButton > button[kind="primary"] {{
            background-color: {palette['accent']};
            color: #000000;
            border: none;
            font-family: {palette['font']};
            font-weight: 700;
            border-radius: {palette['radius']};
        }}
        .step-tag {{
            display: inline-block;
            padding: 2px 8px;
            border-radius: 3px;
            font-family: 'Cascadia Code', 'Consolas', monospace;
            font-size: 0.72rem;
            font-weight: 700;
            letter-spacing: 0.05em;
            text-transform: uppercase;
            background: {palette['bg']};
            color: {palette['accent']};
            border: 1px solid {palette['border']};
            margin-bottom: 0.35rem;
        }}
        .cmd-bar {{
            font-family: 'Cascadia Code', 'Consolas', monospace;
            font-size: clamp(0.78rem, 1.2vw, 0.88rem);
            background: {palette['surface']};
            border: 1px solid {palette['border']};
            border-left: 3px solid {palette['accent']};
            border-radius: {palette['radius']};
            padding: 0.75rem 1rem;
            margin-bottom: 0.9rem;
            color: {palette['text']};
            overflow-wrap: anywhere;
        }}
        .cmd-prompt {{
            color: {palette['accent']};
            font-weight: 700;
        }}

        /* Responsive column stacking for tablets and phones */
        @media (max-width: 960px) {{
            div[data-testid="stHorizontalBlock"] {{
                flex-wrap: wrap !important;
                gap: 0.75rem !important;
            }}
            div[data-testid="stHorizontalBlock"] > div[data-testid="stColumn"] {{
                flex: 1 1 46% !important;
                min-width: 260px !important;
            }}
        }}
        @media (max-width: 640px) {{
            .block-container {{
                padding-top: 2.8rem;
                padding-left: 0.75rem;
                padding-right: 0.75rem;
            }}
            div[data-testid="stHorizontalBlock"] > div[data-testid="stColumn"] {{
                flex: 1 1 100% !important;
                min-width: 100% !important;
            }}
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )

    with st.sidebar:
        st.divider()
        st.page_link("pages/9_Docs_Glossary.py", label="Docs & Simple Guide", use_container_width=True)
        st.caption("CSPRNG: OS secrets | Logs: SHA-256 fp only")

    return palette


def step_header(step_num: int, title: str) -> None:
    """Render a terminal-style Input / Processing / Output section header."""
    label = {1: "01 // INPUT", 2: "02 // PROCESSING", 3: "03 // OUTPUT"}.get(
        step_num, f"{step_num:02d} // STEP"
    )
    st.markdown(f'<span class="step-tag">{label}</span>', unsafe_allow_html=True)
    st.subheader(title)


def page_banner(title: str, subtitle: str) -> None:
    """Render a concise engineering page header."""
    st.title(title)
    st.caption(subtitle)


def style_plotly(fig: Any, height: int = 280) -> Any:
    """Apply active theme background and responsive legend styling to Plotly."""
    palette = get_theme_palette()
    fig.update_layout(
        template="plotly_dark",
        autosize=True,
        paper_bgcolor=palette["surface"],
        plot_bgcolor=palette["bg"],
        font=dict(color=palette["text"]),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1.0),
        height=height,
        margin=dict(l=16, r=16, t=48, b=20),
    )
    return fig
