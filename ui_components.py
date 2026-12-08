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
        "bg_pattern": "linear-gradient(rgba(0, 255, 102, 0.03) 1px, transparent 1px), linear-gradient(90deg, rgba(0, 255, 102, 0.03) 1px, transparent 1px)",
        "bg_size": "28px 28px",
        "surface": "#060A07",
        "sidebar": "#030604",
        "border": "#143821",
        "accent": "#00FF66",
        "secondary": "#00D4AA",
        "text": "#E6FCEF",
        "muted": "#6EE7B7",
        "font": "'Cascadia Code', 'JetBrains Mono', 'Consolas', monospace",
        "radius": "6px",
    },
    "Crimson Red Team": {
        "bg": "#070203",
        "bg_pattern": "radial-gradient(circle at 18% 12%, rgba(255, 46, 76, 0.14), transparent 40%), radial-gradient(circle at 84% 82%, rgba(220, 38, 38, 0.10), transparent 44%), linear-gradient(rgba(255, 46, 76, 0.025) 1px, transparent 1px), linear-gradient(90deg, rgba(255, 46, 76, 0.025) 1px, transparent 1px)",
        "bg_size": "100% 100%, 100% 100%, 32px 32px, 32px 32px",
        "surface": "#120709",
        "sidebar": "#0C0405",
        "border": "#42151C",
        "accent": "#FF2E4C",
        "secondary": "#FB7185",
        "text": "#FFE4E8",
        "muted": "#FDA4AF",
        "font": "'Cascadia Code', 'Consolas', monospace",
        "radius": "6px",
    },
    "Pure Black (Minimal)": {
        "bg": "#000000",
        "bg_pattern": "none",
        "bg_size": "auto",
        "surface": "#0A0A0A",
        "sidebar": "#050505",
        "border": "#262626",
        "accent": "#F3F4F6",
        "secondary": "#38BDF8",
        "text": "#F9FAFB",
        "muted": "#9CA3AF",
        "font": "'Inter', 'Segoe UI', sans-serif",
        "radius": "6px",
    },
    "Deep Ocean Mesh": {
        "bg": "#050A14",
        "bg_pattern": "radial-gradient(circle at 20% 18%, rgba(56, 189, 248, 0.14), transparent 42%), radial-gradient(circle at 82% 80%, rgba(99, 102, 241, 0.12), transparent 44%)",
        "bg_size": "100% 100%, 100% 100%",
        "surface": "#0B1324",
        "sidebar": "#070D1A",
        "border": "#1D3254",
        "accent": "#38BDF8",
        "secondary": "#818CF8",
        "text": "#E2E8F0",
        "muted": "#94A3B8",
        "font": "'Inter', 'Segoe UI', sans-serif",
        "radius": "8px",
    },
    "Cyber Purple Glow": {
        "bg": "#090612",
        "bg_pattern": "radial-gradient(circle at 18% 15%, rgba(168, 85, 247, 0.15), transparent 42%), radial-gradient(circle at 82% 84%, rgba(236, 72, 153, 0.10), transparent 44%)",
        "bg_size": "100% 100%, 100% 100%",
        "surface": "#120D24",
        "sidebar": "#0D091A",
        "border": "#312359",
        "accent": "#C084FC",
        "secondary": "#F472B6",
        "text": "#F3E8FF",
        "muted": "#C4B5FD",
        "font": "'Inter', 'Segoe UI', sans-serif",
        "radius": "8px",
    },
    "Amber Radar": {
        "bg": "#080602",
        "bg_pattern": "radial-gradient(circle at 22% 16%, rgba(245, 158, 11, 0.12), transparent 42%), linear-gradient(rgba(245, 158, 11, 0.025) 1px, transparent 1px), linear-gradient(90deg, rgba(245, 158, 11, 0.025) 1px, transparent 1px)",
        "bg_size": "100% 100%, 30px 30px, 30px 30px",
        "surface": "#120E05",
        "sidebar": "#0C0903",
        "border": "#3D2D0D",
        "accent": "#F59E0B",
        "secondary": "#FBBF24",
        "text": "#FEF3C7",
        "muted": "#FCD34D",
        "font": "'Cascadia Code', 'Consolas', monospace",
        "radius": "6px",
    },
}


def get_theme_palette() -> dict[str, str]:
    """Return the active theme color dictionary stored safely in session state."""
    choice = st.session_state.get("persisted_theme", "Pure Black (Hacker Ops)")
    return THEMES.get(choice, THEMES["Pure Black (Hacker Ops)"])


def apply_ui_polish() -> dict[str, str]:
    """Render persistent theme selector, logo, seamless header, and responsive CSS."""
    if LOGO_PATH.exists() and ICON_PATH.exists():
        st.logo(str(LOGO_PATH), size="large", icon_image=str(ICON_PATH))

    theme_names = list(THEMES.keys())
    if "persisted_theme" not in st.session_state or st.session_state["persisted_theme"] not in THEMES:
        st.session_state["persisted_theme"] = theme_names[0]

    with st.sidebar:
        current_idx = theme_names.index(st.session_state["persisted_theme"])
        # Avoid binding widget `key=` across multipage switches so Streamlit never resets it.
        selected = st.selectbox(
            "Theme",
            theme_names,
            index=current_idx,
            help="Persists across all pages and tabs.",
        )
        if selected != st.session_state["persisted_theme"]:
            st.session_state["persisted_theme"] = selected
            st.rerun()

    palette = get_theme_palette()
    bg_img = palette["bg_pattern"]
    st.markdown(
        f"""
        <style>
        /* Seamless transparent top bar */
        header[data-testid="stHeader"],
        .stAppHeader,
        [data-testid="stToolbar"] {{
            background: transparent !important;
            border-bottom: none !important;
            box-shadow: none !important;
        }}
        [data-testid="stDecoration"] {{
            display: none !important;
        }}

        /* Main app background + pattern across all containers */
        html, body,
        .stApp,
        [data-testid="stAppViewContainer"],
        [data-testid="stMain"] {{
            background-color: {palette['bg']} !important;
            background-image: {bg_img} !important;
            background-size: {palette['bg_size']} !important;
            background-attachment: fixed !important;
            color: {palette['text']} !important;
        }}

        /* Sidebar full background & border override */
        section[data-testid="stSidebar"],
        section[data-testid="stSidebar"] > div,
        [data-testid="stSidebarContent"],
        [data-testid="stSidebarHeader"] {{
            background-color: {palette['sidebar']} !important;
            color: {palette['text']} !important;
        }}
        section[data-testid="stSidebar"] {{
            border-right: 1px solid {palette['border']} !important;
        }}
        [data-testid="stSidebarNavLink"] span {{
            color: {palette['text']} !important;
        }}

        .block-container {{
            padding-top: 2.3rem;
            padding-bottom: 2.4rem;
            padding-left: clamp(1rem, 2.5vw, 2.5rem);
            padding-right: clamp(1rem, 2.5vw, 2.5rem);
            max-width: 1360px;
        }}

        h1 {{
            font-family: {palette['font']} !important;
            font-size: clamp(1.5rem, 2.6vw, 2.15rem) !important;
            letter-spacing: -0.01em;
            margin-top: 0 !important;
            color: {palette['text']} !important;
        }}
        h2, h3, h4 {{
            font-family: {palette['font']} !important;
            letter-spacing: -0.01em;
            color: {palette['text']} !important;
        }}
        code, pre {{
            font-family: 'Cascadia Code', 'Consolas', monospace !important;
            max-width: 100%;
            overflow-x: auto;
        }}

        div[data-testid="stMetric"] {{
            background-color: {palette['surface']} !important;
            border: 1px solid {palette['border']} !important;
            border-radius: {palette['radius']} !important;
            padding: 11px 14px;
            min-width: 0;
        }}
        div[data-testid="stMetricValue"] {{
            font-size: clamp(1.05rem, 1.9vw, 1.55rem) !important;
            color: {palette['accent']} !important;
            white-space: normal !important;
            overflow-wrap: anywhere;
        }}
        div[data-testid="stMetricLabel"] {{
            white-space: normal !important;
        }}

        div[data-testid="stVerticalBlockBorderWrapper"] {{
            border-color: {palette['border']} !important;
            background-color: {palette['surface']} !important;
            border-radius: {palette['radius']} !important;
        }}
        div[data-testid="stVerticalBlockBorderWrapper"]:hover {{
            border-color: {palette['accent']} !important;
        }}
        .stButton > button[kind="primary"] {{
            background-color: {palette['accent']} !important;
            color: #000000 !important;
            border: none !important;
            font-family: {palette['font']} !important;
            font-weight: 700 !important;
            border-radius: {palette['radius']} !important;
        }}
        .stTabs [aria-selected="true"] {{
            color: {palette['accent']} !important;
            border-bottom-color: {palette['accent']} !important;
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
