"""EntropyLab — Cryptographically Secure Random Number & Key Generation System."""

import streamlit as st

from ui_components import ICON_PATH, LOGO_PATH, apply_ui_polish

st.set_page_config(
    page_title="EntropyLab",
    page_icon=str(ICON_PATH) if ICON_PATH.exists() else None,
    layout="wide",
)
apply_ui_polish()

head_logo, head_text = st.columns([0.85, 3.3], vertical_alignment="center")
with head_logo:
    if LOGO_PATH.exists():
        st.image(str(LOGO_PATH), use_container_width=True)
with head_text:
    st.markdown("## Cryptographically Secure Random Number & Key System")
    st.write(
        "Applied-cryptography workbench for random bit generation, statistical evaluation, "
        "MT19937 state-recovery cryptanalysis, NIST SP 800-90A/B architecture, and key management."
    )

st.divider()

c1, c2, c3, c4 = st.columns(4, gap="medium")
with c1:
    with st.container(border=True):
        st.subheader("1. Generate")
        st.write("Sample bytes, bits, or integers from `MTGen` (`random`) or `SecureGen` (`secrets`).")
        st.page_link("pages/1_Generate.py", label="Open Generator", use_container_width=True)

with c2:
    with st.container(border=True):
        st.subheader("2. Compare")
        st.write("Compare `MTGen`, `SecureGen`, and `HMAC_DRBG` across stats, histograms, and NIST tests.")
        st.page_link("pages/2_Compare.py", label="Open Compare", use_container_width=True)

with c3:
    with st.container(border=True):
        st.subheader("3. Key Lab")
        st.write("Generate AES, HMAC, API tokens, Diceware passphrases, RSA, Ed25519, and HKDF sub-keys.")
        st.page_link("pages/3_Key_Lab.py", label="Open Key Lab", use_container_width=True)

with c4:
    with st.container(border=True):
        st.subheader("4. Attack Lab")
        st.write("Recover MT19937 internal state from 624 outputs and verify `secrets` resistance.")
        st.page_link("pages/4_Attack_Lab.py", label="Open Attack Lab", use_container_width=True)

c5, c6, c7, c8 = st.columns(4, gap="medium")
with c5:
    with st.container(border=True):
        st.subheader("5. NIST Suite")
        st.write("Run 5 NIST SP 800-22 tests (Monobit, Block Freq, Runs, Cusum, ApEn).")
        st.page_link("pages/5_Stats_NIST.py", label="Open NIST Suite", use_container_width=True)

with c6:
    with st.container(border=True):
        st.subheader("6. NRBG & DRBG")
        st.write("SP 800-90A/B architecture diagram, security properties, and live reseed demo.")
        st.page_link("pages/6_Learn_NRBG_DRBG.py", label="Open Architecture", use_container_width=True)

with c7:
    with st.container(border=True):
        st.subheader("7. Tests & Log")
        st.write("Run 15 verification cases and inspect or download sanitized `activity.log`.")
        st.page_link("pages/7_Tests_Log.py", label="Open Tests & Log", use_container_width=True)

with c8:
    with st.container(border=True):
        st.subheader("8. Bonus Lab")
        st.write("RANDU 3D planes, bit bitmaps, NRBG jitter conditioning, benchmarks, and PDF report.")
        st.page_link("pages/8_Bonus_Lab.py", label="Open Bonus Lab", use_container_width=True)

st.caption(
    "Design rule: every lab separates Input, Processing, and Output. Keys and seeds are never written to logs."
)
