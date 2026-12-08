"""EntropyLab — Cryptographically Secure Random Number & Key Generation System."""

import streamlit as st

from core.generators import MTGen, SecureGen
from ui_components import ICON_PATH, LOGO_PATH, apply_ui_polish

st.set_page_config(
    page_title="EntropyLab",
    page_icon=str(ICON_PATH) if ICON_PATH.exists() else None,
    layout="wide",
)
apply_ui_polish()

if LOGO_PATH.exists():
    st.image(str(LOGO_PATH), width=230)

st.markdown(
    """
    <div class="cmd-bar">
        <div><span class="cmd-prompt">entropylab@crypto:~$</span> ./launch --mode=workbench --csprng=os.secrets</div>
        <div style="margin-top:0.35rem; opacity:0.88;">
            Random number generation, statistical verification, MT19937 state-recovery exploit,
            SP 800-90A/B architecture, and cryptographic key management.
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

m1, m2, m3, m4 = st.columns(4)
m1.metric("Modules", "9 Pages", "Input -> Process -> Output")
m2.metric("MT19937 Exploit", "100% Match", "624 words -> 1,000 predicted")
m3.metric("NIST SP 800-22", "5 Tests", "p >= 0.01 threshold")
m4.metric("Audit Policy", "0 Secrets Logged", "SHA-256 fingerprints only")

with st.container(border=True):
    st.markdown("#### Quick Check: Deterministic `random` vs OS `secrets`")
    st.caption("Click **Run Sample** twice: `MTGen(seed=1)` repeats identically every time; `SecureGen` never repeats.")
    d_btn, d_mt, d_sec = st.columns([0.9, 1.3, 1.3], vertical_alignment="center")
    if d_btn.button("Run Sample", type="primary", use_container_width=True) or "home_demo" not in st.session_state:
        st.session_state["home_demo"] = {
            "mt": MTGen(seed=1).bytes(16).hex(),
            "sec": SecureGen().bytes(16).hex(),
            "runs": st.session_state.get("home_demo", {}).get("runs", 0) + 1,
        }
    demo = st.session_state["home_demo"]
    d_mt.code(f"[INSECURE] MTGen(seed=1) #{demo['runs']}\n{demo['mt']}", language="text")
    d_sec.code(f"[SECURE]   SecureGen()   #{demo['runs']}\n{demo['sec']}", language="text")

st.divider()
st.subheader("Lab Modules")

c1, c2, c3 = st.columns(3, gap="medium")
with c1:
    with st.container(border=True):
        st.markdown("#### [01] Generator")
        st.write("Sample bytes, bits, or integers from `MTGen` (`random`) or `SecureGen` (`secrets`).")
        st.page_link("pages/1_Generate.py", label="Open 01_Generate", use_container_width=True)

with c2:
    with st.container(border=True):
        st.markdown("#### [02] Compare")
        st.write("Compare `random`, `secrets`, and `HMAC_DRBG` stats, histograms, and NIST p-values.")
        st.page_link("pages/2_Compare.py", label="Open 02_Compare", use_container_width=True)

with c3:
    with st.container(border=True):
        st.markdown("#### [03] Key Lab")
        st.write("Generate AES, HMAC, Tokens, Diceware passphrases, RSA, Ed25519, and HKDF keys.")
        st.page_link("pages/3_Key_Lab.py", label="Open 03_Key_Lab", use_container_width=True)

c4, c5, c6 = st.columns(3, gap="medium")
with c4:
    with st.container(border=True):
        st.markdown("#### [04] Attack Lab")
        st.write("Recover MT19937 state from 624 outputs (100% prediction) vs `secrets` failure.")
        st.page_link("pages/4_Attack_Lab.py", label="Open 04_Attack_Lab", use_container_width=True)

with c5:
    with st.container(border=True):
        st.markdown("#### [05] NIST SP 800-22")
        st.write("Execute 5 NIST randomness tests on CSPRNG outputs and known-bad inputs.")
        st.page_link("pages/5_Stats_NIST.py", label="Open 05_Stats_NIST", use_container_width=True)

with c6:
    with st.container(border=True):
        st.markdown("#### [06] NRBG & DRBG")
        st.write("SP 800-90A/B architecture flow, security properties, and live reseed-limit demo.")
        st.page_link("pages/6_Learn_NRBG_DRBG.py", label="Open 06_Learn", use_container_width=True)

c7, c8, c9 = st.columns(3, gap="medium")
with c7:
    with st.container(border=True):
        st.markdown("#### [07] Tests & Audit Log")
        st.write("Run 15 automated verification checks and download sanitized `activity.log`.")
        st.page_link("pages/7_Tests_Log.py", label="Open 07_Tests_Log", use_container_width=True)

with c8:
    with st.container(border=True):
        st.markdown("#### [08] Bonus Lab")
        st.write("IBM RANDU 3D planes, bit bitmaps, NRBG jitter RCT, speed benchmarks, PDF export.")
        st.page_link("pages/8_Bonus_Lab.py", label="Open 08_Bonus_Lab", use_container_width=True)

with c9:
    with st.container(border=True):
        st.markdown("#### [09] Docs & Simple Guide")
        st.write("Plain-English cryptography explanations, crack-time calculator, and full report.")
        st.page_link("pages/9_Docs_Glossary.py", label="Open 09_Docs_Guide", use_container_width=True)
