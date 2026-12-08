"""EntropyLab — Cryptographically Secure Random Number & Key Generation System."""

import streamlit as st

from ui_components import apply_ui_polish

st.set_page_config(page_title="EntropyLab", layout="wide")
apply_ui_polish()

st.title("EntropyLab")
st.caption(
    "Cryptographically Secure Random Number Generation, Statistical Testing, "
    "Cryptanalysis, and Key Management System"
)

st.info(
    "**How to use this app:** Every lab page shows **Step 1: Input** (what you choose) -> "
    "**Step 2: Processing** (what the algorithm does) -> **Step 3: Output** (results, charts, and safety checks)."
)

c1, c2, c3 = st.columns(3, gap="medium")
with c1:
    with st.container(border=True):
        st.subheader("1. Generate & Compare")
        st.write(
            "Compare Python's `random` (MT19937), `secrets` (OS CSPRNG), and our "
            "`HMAC_DRBG` using histograms, entropy, autocorrelation, and NIST SP 800-22."
        )
        st.page_link("pages/1_Generate.py", label="Open Random Generator ->", use_container_width=True)
        st.page_link("pages/2_Compare.py", label="Open 3-Way Comparison ->", use_container_width=True)

with c2:
    with st.container(border=True):
        st.subheader("2. Keys & Attack Lab")
        st.write(
            "Generate AES, HMAC, API tokens, Diceware passphrases, RSA/Ed25519 keys, "
            "and HKDF sub-keys—then watch 624 outputs crack `random` while `secrets` holds."
        )
        st.page_link("pages/3_Key_Lab.py", label="Open Key Lab ->", use_container_width=True)
        st.page_link("pages/4_Attack_Lab.py", label="Open MT19937 Attack Lab ->", use_container_width=True)

with c3:
    with st.container(border=True):
        st.subheader("3. NIST, Theory & Tests")
        st.write(
            "Run 5 NIST SP 800-22 tests, explore NRBG vs DRBG architecture, verify 15 "
            "automated test cases, inspect `activity.log`, or open the Bonus Lab."
        )
        st.page_link("pages/5_Stats_NIST.py", label="Open NIST SP 800-22 Suite ->", use_container_width=True)
        st.page_link("pages/6_Learn_NRBG_DRBG.py", label="Learn NRBG vs DRBG ->", use_container_width=True)

st.divider()

c4, c5 = st.columns(2, gap="medium")
with c4:
    with st.container(border=True):
        st.subheader("Tests & Sanitized Activity Log")
        st.write(
            "Run the expected-vs-actual verification suite and download `activity.log` "
            "(records only SHA-256 fingerprints, never raw keys or seeds)."
        )
        st.page_link("pages/7_Tests_Log.py", label="Open Tests & Log ->", use_container_width=True)
with c5:
    with st.container(border=True):
        st.subheader("Bonus Visualizers & PDF Export")
        st.write(
            "Inspect IBM RANDU's 15 planes in 3D, random bit bitmaps, NRBG timing jitter "
            "conditioning, speed benchmarks, and export a PDF summary report."
        )
        st.page_link("pages/8_Bonus_Lab.py", label="Open Bonus Lab ->", use_container_width=True)

st.caption(
    "Security policy: `random` (MT19937) is used strictly for comparison and attack demos. "
    "All cryptographic keys, tokens, salts, and passphrases use `secrets` / `cryptography`."
)
