"""Page 9: Zero-Knowledge Documentation, Simple Analogies & Interactive Calculators."""

from pathlib import Path

import pandas as pd
import streamlit as st

from ui_components import ICON_PATH, apply_ui_polish, page_banner

st.set_page_config(
    page_title="EntropyLab",
    page_icon=str(ICON_PATH) if ICON_PATH.exists() else None,
    layout="wide",
)
apply_ui_polish()
page_banner(
    "9. Documentation & Plain-English Guide",
    "Everything in EntropyLab explained in simple English—designed so even a complete beginner can understand and present the project confidently.",
)


def _format_duration(seconds: float) -> str:
    """Convert raw seconds into a human-friendly crack-time string."""
    if seconds < 1.0:
        return f"{seconds * 1000:.2f} milliseconds (Instant!)"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    if seconds < 3600:
        return f"{seconds / 60:.1f} minutes"
    if seconds < 86_400:
        return f"{seconds / 3600:.1f} hours"
    if seconds < 31_536_000:
        return f"{seconds / 86_400:.1f} days"
    years = seconds / 31_536_000
    if years < 1_000:
        return f"{years:.1f} years"
    if years < 1e9:
        return f"{years:,.0f} years"
    universe_ages = years / 13.8e9
    return f"{universe_ages:.2e} x age of the universe"


tab_eli5, tab_calc, tab_pages, tab_report = st.tabs(
    [
        "1. Simple Concepts (No Jargon)",
        "2. Brute-Force Crack Time Lab",
        "3. Page-by-Page Guide",
        "4. Full Technical Report",
    ]
)

with tab_eli5:
    st.subheader("Understand Cryptography in 5 Minutes")

    c1, c2 = st.columns(2, gap="medium")
    with c1:
        with st.container(border=True):
            st.markdown("#### Why can't we use Python's `random` for passwords or keys?")
            st.write(
                "Python's normal `random` module uses an algorithm called **Mersenne Twister (MT19937)**. "
                "Think of it like a pre-shuffled card deck built from one secret number (the **seed**). "
                "It looks random to the naked eye, **but once an attacker watches 624 numbers come out, "
                "they can mathematically reverse the recipe and predict every future card with 100% accuracy** "
                "(proven live on Page 4)."
            )

        with st.container(border=True):
            st.markdown("#### What makes `secrets` (CSPRNG) safe?")
            st.write(
                "Python's `secrets` module asks your **operating system** (Windows or Linux) for randomness. "
                "The OS collects unpredictable physical noise (hardware timing jitter, CPU events, interrupts) "
                "and mixes it using cryptographic one-way math. Even after watching millions of outputs, an "
                "attacker cannot work backwards to guess the next bit."
            )

        with st.container(border=True):
            st.markdown("#### NRBG vs DRBG (Rainwater vs Water Pump)")
            st.write(
                "- **NRBG (Non-Deterministic Random Bit Generator):** Like collecting real rainwater—truly "
                "unpredictable, but slow and sometimes uneven (so we filter it with **health tests + SHA-256 conditioning**).\n"
                "- **DRBG (Deterministic Random Bit Generator):** Like a high-speed water pump powered by that "
                "clean seed. Our `HMAC_DRBG` stretches a 256-bit seed into megabytes of safe random bytes and "
                "wipes/updates its state after every call (**backtracking resistance**)."
            )

    with c2:
        with st.container(border=True):
            st.markdown("#### Which Key Type Should I Use?")
            key_guide = [
                ("AES-256", "Locking files, databases, or messages with ONE shared secret key."),
                ("HMAC-256", "Proving a message or webhook was not tampered with."),
                ("API Token", "Giving a user or app a secret password to call an API."),
                ("Diceware Passphrase", "Human-memorable password built from random dictionary words."),
                ("RSA-2048 / 3072", "Public/private key pair: anyone encrypts with Public, only you decrypt with Private."),
                ("Ed25519", "Modern, super-fast digital signatures (smaller and faster than RSA)."),
                ("HKDF", "Safely splitting ONE master key into separate 'encryption' and 'authentication' keys."),
            ]
            st.dataframe(
                pd.DataFrame(key_guide, columns=["Tool", "Simple Real-World Purpose"]),
                use_container_width=True,
                hide_index=True,
            )

        with st.container(border=True):
            st.markdown("#### What do Entropy & NIST p-values mean?")
            st.write(
                "- **Shannon Entropy:** Average surprise per byte (ideal random bytes = **8.0 bits/byte**).\n"
                "- **Min-Entropy:** Worst-case difficulty if an attacker always guesses your single most common value.\n"
                "- **NIST SP 800-22 `p-value >= 0.01`:** Think of flipping a coin 1,000 times. Getting 512 heads is "
                "normal (`p >= 0.01` -> **PASS**). Getting 0 heads (`p = 0.0` -> **FAIL**) proves the coin is rigged.\n"
                "- **Golden Rule:** Passing statistics is *necessary*, not *sufficient*—`MTGen` passes all stats too, yet still gets cracked!"
            )

with tab_calc:
    st.subheader("Interactive Brute-Force Crack Time Simulator")
    st.caption(
        "Slide the number of bits of randomness (entropy) to see why 128-bit and 256-bit keys are unbreakable by brute force."
    )
    c_in, c_out = st.columns([1.0, 1.6], gap="large")
    with c_in:
        with st.container(border=True):
            entropy_bits = st.slider("Key / Passphrase Entropy (bits)", 16, 256, 128, step=8)
            guesses_per_sec = st.select_slider(
                "Attacker Speed (guesses / second)",
                options=[1e6, 1e9, 1e11, 1e13, 1e15],
                value=1e11,
                format_func=lambda v: {
                    1e6: "1 Million/s (Laptop)",
                    1e9: "1 Billion/s (Fast GPU)",
                    1e11: "100 Billion/s (GPU Rig)",
                    1e13: "10 Trillion/s (Nation-State)",
                    1e15: "1 Quadrillion/s (Massive Cluster)",
                }[v],
            )
    with c_out:
        with st.container(border=True):
            # Average brute-force takes 2^(bits - 1) tries (half the keyspace).
            avg_guesses = 2.0 ** (entropy_bits - 1)
            avg_seconds = avg_guesses / guesses_per_sec
            m1, m2 = st.columns(2)
            m1.metric("Total Possible Keys", f"2^{entropy_bits}")
            m2.metric("Average Crack Time", _format_duration(avg_seconds))

            if entropy_bits < 64:
                st.error("UNSAFE: Can be cracked quickly on modern hardware.")
            elif entropy_bits < 112:
                st.warning("MODERATE: Suitable only for rate-limited logins, not cryptographic keys.")
            else:
                st.success("CRYPTOGRAPHIC GRADE: Completely infeasible to brute-force.")

with tab_pages:
    st.subheader("Quick Walkthrough of All Pages in EntropyLab")
    walkthrough = [
        ("1. Generate", "Pick `SecureGen` or `MTGen` -> generate Bytes, Bits, or Integers -> inspect histogram & chi-square."),
        ("2. Compare", "Compare `random`, `secrets`, and `HMAC_DRBG` side by side. Notice all three pass statistical checks!"),
        ("3. Key Lab", "Create AES, HMAC, Tokens, Diceware, RSA, Ed25519, or HKDF keys. Private keys stay hidden until checked."),
        ("4. Attack Lab", "Run the 624-word cracker on Both: `MTGen` breaks 100% (1000/1000); `SecureGen` stays at 0%."),
        ("5. NIST Suite", "Test `SecureGen` (5/5 PASS) vs `All-Zeros` (0/5) and `Alternating 0101` (catches Runs & ApEn)."),
        ("6. NRBG vs DRBG", "View the NIST SP 800-90A/B architecture flow and trigger `HMAC_DRBG` forced reseed live."),
        ("7. Tests & Log", "Click **Run Tests** for the 15-case PASS/FAIL table and download `activity.log` (fingerprints only)."),
        ("8. Bonus Lab", "Rotate IBM RANDU's 15-plane 3D cube, render bitmaps, test NRBG stuck-fault RCT, benchmark speed, export PDF."),
    ]
    st.dataframe(
        pd.DataFrame(walkthrough, columns=["Page", "What to Click & What You Will See"]),
        use_container_width=True,
        hide_index=True,
    )

with tab_report:
    st.subheader("Project Technical Report (`docs/TECHNICAL_REPORT.md`)")
    report_path = Path(__file__).resolve().parent.parent / "docs" / "TECHNICAL_REPORT.md"
    if report_path.exists():
        report_md = report_path.read_text(encoding="utf-8")
        st.download_button(
            "Download TECHNICAL_REPORT.md",
            data=report_md,
            file_name="EntropyLab_Technical_Report.md",
            mime="text/markdown",
        )
        with st.container(border=True):
            st.markdown(report_md)
    else:
        st.info("Technical report file not found at `docs/TECHNICAL_REPORT.md`.")
