"""Page 2: Side-by-Side Comparison of MTGen vs SecureGen vs HMAC_DRBG."""

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from core.generators import HMACDRBG, MTGen, SecureGen
from core.logger import log_event
from core.stats.basic import analyze_bytes
from core.stats.nist_tests import run_nist_suite
from ui_components import apply_ui_polish, step_header

st.set_page_config(page_title="EntropyLab", layout="wide")
apply_ui_polish()

st.title("2. Compare: `random` vs `secrets` vs `HMAC_DRBG`")
st.caption(
    "Compare statistical quality, histograms, NIST SP 800-22 p-values, and cryptographic "
    "security across `MTGen`, `SecureGen`, and `HMAC_DRBG`."
)

col_in, col_proc, col_out = st.columns([0.9, 1.0, 1.6], gap="medium")

with col_in:
    with st.container(border=True):
        step_header(1, "Input")
        sample_bytes = st.slider(
            "Sample size (bytes per generator)",
            min_value=512,
            max_value=50_000,
            value=4096,
            step=512,
        )
        seed_text = st.text_input("MTGen seed (int or text)", value="2026")
        compare_clicked = st.button("Run Comparison", type="primary", use_container_width=True)

if compare_clicked:
    if not seed_text.strip():
        st.error("Please enter a non-empty seed for MTGen.")
    else:
        try:
            try:
                parsed_seed: int | str = int(seed_text.strip())
            except ValueError:
                parsed_seed = seed_text.strip()

            mt_data = MTGen(seed=parsed_seed).bytes(sample_bytes)
            sec_data = SecureGen().bytes(sample_bytes)
            drbg_data = HMACDRBG(auto_reseed=True).bytes(sample_bytes)

            mt_stats = analyze_bytes(mt_data)
            sec_stats = analyze_bytes(sec_data)
            drbg_stats = analyze_bytes(drbg_data)

            mt_nist = run_nist_suite(mt_data)
            sec_nist = run_nist_suite(sec_data)
            drbg_nist = run_nist_suite(drbg_data)

            st.session_state["compare_result"] = {
                "sample_bytes": sample_bytes,
                "mt": mt_stats,
                "sec": sec_stats,
                "drbg": drbg_stats,
                "mt_nist": mt_nist,
                "sec_nist": sec_nist,
                "drbg_nist": drbg_nist,
            }
            log_event(
                "COMPARE",
                "MTGen vs SecureGen vs HMAC_DRBG",
                f"{sample_bytes} bytes each",
                (
                    f"NIST MT={mt_nist['passed_count']}/5, "
                    f"SEC={sec_nist['passed_count']}/5, "
                    f"DRBG={drbg_nist['passed_count']}/5"
                ),
            )
        except (ValueError, TypeError) as exc:
            st.error(f"Comparison error: {exc}")

comp = st.session_state.get("compare_result")

with col_proc:
    with st.container(border=True):
        step_header(2, "Processing")
        if comp is None:
            st.write("Choose a sample size and click **Run Comparison**.")
        else:
            st.markdown(
                f"""
                - Generated **{comp['sample_bytes']:,} bytes** ({comp['sample_bytes']*8:,} bits) from:
                  1. `MTGen` (`random`, non-cryptographic MT19937)
                  2. `SecureGen` (`secrets`, OS kernel CSPRNG)
                  3. `HMACDRBG` (SP 800-90A HMAC-SHA256 seeded from `os.urandom`)
                - Computed descriptive stats, entropy, autocorrelation, chi-square, and all 5 NIST SP 800-22 tests.
                """
            )
            st.info(
                "**Takeaway:** `MTGen` usually passes statistical tests just like `SecureGen`! "
                "Statistics verify distribution balance, **not** resistance to state-recovery attacks (see Page 4)."
            )

with col_out:
    with st.container(border=True):
        step_header(3, "Output")
        if comp is None:
            st.info("Run a comparison to inspect tables, NIST results, and histograms.")
        else:
            mt_s, sec_s, drbg_s = comp["mt"], comp["sec"], comp["drbg"]
            rows = [
                ("Mean (ideal 127.5)", f"{mt_s['mean']:.3f}", f"{sec_s['mean']:.3f}", f"{drbg_s['mean']:.3f}"),
                ("Variance (ideal 5461.25)", f"{mt_s['variance']:.1f}", f"{sec_s['variance']:.1f}", f"{drbg_s['variance']:.1f}"),
                ("Std Dev (ideal 73.90)", f"{mt_s['std_dev']:.3f}", f"{sec_s['std_dev']:.3f}", f"{drbg_s['std_dev']:.3f}"),
                ("Shannon Entropy (bits/byte)", f"{mt_s['shannon_entropy_byte']:.4f}", f"{sec_s['shannon_entropy_byte']:.4f}", f"{drbg_s['shannon_entropy_byte']:.4f}"),
                ("Min-Entropy (bits/byte)", f"{mt_s['min_entropy_byte']:.4f}", f"{sec_s['min_entropy_byte']:.4f}", f"{drbg_s['min_entropy_byte']:.4f}"),
                ("Monobit 1s Ratio (ideal 0.50)", f"{mt_s['monobit']['one_ratio']:.4f}", f"{sec_s['monobit']['one_ratio']:.4f}", f"{drbg_s['monobit']['one_ratio']:.4f}"),
                ("Lag-1 Autocorrelation", f"{mt_s['lag1_autocorrelation']:.4f}", f"{sec_s['lag1_autocorrelation']:.4f}", f"{drbg_s['lag1_autocorrelation']:.4f}"),
                ("Chi-Square p-value", f"{mt_s['chi_square']['p_value']:.4f}", f"{sec_s['chi_square']['p_value']:.4f}", f"{drbg_s['chi_square']['p_value']:.4f}"),
                ("Cryptographic Security", "BROKEN (MT19937)", "SECURE (OS CSPRNG)", "SECURE (Educational SP 800-90A)"),
            ]
            st.dataframe(
                pd.DataFrame(rows, columns=["Metric", "MTGen (random)", "SecureGen (secrets)", "HMAC_DRBG (SHA-256)"]),
                use_container_width=True,
                hide_index=True,
            )

            st.markdown("#### NIST SP 800-22 Subset (PASS if p >= 0.01)")
            nist_rows = []
            for t_mt, t_sec, t_drbg in zip(
                comp["mt_nist"]["tests"],
                comp["sec_nist"]["tests"],
                comp["drbg_nist"]["tests"],
            ):
                nist_rows.append(
                    {
                        "NIST Test": t_mt["test"],
                        "MTGen": f"{t_mt['p_value']:.4f} ({'PASS' if t_mt['passed'] else 'FAIL'})",
                        "SecureGen": f"{t_sec['p_value']:.4f} ({'PASS' if t_sec['passed'] else 'FAIL'})",
                        "HMAC_DRBG": f"{t_drbg['p_value']:.4f} ({'PASS' if t_drbg['passed'] else 'FAIL'})",
                    }
                )
            st.dataframe(pd.DataFrame(nist_rows), use_container_width=True, hide_index=True)

            fig = go.Figure()
            fig.add_trace(
                go.Bar(x=mt_s["histogram"]["bin_centers"], y=mt_s["histogram"]["counts"], name="MTGen", opacity=0.55)
            )
            fig.add_trace(
                go.Bar(x=sec_s["histogram"]["bin_centers"], y=sec_s["histogram"]["counts"], name="SecureGen", opacity=0.55)
            )
            fig.add_trace(
                go.Bar(x=drbg_s["histogram"]["bin_centers"], y=drbg_s["histogram"]["counts"], name="HMAC_DRBG", opacity=0.55)
            )
            fig.update_layout(
                barmode="overlay",
                template="plotly_dark",
                title="Byte Value Histogram Overlay (16 bins)",
                xaxis_title="Byte Value (0-255)",
                yaxis_title="Count",
                height=300,
                margin=dict(l=20, r=20, t=45, b=20),
            )
            st.plotly_chart(fig, use_container_width=True)
