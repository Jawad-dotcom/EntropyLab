"""Page 2: Side-by-Side Comparison of MTGen vs SecureGen vs HMAC_DRBG."""

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from core.generators import HMACDRBG, MTGen, SecureGen
from core.logger import log_event
from core.stats.basic import analyze_bytes
from core.stats.nist_tests import run_nist_suite
from ui_components import ICON_PATH, apply_ui_polish, page_banner, step_header, style_plotly

st.set_page_config(page_title="EntropyLab", page_icon=str(ICON_PATH) if ICON_PATH.exists() else None, layout="wide")
palette = apply_ui_polish()
page_banner(
    "2. Compare Generators",
    "Evaluate `random` (MT19937), `secrets` (OS CSPRNG), and `HMAC_DRBG` across descriptive stats, NIST tests, and security.",
)

col_in, col_right = st.columns([0.9, 2.0], gap="large")

with col_in:
    with st.container(border=True):
        step_header(1, "Sample Configuration")
        sample_bytes = st.slider(
            "Sample size (bytes per generator)",
            min_value=512,
            max_value=50_000,
            value=4096,
            step=512,
        )
        seed_text = st.text_input("MTGen seed", value="2026")
        compare_clicked = st.button("Run Comparison", type="primary", use_container_width=True)

if compare_clicked:
    if not seed_text.strip():
        st.error("Please enter a seed for MTGen.")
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
                "mt": mt_stats, "sec": sec_stats, "drbg": drbg_stats,
                "mt_nist": mt_nist, "sec_nist": sec_nist, "drbg_nist": drbg_nist,
            }
            log_event(
                "COMPARE",
                "MTGen vs SecureGen vs HMAC_DRBG",
                f"{sample_bytes} bytes each",
                f"NIST MT={mt_nist['passed_count']}/5, SEC={sec_nist['passed_count']}/5, DRBG={drbg_nist['passed_count']}/5",
            )
        except (ValueError, TypeError) as exc:
            st.error(f"Comparison error: {exc}")

comp = st.session_state.get("compare_result")

with col_right:
    with st.container(border=True):
        step_header(2, "Execution Pipeline")
        if comp is None:
            st.write("Choose a sample size and click **Run Comparison**.")
        else:
            st.write(
                f"Generated **{comp['sample_bytes']:,} bytes** from `MTGen`, `SecureGen`, and `HMACDRBG`, "
                "then ran descriptive statistics, chi-square uniformity, and 5 NIST SP 800-22 tests."
            )
            st.info(
                "`MTGen` usually passes statistical uniformity tests just like `SecureGen`. "
                "Statistical tests measure distribution balance, not resistance to state recovery."
            )

    with st.container(border=True):
        step_header(3, "Comparison Output")
        if comp is None:
            st.info("Comparison metrics, NIST p-values, and histogram overlay will appear here.")
        else:
            mt_s, sec_s, drbg_s = comp["mt"], comp["sec"], comp["drbg"]
            rows = [
                ("Mean (ideal 127.5)", f"{mt_s['mean']:.2f}", f"{sec_s['mean']:.2f}", f"{drbg_s['mean']:.2f}"),
                ("Std Dev (ideal 73.9)", f"{mt_s['std_dev']:.2f}", f"{sec_s['std_dev']:.2f}", f"{drbg_s['std_dev']:.2f}"),
                ("Shannon Entropy (max 8.0)", f"{mt_s['shannon_entropy_byte']:.3f}", f"{sec_s['shannon_entropy_byte']:.3f}", f"{drbg_s['shannon_entropy_byte']:.3f}"),
                ("Min-Entropy (max 8.0)", f"{mt_s['min_entropy_byte']:.3f}", f"{sec_s['min_entropy_byte']:.3f}", f"{drbg_s['min_entropy_byte']:.3f}"),
                ("Monobit 1s Ratio (ideal 0.50)", f"{mt_s['monobit']['one_ratio']:.4f}", f"{sec_s['monobit']['one_ratio']:.4f}", f"{drbg_s['monobit']['one_ratio']:.4f}"),
                ("Lag-1 Autocorr (ideal 0.0)", f"{mt_s['lag1_autocorrelation']:.4f}", f"{sec_s['lag1_autocorrelation']:.4f}", f"{drbg_s['lag1_autocorrelation']:.4f}"),
                ("Chi-Square p-value", f"{mt_s['chi_square']['p_value']:.4f}", f"{sec_s['chi_square']['p_value']:.4f}", f"{drbg_s['chi_square']['p_value']:.4f}"),
                ("Cryptographic Security", "BROKEN (MT19937)", "SECURE (OS CSPRNG)", "SECURE (Educational)"),
            ]
            st.dataframe(
                pd.DataFrame(rows, columns=["Metric", "MTGen (random)", "SecureGen (secrets)", "HMAC_DRBG"]),
                use_container_width=True,
                hide_index=True,
            )

            tab_nist, tab_chart = st.tabs(["NIST SP 800-22 Table", "Histogram Overlay"])
            with tab_nist:
                nist_rows = [
                    {
                        "NIST Test": t1["test"],
                        "MTGen": f"{t1['p_value']:.4f} ({'PASS' if t1['passed'] else 'FAIL'})",
                        "SecureGen": f"{t2['p_value']:.4f} ({'PASS' if t2['passed'] else 'FAIL'})",
                        "HMAC_DRBG": f"{t3['p_value']:.4f} ({'PASS' if t3['passed'] else 'FAIL'})",
                    }
                    for t1, t2, t3 in zip(
                        comp["mt_nist"]["tests"],
                        comp["sec_nist"]["tests"],
                        comp["drbg_nist"]["tests"],
                    )
                ]
                st.dataframe(pd.DataFrame(nist_rows), use_container_width=True, hide_index=True)

            with tab_chart:
                fig = go.Figure()
                fig.add_trace(go.Bar(x=mt_s["histogram"]["bin_centers"], y=mt_s["histogram"]["counts"], name="MTGen", opacity=0.55, marker_color="#F87171"))
                fig.add_trace(go.Bar(x=sec_s["histogram"]["bin_centers"], y=sec_s["histogram"]["counts"], name="SecureGen", opacity=0.55, marker_color=palette["accent"]))
                fig.add_trace(go.Bar(x=drbg_s["histogram"]["bin_centers"], y=drbg_s["histogram"]["counts"], name="HMAC_DRBG", opacity=0.55, marker_color=palette["secondary"]))
                fig.update_layout(
                    barmode="overlay",
                    title="Byte Distribution Overlay (16 bins)",
                    xaxis_title="Byte Value (0-255)",
                    yaxis_title="Count",
                )
                st.plotly_chart(style_plotly(fig, height=300), use_container_width=True)
