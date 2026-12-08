"""Page 5: NIST SP 800-22 Statistical Randomness Test Suite."""

import pandas as pd
import plotly.express as px
import streamlit as st

from core.generators import HMACDRBG, MTGen, SecureGen
from core.logger import log_event
from core.stats.nist_tests import run_nist_suite
from ui_components import ICON_PATH, apply_ui_polish, page_banner, step_header, style_plotly

st.set_page_config(page_title="EntropyLab", page_icon=str(ICON_PATH) if ICON_PATH.exists() else None, layout="wide")
palette = apply_ui_polish()
page_banner(
    "5. NIST SP 800-22 Statistical Suite",
    "From-scratch implementation of 5 NIST randomness tests. Pass threshold: p >= 0.01.",
)

col_in, col_right = st.columns([0.95, 1.9], gap="large")

with col_in:
    with st.container(border=True):
        step_header(1, "Bitstream Source")
        source_choice = st.selectbox(
            "Input Source",
            [
                "SecureGen (secrets)",
                "HMAC_DRBG (SP 800-90A)",
                "MTGen (random)",
                "Known-Bad: All Zeros (0x00...)",
                "Known-Bad: Alternating (0101...)",
                "Custom Bitstring ('0' and '1')",
            ],
        )
        n_bits = st.slider(
            "Sample Length (bits)",
            min_value=1024,
            max_value=100_000,
            value=20_000,
            step=1024,
            disabled=source_choice.startswith("Custom"),
        )
        custom_bits = ""
        if source_choice.startswith("Custom"):
            custom_bits = st.text_area("Paste bits (>= 128 bits)", value="01" * 100, height=110)

        block_size = st.selectbox("Block Frequency M (bits)", [20, 64, 128, 256], index=2)
        apen_m = st.selectbox("Approximate Entropy m (bits)", [2, 3, 4], index=0)
        run_clicked = st.button("Run NIST Tests", type="primary", use_container_width=True)

if run_clicked:
    try:
        if source_choice.startswith("SecureGen"):
            bitdata: str | bytes = SecureGen().bytes(n_bits // 8)
            src_label = "SecureGen"
        elif source_choice.startswith("HMAC_DRBG"):
            bitdata = HMACDRBG(auto_reseed=True).bytes(n_bits // 8)
            src_label = "HMAC_DRBG"
        elif source_choice.startswith("MTGen"):
            bitdata = MTGen(seed=42).bytes(n_bits // 8)
            src_label = "MTGen"
        elif source_choice.startswith("Known-Bad: All Zeros"):
            bitdata = b"\x00" * (n_bits // 8)
            src_label = "All-Zeros"
        elif source_choice.startswith("Known-Bad: Alternating"):
            bitdata = "01" * (n_bits // 2)
            src_label = "Alternating-01"
        else:
            cleaned = "".join(custom_bits.split())
            if len(cleaned) < 128:
                raise ValueError("Custom bitstring must be at least 128 bits long.")
            if int(block_size) > len(cleaned):
                raise ValueError(f"Block size M ({int(block_size)}) exceeds bitstring length ({len(cleaned)}).")
            bitdata = cleaned
            src_label = "Custom-Bits"

        suite = run_nist_suite(bitdata, block_size=int(block_size), apen_m=int(apen_m))
        st.session_state["nist_suite_result"] = {"source": src_label, "suite": suite}
        log_event("NIST_800_22", src_label, f"{suite['n_bits']} bits", f"{suite['passed_count']}/{suite['total_tests']} PASS")
    except (ValueError, TypeError) as exc:
        st.error(f"NIST test error: {exc}")

res = st.session_state.get("nist_suite_result")

with col_right:
    with st.container(border=True):
        step_header(2, "Tests Executed")
        st.write("Evaluates **Monobit (§2.1)**, **Block Frequency (§2.2)**, **Runs (§2.3)**, **Cumulative Sums (§2.13)**, and **Approximate Entropy (§2.12)**.")
        st.caption("Passing NIST statistical tests is evidence against bias, not proof of cryptographic unpredictability.")

    with st.container(border=True):
        step_header(3, "p-Value Table & Chart")
        if res is None:
            st.info("Select an input source and click **Run NIST Tests**.")
        else:
            suite = res["suite"]
            if suite["all_passed"]:
                st.success(f"{res['source']}: {suite['passed_count']}/{suite['total_tests']} PASSED (p >= 0.01)")
            else:
                st.error(f"{res['source']}: {suite['passed_count']}/{suite['total_tests']} passed — non-randomness detected.")

            rows = [
                {
                    "Test": t["test"],
                    "Section": t["section"],
                    "Statistic": round(t["statistic"], 4),
                    "p-value": f"{t['p_value']:.6f}",
                    "Result": "PASS" if t["passed"] else "FAIL",
                    "Notes": t["note"],
                }
                for t in suite["tests"]
            ]
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

            fig = px.bar(
                pd.DataFrame({"Test": [t["test"] for t in suite["tests"]], "p_value": [t["p_value"] for t in suite["tests"]]}),
                x="Test", y="p_value",
                title=f"p-values ({res['source']}, {suite['n_bits']:,} bits)",
                color_discrete_sequence=[palette["accent"]],
            )
            fig.add_hline(y=0.01, line_dash="dash", line_color="#FF4B4B", annotation_text="alpha = 0.01")
            fig.update_layout(yaxis_range=[0, 1.05])
            st.plotly_chart(style_plotly(fig, height=280), use_container_width=True)
