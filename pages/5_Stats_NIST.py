"""Page 5: NIST SP 800-22 Statistical Randomness Test Suite."""

import pandas as pd
import plotly.express as px
import streamlit as st

from core.generators import HMACDRBG, MTGen, SecureGen
from core.logger import log_event
from core.stats.nist_tests import run_nist_suite
from ui_components import apply_ui_polish, step_header

st.set_page_config(page_title="EntropyLab", layout="wide")
apply_ui_polish()

st.title("5. Stats & NIST SP 800-22 Suite")
st.caption(
    "Evaluate bitstreams using our from-scratch implementation of 5 NIST SP 800-22 tests. "
    "A test passes when p >= 0.01."
)

col_in, col_proc, col_out = st.columns([0.95, 1.0, 1.5], gap="medium")

with col_in:
    with st.container(border=True):
        step_header(1, "Input")
        source_choice = st.selectbox(
            "Bitstream Source",
            [
                "SecureGen (secrets / OS CSPRNG)",
                "HMAC_DRBG (SHA-256 / SP 800-90A)",
                "MTGen (random / MT19937)",
                "Known-Bad: All Zeros (0x00...)",
                "Known-Bad: Alternating Bits (0101...)",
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
            custom_bits = st.text_area(
                "Enter bitstring (>= 128 bits of '0' and '1')",
                value="01" * 100,
                height=120,
            )

        block_size = st.selectbox("Block Frequency M (bits)", [20, 64, 128, 256], index=2)
        apen_m = st.selectbox("Approximate Entropy m (bits)", [2, 3, 4], index=0)
        run_clicked = st.button("Run NIST SP 800-22 Suite", type="primary", use_container_width=True)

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
                raise ValueError(
                    f"Block size M ({int(block_size)}) exceeds bitstring length ({len(cleaned)}). "
                    "Choose a smaller M or paste more bits."
                )
            bitdata = cleaned
            src_label = "Custom-Bits"

        suite = run_nist_suite(
            bitdata,
            block_size=int(block_size),
            apen_m=int(apen_m),
        )
        st.session_state["nist_suite_result"] = {
            "source": src_label,
            "suite": suite,
        }
        log_event(
            "NIST_800_22",
            src_label,
            f"{suite['n_bits']} bits",
            f"{suite['passed_count']}/{suite['total_tests']} PASS",
        )
    except (ValueError, TypeError) as exc:
        st.error(f"NIST test error: {exc}")

res = st.session_state.get("nist_suite_result")

with col_proc:
    with st.container(border=True):
        step_header(2, "Processing")
        st.markdown(
            """
            Implemented from NIST SP 800-22 Rev. 1a equations:
            1. **Monobit (§2.1):** Global 0 vs 1 balance
            2. **Block Frequency (§2.2):** Local bias across M-bit chunks
            3. **Runs (§2.3):** Transition oscillation rate
            4. **Cumulative Sums (§2.13):** Random-walk excursion
            5. **Approximate Entropy (§2.12):** Multi-bit pattern complexity
            """
        )
        st.warning(
            "**Honest Limit:** Passing all 5 tests is statistical evidence against bias, "
            "**not** proof of cryptographic security."
        )

with col_out:
    with st.container(border=True):
        step_header(3, "Output")
        if res is None:
            st.info("Choose a bitstream source and click **Run NIST SP 800-22 Suite**.")
        else:
            suite = res["suite"]
            if suite["all_passed"]:
                st.success(f"{res['source']}: {suite['passed_count']}/{suite['total_tests']} PASSED (p >= 0.01)")
            else:
                st.error(f"{res['source']}: Only {suite['passed_count']}/{suite['total_tests']} passed — non-randomness detected!")

            rows = [
                {
                    "Test": t["test"],
                    "Section": t["section"],
                    "Statistic": round(t["statistic"], 4),
                    "p-value": f"{t['p_value']:.6f}",
                    "Result": "PASS" if t["passed"] else "FAIL",
                    "Details": t["note"],
                }
                for t in suite["tests"]
            ]
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

            df_plot = pd.DataFrame(
                {
                    "Test": [t["test"] for t in suite["tests"]],
                    "p_value": [t["p_value"] for t in suite["tests"]],
                }
            )
            fig = px.bar(
                df_plot,
                x="Test",
                y="p_value",
                title=f"NIST SP 800-22 p-values ({res['source']}, n={suite['n_bits']:,} bits)",
                template="plotly_dark",
            )
            fig.add_hline(
                y=0.01,
                line_dash="dash",
                line_color="#FF4B4B",
                annotation_text="alpha = 0.01",
            )
            fig.update_layout(yaxis_range=[0, 1.05], height=290, margin=dict(l=20, r=20, t=45, b=20))
            st.plotly_chart(fig, use_container_width=True)
