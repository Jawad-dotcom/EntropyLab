"""Page 1: Random Number Generator Playground (MTGen vs SecureGen)."""

import base64

import pandas as pd
import plotly.express as px
import streamlit as st

from core.generators import MTGen, SecureGen
from core.logger import log_event
from core.stats.basic import analyze_bytes, analyze_integers, bitstring_to_array
from ui_components import apply_ui_polish, step_header

st.set_page_config(page_title="EntropyLab", layout="wide")
apply_ui_polish()

st.title("1. Random Number Generator")
st.caption(
    "Generate bytes, bitstrings, or bounded integers using `MTGen` (`random`) or "
    "`SecureGen` (`secrets`) and inspect Input -> Processing -> Output."
)

col_in, col_proc, col_out = st.columns([1.0, 1.0, 1.35], gap="medium")

with col_in:
    with st.container(border=True):
        step_header(1, "Input")
        gen_choice = st.radio(
            "Generator Engine",
            ["SecureGen (secrets / OS CSPRNG)", "MTGen (random / MT19937)"],
            help="SecureGen uses the OS CSPRNG; MTGen is deterministic and non-cryptographic.",
        )
        is_mt = gen_choice.startswith("MTGen")

        seed_value = None
        seed_error = None
        if is_mt:
            use_seed = st.checkbox("Use custom seed (reproducible)", value=True)
            if use_seed:
                raw_seed = st.text_input("Seed (integer or text)", value="42")
                if not raw_seed.strip():
                    seed_error = "Seed cannot be empty when custom seed is enabled."
                else:
                    try:
                        seed_value = int(raw_seed.strip())
                    except ValueError:
                        seed_value = raw_seed.strip()
        else:
            st.info("`SecureGen` pulls entropy from the OS kernel CSPRNG and cannot be seeded.")

        mode = st.selectbox("Output Mode", ["Bytes", "Bits", "Integers (randint)"])

        if mode == "Bytes":
            count = st.number_input("Byte count", min_value=1, max_value=200_000, value=256, step=64)
            low, high = 0, 255
        elif mode == "Bits":
            count = st.number_input("Bit count", min_value=8, max_value=200_000, value=1024, step=64)
            low, high = 0, 1
        else:
            count = st.number_input("Sample count", min_value=1, max_value=50_000, value=500, step=50)
            low = st.number_input("Minimum (a)", value=1, step=1)
            high = st.number_input("Maximum (b)", value=100, step=1)

        run_clicked = st.button("Generate", type="primary", use_container_width=True)

if run_clicked:
    if seed_error:
        st.error(seed_error)
    elif mode == "Integers (randint)" and int(low) > int(high):
        st.error(f"Invalid range: minimum ({int(low)}) cannot exceed maximum ({int(high)}).")
    else:
        try:
            gen = MTGen(seed=seed_value) if is_mt else SecureGen()
            algo_label = "MTGen" if is_mt else "SecureGen"
            n = int(count)

            if mode == "Bytes":
                raw = gen.bytes(n)
                stats = analyze_bytes(raw)
                st.session_state["gen_result"] = {
                    "mode": mode,
                    "algo": algo_label,
                    "is_mt": is_mt,
                    "seeded": seed_value is not None,
                    "count": n,
                    "raw_bytes": raw,
                    "stats": stats,
                }
                log_event("GENERATE_BYTES", algo_label, f"{n} bytes", "OK")
            elif mode == "Bits":
                bitstr = gen.bits(n)
                arr = bitstring_to_array(bitstr)
                stats = analyze_integers(arr.tolist(), low=0, high=1, histogram_bins=2)
                st.session_state["gen_result"] = {
                    "mode": mode,
                    "algo": algo_label,
                    "is_mt": is_mt,
                    "seeded": seed_value is not None,
                    "count": n,
                    "bitstring": bitstr,
                    "stats": stats,
                }
                log_event("GENERATE_BITS", algo_label, f"{n} bits", "OK")
            else:
                lo, hi = int(low), int(high)
                values = [gen.randint(lo, hi) for _ in range(n)]
                stats = analyze_integers(values, low=lo, high=hi)
                st.session_state["gen_result"] = {
                    "mode": mode,
                    "algo": algo_label,
                    "is_mt": is_mt,
                    "seeded": seed_value is not None,
                    "count": n,
                    "low": lo,
                    "high": hi,
                    "values": values,
                    "stats": stats,
                }
                log_event("GENERATE_RANDINT", algo_label, f"{n} ints [{lo},{hi}]", "OK")
        except (ValueError, TypeError) as exc:
            st.error(f"Generation failed: {exc}")

result = st.session_state.get("gen_result")

with col_proc:
    with st.container(border=True):
        step_header(2, "Processing")
        if result is None:
            st.write("Choose a generator and click **Generate** on the left.")
        else:
            method_name = "bytes" if result["mode"] == "Bytes" else ("bits" if result["mode"] == "Bits" else "randint")
            steps = [
                f"1. Created `{result['algo']}`"
                + (
                    " with user seed (seed NOT logged)"
                    if result["is_mt"] and result["seeded"]
                    else (" with default OS seed" if result["is_mt"] else " backed by OS CSPRNG (`secrets`)")
                ),
                f"2. Called `.{method_name}()` for **{result['count']:,}** item(s)",
                "3. Computed mean, variance, Shannon & min-entropy, lag-1 autocorrelation, and chi-square test",
                "4. Appended sanitized audit record to `logs/activity.log`",
            ]
            for step in steps:
                st.markdown(f"- {step}")

            if result["is_mt"]:
                st.warning("MT19937 is **not cryptographically secure**. Never use it for keys or tokens.")
            else:
                st.success("OS CSPRNG active (`secrets` avoids modulo bias via rejection sampling).")

with col_out:
    with st.container(border=True):
        step_header(3, "Output")
        if result is None:
            st.info("No output generated yet.")
        else:
            stats = result["stats"]
            m1, m2, m3 = st.columns(3)
            m1.metric("Mean", f"{stats['mean']:.3f}")
            m2.metric("Std Dev", f"{stats['std_dev']:.3f}")
            m3.metric("Lag-1 Autocorr", f"{stats['lag1_autocorrelation']:.4f}")

            if result["mode"] == "Bytes":
                raw = result["raw_bytes"]
                st.metric(
                    "Shannon / Min-Entropy (bits/byte)",
                    f"{stats['shannon_entropy_byte']:.3f} / {stats['min_entropy_byte']:.3f}",
                )
                tab_hex, tab_b64, tab_bits = st.tabs(["Hex", "Base64", "Bit Preview"])
                with tab_hex:
                    preview = raw[:128].hex() + (" ..." if len(raw) > 128 else "")
                    st.code(preview, language="text")
                with tab_b64:
                    b64 = base64.b64encode(raw).decode("ascii")
                    st.code(b64[:180] + (" ..." if len(b64) > 180 else ""), language="text")
                with tab_bits:
                    bits_preview = "".join(f"{b:08b}" for b in raw[:32])
                    st.code(bits_preview + (" ..." if len(raw) > 32 else ""), language="text")
            elif result["mode"] == "Bits":
                bitstr = result["bitstring"]
                ones = bitstr.count("1")
                zeros = len(bitstr) - ones
                st.metric("0s / 1s Ratio", f"{zeros/len(bitstr):.3f} / {ones/len(bitstr):.3f}")
                st.code(bitstr[:256] + (" ..." if len(bitstr) > 256 else ""), language="text")
            else:
                st.metric(
                    "Shannon / Min-Entropy (bits/symbol)",
                    f"{stats['shannon_entropy']:.3f} / {stats['min_entropy']:.3f}",
                )
                st.code(str(result["values"][:40]) + (" ..." if len(result["values"]) > 40 else ""))

            chi = stats["chi_square"]
            if chi["passed"]:
                st.success(f"Chi-Square Uniformity PASS (p = {chi['p_value']:.4f} >= 0.01)")
            else:
                st.error(f"Chi-Square Uniformity FAIL (p = {chi['p_value']:.4f} < 0.01)")
            if chi.get("warning"):
                st.caption(f"Note: {chi['warning']}")

            hist = stats["histogram"]
            df_hist = pd.DataFrame({"Bin Center": hist["bin_centers"], "Count": hist["counts"]})
            fig = px.bar(
                df_hist,
                x="Bin Center",
                y="Count",
                title=f"{result['algo']} Value Distribution",
                template="plotly_dark",
            )
            fig.update_layout(height=270, margin=dict(l=20, r=20, t=40, b=20))
            st.plotly_chart(fig, use_container_width=True)
