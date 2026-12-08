"""Page 1: Random Number Generator Playground (MTGen vs SecureGen)."""

import base64

import pandas as pd
import plotly.express as px
import streamlit as st

from core.generators import MTGen, SecureGen
from core.logger import log_event
from core.stats.basic import analyze_bytes, analyze_integers, bitstring_to_array
from ui_components import ICON_PATH, apply_ui_polish, page_banner, step_header, style_plotly

st.set_page_config(page_title="EntropyLab", page_icon=str(ICON_PATH) if ICON_PATH.exists() else None, layout="wide")
palette = apply_ui_polish()
page_banner(
    "1. Random Number Generator",
    "Generate bytes, bitstrings, or bounded integers via MTGen (`random`) or SecureGen (`secrets`).",
)

col_in, col_right = st.columns([1.0, 1.85], gap="large")

with col_in:
    with st.container(border=True):
        step_header(1, "Parameters")
        gen_choice = st.radio(
            "Generator",
            ["SecureGen (secrets / CSPRNG)", "MTGen (random / MT19937)"],
            help="SecureGen draws from the OS CSPRNG; MTGen is deterministic and non-cryptographic.",
        )
        is_mt = gen_choice.startswith("MTGen")

        seed_value = None
        seed_error = None
        if is_mt:
            use_seed = st.checkbox("Use custom seed", value=True)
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
            st.caption("`SecureGen` reads directly from the OS kernel CSPRNG (unseedable).")

        mode = st.selectbox("Output Mode", ["Bytes", "Bits", "Integers (randint)"])

        if mode == "Bytes":
            count = st.number_input("Byte count", min_value=1, max_value=200_000, value=256, step=64)
        elif mode == "Bits":
            count = st.number_input("Bit count", min_value=8, max_value=200_000, value=1024, step=64)
        else:
            count = st.number_input("Sample count", min_value=1, max_value=50_000, value=500, step=50)
            c_a, c_b = st.columns(2)
            low = c_a.number_input("Min (a)", value=1, step=1)
            high = c_b.number_input("Max (b)", value=100, step=1)

        run_clicked = st.button("Generate", type="primary", use_container_width=True)

if run_clicked:
    if seed_error:
        st.error(seed_error)
    elif mode == "Integers (randint)" and int(low) > int(high):
        st.error(f"Minimum ({int(low)}) cannot exceed Maximum ({int(high)}).")
    else:
        try:
            gen = MTGen(seed=seed_value) if is_mt else SecureGen()
            algo_label = "MTGen" if is_mt else "SecureGen"
            n = int(count)

            if mode == "Bytes":
                raw = gen.bytes(n)
                stats = analyze_bytes(raw)
                st.session_state["gen_result"] = {
                    "mode": mode, "algo": algo_label, "is_mt": is_mt,
                    "seeded": seed_value is not None, "count": n,
                    "raw_bytes": raw, "stats": stats,
                }
                log_event("GENERATE_BYTES", algo_label, f"{n} bytes", "OK")
            elif mode == "Bits":
                bitstr = gen.bits(n)
                arr = bitstring_to_array(bitstr)
                stats = analyze_integers(arr.tolist(), low=0, high=1, histogram_bins=2)
                st.session_state["gen_result"] = {
                    "mode": mode, "algo": algo_label, "is_mt": is_mt,
                    "seeded": seed_value is not None, "count": n,
                    "bitstring": bitstr, "stats": stats,
                }
                log_event("GENERATE_BITS", algo_label, f"{n} bits", "OK")
            else:
                lo, hi = int(low), int(high)
                values = [gen.randint(lo, hi) for _ in range(n)]
                stats = analyze_integers(values, low=lo, high=hi)
                st.session_state["gen_result"] = {
                    "mode": mode, "algo": algo_label, "is_mt": is_mt,
                    "seeded": seed_value is not None, "count": n,
                    "values": values, "stats": stats,
                }
                log_event("GENERATE_RANDINT", algo_label, f"{n} ints [{lo},{hi}]", "OK")
        except (ValueError, TypeError) as exc:
            st.error(f"Generation failed: {exc}")

result = st.session_state.get("gen_result")

with col_right:
    with st.container(border=True):
        step_header(2, "Execution Pipeline")
        if result is None:
            st.write("Configure parameters on the left and click **Generate**.")
        else:
            method_name = "bytes" if result["mode"] == "Bytes" else ("bits" if result["mode"] == "Bits" else "randint")
            st.markdown(
                f"1. Initialized `{result['algo']}` "
                + ("(custom seed, omitted from logs)" if result["is_mt"] and result["seeded"] else "(OS entropy)")
                + f" -> 2. Invoked `.{method_name}()` for **{result['count']:,}** items "
                + "-> 3. Computed descriptive stats, entropy, autocorrelation, and chi-square test."
            )
            if result["is_mt"]:
                st.warning("`MTGen` (`random`) is deterministic and invertible. Do not use it for keys or tokens.")
            else:
                st.success("`SecureGen` (`secrets`) active — rejection sampling avoids modulo bias.")

    with st.container(border=True):
        step_header(3, "Output & Statistics")
        if result is None:
            st.info("Generated samples and statistical metrics will appear here.")
        else:
            stats = result["stats"]
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Mean", f"{stats['mean']:.2f}")
            m2.metric("Std Dev", f"{stats['std_dev']:.2f}")
            m3.metric("Autocorr", f"{stats['lag1_autocorrelation']:.4f}")
            if result["mode"] == "Bytes":
                m4.metric("Shannon / Min Ent", f"{stats['shannon_entropy_byte']:.2f} / {stats['min_entropy_byte']:.2f}")
            elif result["mode"] == "Bits":
                ones = result["bitstring"].count("1")
                m4.metric("1s Ratio", f"{ones / len(result['bitstring']):.3f}")
            else:
                m4.metric("Shannon Ent", f"{stats['shannon_entropy']:.2f}")

            if result["mode"] == "Bytes":
                raw = result["raw_bytes"]
                t1, t2, t3 = st.tabs(["Hex", "Base64", "Bits"])
                t1.code(raw[:128].hex() + (" ..." if len(raw) > 128 else ""), language="text")
                b64 = base64.b64encode(raw).decode("ascii")
                t2.code(b64[:180] + (" ..." if len(b64) > 180 else ""), language="text")
                bits_p = "".join(f"{b:08b}" for b in raw[:32])
                t3.code(bits_p + (" ..." if len(raw) > 32 else ""), language="text")
            elif result["mode"] == "Bits":
                bitstr = result["bitstring"]
                st.code(bitstr[:256] + (" ..." if len(bitstr) > 256 else ""), language="text")
            else:
                st.code(str(result["values"][:40]) + (" ..." if len(result["values"]) > 40 else ""))

            chi = stats["chi_square"]
            if chi["passed"]:
                st.success(f"Chi-Square Uniformity: PASS (p = {chi['p_value']:.4f} >= 0.01)")
            else:
                st.error(f"Chi-Square Uniformity: FAIL (p = {chi['p_value']:.4f} < 0.01)")
            if chi.get("warning"):
                st.caption(f"Note: {chi['warning']}")

            hist = stats["histogram"]
            fig = px.bar(
                pd.DataFrame({"Value": hist["bin_centers"], "Count": hist["counts"]}),
                x="Value",
                y="Count",
                title=f"{result['algo']} Distribution",
                color_discrete_sequence=[palette["accent"]],
            )
            st.plotly_chart(style_plotly(fig, height=280), use_container_width=True)
