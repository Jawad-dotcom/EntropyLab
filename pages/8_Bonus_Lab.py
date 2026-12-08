"""Page 8: Tier 3 Bonus Lab (RANDU 3D, Bitmap, NRBG Simulator, Benchmarks, PDF Export)."""

import time

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from core.generators import (
    HMACDRBG,
    MTGen,
    RANDUGen,
    SecureGen,
    sample_3d_triples,
    simulate_nrbg_seed,
)
from core.logger import log_event, read_logs
from core.report_export import generate_summary_pdf
from core.stats.basic import bitstring_to_array
from core.verification import run_verification_suite
from ui_components import apply_ui_polish, step_header

st.set_page_config(page_title="EntropyLab", layout="wide")
apply_ui_polish()

st.title("8. Bonus Lab: Visualizers, NRBG Simulator, Benchmarks & PDF Export")
st.caption(
    "Explore classical LCG lattice failures (IBM RANDU), bit bitmaps, an NRBG noise simulator "
    "with health tests, throughput benchmarks, and downloadable PDF report export."
)

tab_randu, tab_bitmap, tab_nrbg, tab_bench, tab_pdf = st.tabs(
    [
        "RANDU 3D Planes",
        "Random Bit Bitmap",
        "NRBG Simulator",
        "Speed Benchmark",
        "PDF Report Export",
    ]
)

with tab_randu:
    c_in, c_proc, c_out = st.columns([0.85, 0.95, 1.65], gap="medium")
    with c_in:
        with st.container(border=True):
            step_header(1, "Input")
            n_points = st.slider("3D Triples", 300, 3000, 1200, step=100)
            randu_seed = st.number_input("RANDU Seed", min_value=1, value=1, step=2)
            run_randu = st.button("Plot 3D Lattice", type="primary", use_container_width=True)

    if run_randu:
        r_pts = sample_3d_triples(RANDUGen(seed=int(randu_seed)), num_points=int(n_points))
        s_pts = sample_3d_triples(SecureGen(), num_points=int(n_points))
        st.session_state["randu_data"] = {"randu": r_pts, "secure": s_pts, "n": int(n_points)}
        log_event("BONUS_RANDU_3D", "RANDU vs SecureGen", f"{n_points} triples", "Plotted")

    with c_proc:
        with st.container(border=True):
            step_header(2, "Processing")
            st.markdown(
                """
                - IBM's 1960s **RANDU** uses $X_{n+1} = 65539 X_n \\bmod 2^{31}$.
                - Because $X_{n+2} - 6 X_{n+1} + 9 X_n \\equiv 0 \\pmod{2^{31}}$,
                  all 3D points collapse onto **15 parallel planes**.
                """
            )

    with c_out:
        with st.container(border=True):
            step_header(3, "Output")
            rdata = st.session_state.get("randu_data")
            if rdata is None:
                st.info("Click **Plot 3D Lattice** and rotate the cube to see RANDU's 15 planes.")
            else:
                p1, p2 = st.columns(2)
                for col_plot, key, title, color in (
                    (p1, "randu", "IBM RANDU (15 Planes!)", "#FF4B4B"),
                    (p2, "secure", "SecureGen (Uniform 3D Cloud)", "#00D4AA"),
                ):
                    pts = rdata[key]
                    fig = go.Figure(
                        data=[
                            go.Scatter3d(
                                x=pts["x"],
                                y=pts["y"],
                                z=pts["z"],
                                mode="markers",
                                marker=dict(size=2.2, color=color, opacity=0.75),
                            )
                        ]
                    )
                    fig.update_layout(
                        template="plotly_dark",
                        title=title,
                        height=380,
                        margin=dict(l=0, r=0, t=35, b=0),
                        scene_camera=dict(eye=dict(x=1.55, y=2.2, z=0.38)),
                    )
                    col_plot.plotly_chart(fig, use_container_width=True)

with tab_bitmap:
    c_in, c_proc, c_out = st.columns([0.85, 0.95, 1.65], gap="medium")
    with c_in:
        with st.container(border=True):
            step_header(1, "Input")
            bmp_gen = st.selectbox(
                "Source Generator",
                ["SecureGen (secrets)", "MTGen (random)", "HMAC_DRBG", "RANDU (Weak LCG)"],
            )
            grid_size = st.selectbox("Bitmap Grid", [64, 96, 128], index=1)
            run_bmp = st.button("Render Bit Matrix", type="primary", use_container_width=True)

    if run_bmp:
        total_bits = int(grid_size) ** 2
        if bmp_gen.startswith("SecureGen"):
            bitstr = SecureGen().bits(total_bits)
        elif bmp_gen.startswith("MTGen"):
            bitstr = MTGen(42).bits(total_bits)
        elif bmp_gen.startswith("HMAC_DRBG"):
            bitstr = HMACDRBG(auto_reseed=True).bits(total_bits)
        else:
            bitstr = RANDUGen(1).bits(total_bits)

        matrix = bitstring_to_array(bitstr).reshape((int(grid_size), int(grid_size)))
        st.session_state["bmp_data"] = {"matrix": matrix, "name": bmp_gen, "size": int(grid_size)}

    with c_proc:
        with st.container(border=True):
            step_header(2, "Processing")
            st.markdown(
                """
                - Draws `N x N` bits from the chosen generator.
                - Reshapes into a 2D binary image (`0` = black, `1` = white).
                - Strong generators look like uniform static; weak sources expose patterns.
                """
            )

    with c_out:
        with st.container(border=True):
            step_header(3, "Output")
            bdata = st.session_state.get("bmp_data")
            if bdata is None:
                st.info("Click **Render Bit Matrix** to visualize random bits.")
            else:
                fig = px.imshow(
                    bdata["matrix"],
                    color_continuous_scale="gray",
                    title=f"{bdata['name']} — {bdata['size']}x{bdata['size']} Bit Bitmap",
                )
                fig.update_layout(
                    template="plotly_dark",
                    coloraxis_showscale=False,
                    height=410,
                    margin=dict(l=10, r=10, t=40, b=10),
                )
                st.plotly_chart(fig, use_container_width=True)

with tab_nrbg:
    c_in, c_proc, c_out = st.columns([0.85, 0.95, 1.65], gap="medium")
    with c_in:
        with st.container(border=True):
            step_header(1, "Input")
            n_samples = st.slider("Raw jitter samples", 64, 1024, 256, step=64)
            mix_os = st.checkbox("Mix os.urandom(32) into conditioning", value=True)
            stuck_fault = st.checkbox("Simulate stuck sensor fault (test RCT)", value=False)
            cutoff = st.slider("RCT repetition cutoff", 3, 16, 8)
            run_nrbg = st.button("Harvest & Condition Seed", type="primary", use_container_width=True)

    if run_nrbg:
        res = simulate_nrbg_seed(
            num_samples=int(n_samples),
            mix_os_urandom=mix_os,
            simulate_stuck_fault=stuck_fault,
            rct_cutoff=int(cutoff),
        )
        st.session_state["nrbg_res"] = res
        log_event(
            "NRBG_SIM",
            "Jitter+SHA256",
            f"{n_samples} samples",
            "HEALTH_PASS" if res["health_passed"] else "HEALTH_FAIL",
        )

    with c_proc:
        with st.container(border=True):
            step_header(2, "Processing")
            st.markdown(
                """
                1. Samples nanosecond timing deltas via `time.perf_counter_ns()`.
                2. Runs **SP 800-90B Repetition Count Test (RCT)** to block stuck noise sources.
                3. Conditions passing samples (+ optional `os.urandom`) with **SHA-256** into a 256-bit seed.
                """
            )

    with c_out:
        with st.container(border=True):
            step_header(3, "Output")
            nres = st.session_state.get("nrbg_res")
            if nres is None:
                st.info("Click **Harvest & Condition Seed** (or toggle stuck-fault simulation).")
            else:
                m1, m2, m3 = st.columns(3)
                m1.metric("Raw Shannon (bits/B)", f"{nres['raw_shannon_byte']:.3f}")
                m2.metric("Raw Min-Ent (bits/B)", f"{nres['raw_min_entropy_byte']:.3f}")
                m3.metric("RCT Max Run", f"{nres['rct']['max_run']} / {nres['rct']['cutoff']}")

                if nres["health_passed"]:
                    st.success("RCT Health Test PASSED -> 256-bit conditioned seed produced.")
                    st.write(f"**Conditioned Seed Fingerprint:** `sha256:{nres['conditioned_fingerprint']}`")
                    if st.checkbox("Reveal conditioned seed (hex)", value=False):
                        st.code(nres["conditioned_seed_hex"], language="text")
                else:
                    st.error(nres["error"])

with tab_bench:
    c_in, c_proc, c_out = st.columns([0.85, 0.95, 1.65], gap="medium")
    with c_in:
        with st.container(border=True):
            step_header(1, "Input")
            bench_kb = st.selectbox("Payload Size per Generator (KB)", [64, 256, 1024], index=1)
            run_bench = st.button("Run Throughput Benchmark", type="primary", use_container_width=True)

    if run_bench:
        size_bytes = int(bench_kb) * 1024
        gens = [
            ("MTGen (random)", MTGen(1)),
            ("SecureGen (secrets)", SecureGen()),
            ("HMAC_DRBG (SHA-256)", HMACDRBG(auto_reseed=True)),
        ]
        bench_rows = []
        for label, g in gens:
            t0 = time.perf_counter()
            _ = g.bytes(size_bytes)
            elapsed_s = max(1e-6, time.perf_counter() - t0)
            mb_per_s = (size_bytes / (1024 * 1024)) / elapsed_s
            bench_rows.append(
                {
                    "Generator": label,
                    "Bytes": size_bytes,
                    "Time (ms)": round(elapsed_s * 1000.0, 2),
                    "Throughput (MB/s)": round(mb_per_s, 3),
                }
            )
        st.session_state["bench_rows"] = bench_rows
        log_event("BENCHMARK", "MTGen vs SecureGen vs HMAC_DRBG", f"{bench_kb} KB", "OK")

    with c_proc:
        with st.container(border=True):
            step_header(2, "Processing")
            st.markdown(
                """
                - Measures `.bytes(N)` speed via `time.perf_counter()`.
                - `MTGen` and `SecureGen` execute in native C/OS code, while pure-Python `HMAC_DRBG`
                  shows why real-world CSPRNGs use optimized C/hardware primitives.
                """
            )

    with c_out:
        with st.container(border=True):
            step_header(3, "Output")
            brows = st.session_state.get("bench_rows")
            if brows is None:
                st.info("Click **Run Throughput Benchmark** to compare speeds.")
            else:
                df_b = pd.DataFrame(brows)
                st.dataframe(df_b, use_container_width=True, hide_index=True)
                fig = px.bar(
                    df_b,
                    x="Generator",
                    y="Throughput (MB/s)",
                    title="Throughput Comparison (Higher is Faster)",
                    template="plotly_dark",
                )
                fig.update_layout(height=290, margin=dict(l=20, r=20, t=45, b=20))
                st.plotly_chart(fig, use_container_width=True)

with tab_pdf:
    c_in, c_proc, c_out = st.columns([0.85, 0.95, 1.65], gap="medium")
    with c_in:
        with st.container(border=True):
            step_header(1, "Input")
            gen_pdf = st.button("Build PDF Summary Report", type="primary", use_container_width=True)

    if gen_pdf:
        ver_rep = run_verification_suite()
        logs = read_logs(newest_first=True)
        pdf_bytes = generate_summary_pdf(ver_rep, logs)
        st.session_state["pdf_bytes"] = pdf_bytes
        log_event("EXPORT_PDF", "EntropyLab Report", f"{len(pdf_bytes)} bytes", "OK")

    with c_proc:
        with st.container(border=True):
            step_header(2, "Processing")
            st.markdown(
                """
                - Runs the 15-case live verification suite and reads sanitized `activity.log`.
                - Generates a 2-page PDF-1.4 file in pure Python (zero native OS dependencies).
                - Never includes raw keys, private keys, seeds, or passwords.
                """
            )

    with c_out:
        with st.container(border=True):
            step_header(3, "Output")
            pbytes = st.session_state.get("pdf_bytes")
            if pbytes is None:
                st.info("Click **Build PDF Summary Report** to generate a downloadable PDF.")
            else:
                st.success(f"PDF Report ready ({len(pbytes):,} bytes).")
                st.download_button(
                    "Download EntropyLab_Report.pdf",
                    data=pbytes,
                    file_name="EntropyLab_Report.pdf",
                    mime="application/pdf",
                    use_container_width=True,
                )
