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
from ui_components import ICON_PATH, apply_ui_polish, page_banner, step_header, style_plotly

st.set_page_config(page_title="EntropyLab", page_icon=str(ICON_PATH) if ICON_PATH.exists() else None, layout="wide")
palette = apply_ui_polish()
page_banner(
    "8. Bonus Lab: Visualizers, Simulator & PDF Export",
    "IBM RANDU 3D hyperplane lattice, bit bitmaps, NRBG jitter health tests, throughput benchmarks, and PDF summary export.",
)

tab_randu, tab_bitmap, tab_nrbg, tab_bench, tab_pdf = st.tabs(
    ["RANDU 3D Planes", "Bit Bitmap", "NRBG Simulator", "Speed Benchmark", "PDF Export"]
)

with tab_randu:
    c_in, c_right = st.columns([0.85, 2.0], gap="large")
    with c_in:
        with st.container(border=True):
            step_header(1, "Parameters")
            n_points = st.slider("3D Triples", 300, 3000, 1200, step=100)
            randu_seed = st.number_input("RANDU Seed", min_value=1, value=1, step=2)
            run_randu = st.button("Plot 3D Lattice", type="primary", use_container_width=True)

    if run_randu:
        r_pts = sample_3d_triples(RANDUGen(seed=int(randu_seed)), num_points=int(n_points))
        s_pts = sample_3d_triples(SecureGen(), num_points=int(n_points))
        st.session_state["randu_data"] = {"randu": r_pts, "secure": s_pts}
        log_event("BONUS_RANDU_3D", "RANDU vs SecureGen", f"{n_points} triples", "Plotted")

    with c_right:
        with st.container(border=True):
            step_header(2, "Processing")
            st.write("IBM's RANDU LCG satisfies $X_{n+2} - 6X_{n+1} + 9X_n \\equiv 0 \\pmod{2^{31}}$, collapsing 3D triples onto 15 planes.")
        with st.container(border=True):
            step_header(3, "3D Scatter Comparison")
            rdata = st.session_state.get("randu_data")
            if rdata is None:
                st.info("Click **Plot 3D Lattice** and rotate the cube to inspect.")
            else:
                p1, p2 = st.columns(2)
                for col_plot, key, title, color in (
                    (p1, "randu", "IBM RANDU (15 Planes)", "#F87171"),
                    (p2, "secure", "SecureGen (Uniform Cloud)", palette["accent"]),
                ):
                    pts = rdata[key]
                    fig = go.Figure(
                        data=[go.Scatter3d(x=pts["x"], y=pts["y"], z=pts["z"], mode="markers", marker=dict(size=2.2, color=color, opacity=0.75))]
                    )
                    fig.update_layout(
                        title=title,
                        margin=dict(l=0, r=0, t=35, b=0),
                        scene_camera=dict(eye=dict(x=1.55, y=2.2, z=0.38)),
                    )
                    col_plot.plotly_chart(style_plotly(fig, height=370), use_container_width=True)

with tab_bitmap:
    c_in, c_right = st.columns([0.85, 2.0], gap="large")
    with c_in:
        with st.container(border=True):
            step_header(1, "Parameters")
            bmp_gen = st.selectbox("Generator", ["SecureGen (secrets)", "MTGen (random)", "HMAC_DRBG", "RANDU (Weak)"])
            grid_size = st.selectbox("Grid Size", [64, 96, 128], index=1)
            run_bmp = st.button("Render Bitmap", type="primary", use_container_width=True)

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
        st.session_state["bmp_data"] = {"matrix": bitstring_to_array(bitstr).reshape((int(grid_size), int(grid_size))), "name": bmp_gen, "size": int(grid_size)}

    with c_right:
        with st.container(border=True):
            step_header(2, "Processing")
            st.write("Reshapes raw bits into a 2D binary matrix (0 = black, 1 = white) to reveal visual correlations.")
        with st.container(border=True):
            step_header(3, "Bit Matrix")
            bdata = st.session_state.get("bmp_data")
            if bdata is None:
                st.info("Click **Render Bitmap** to generate the matrix.")
            else:
                fig = px.imshow(bdata["matrix"], color_continuous_scale="gray", title=f"{bdata['name']} ({bdata['size']}x{bdata['size']})")
                fig.update_layout(coloraxis_showscale=False)
                st.plotly_chart(style_plotly(fig, height=400), use_container_width=True)

with tab_nrbg:
    c_in, c_right = st.columns([0.85, 2.0], gap="large")
    with c_in:
        with st.container(border=True):
            step_header(1, "Parameters")
            n_samples = st.slider("Raw jitter samples", 64, 1024, 256, step=64)
            mix_os = st.checkbox("Mix os.urandom(32)", value=True)
            stuck_fault = st.checkbox("Simulate stuck sensor fault", value=False)
            cutoff = st.slider("RCT cutoff", 3, 16, 8)
            run_nrbg = st.button("Harvest & Condition", type="primary", use_container_width=True)

    if run_nrbg:
        res = simulate_nrbg_seed(num_samples=int(n_samples), mix_os_urandom=mix_os, simulate_stuck_fault=stuck_fault, rct_cutoff=int(cutoff))
        st.session_state["nrbg_res"] = res
        log_event("NRBG_SIM", "Jitter+SHA256", f"{n_samples} samples", "HEALTH_PASS" if res["health_passed"] else "HEALTH_FAIL")

    with c_right:
        with st.container(border=True):
            step_header(2, "Processing")
            st.write("Collects nanosecond timer jitter -> runs SP 800-90B Repetition Count Test (RCT) -> conditions via SHA-256.")
        with st.container(border=True):
            step_header(3, "NRBG Output")
            nres = st.session_state.get("nrbg_res")
            if nres is None:
                st.info("Click **Harvest & Condition** (or toggle stuck sensor fault).")
            else:
                m1, m2, m3 = st.columns(3)
                m1.metric("Raw Shannon", f"{nres['raw_shannon_byte']:.3f} b/B")
                m2.metric("Raw Min-Ent", f"{nres['raw_min_entropy_byte']:.3f} b/B")
                m3.metric("RCT Max Run", f"{nres['rct']['max_run']} / {nres['rct']['cutoff']}")
                if nres["health_passed"]:
                    st.success(f"RCT PASSED -> Conditioned 256-bit Seed (`sha256:{nres['conditioned_fingerprint']}`)")
                    if st.checkbox("Reveal conditioned seed (hex)", value=False):
                        st.code(nres["conditioned_seed_hex"], language="text")
                else:
                    st.error(nres["error"])

with tab_bench:
    c_in, c_right = st.columns([0.85, 2.0], gap="large")
    with c_in:
        with st.container(border=True):
            step_header(1, "Parameters")
            bench_kb = st.selectbox("Payload Size (KB)", [64, 256, 1024], index=1)
            run_bench = st.button("Run Benchmark", type="primary", use_container_width=True)

    if run_bench:
        size_bytes = int(bench_kb) * 1024
        bench_rows = []
        for label, g in [("MTGen (random)", MTGen(1)), ("SecureGen (secrets)", SecureGen()), ("HMAC_DRBG", HMACDRBG(auto_reseed=True))]:
            t0 = time.perf_counter()
            _ = g.bytes(size_bytes)
            elapsed_s = max(1e-6, time.perf_counter() - t0)
            bench_rows.append({"Generator": label, "Bytes": size_bytes, "Time (ms)": round(elapsed_s * 1000.0, 2), "Speed (MB/s)": round((size_bytes / (1024 * 1024)) / elapsed_s, 3)})
        st.session_state["bench_rows"] = bench_rows
        log_event("BENCHMARK", "MTGen vs SecureGen vs HMAC_DRBG", f"{bench_kb} KB", "OK")

    with c_right:
        with st.container(border=True):
            step_header(2, "Processing")
            st.write("Measures `.bytes()` throughput comparing C-backed `MTGen`/`SecureGen` against pure-Python `HMAC_DRBG`.")
        with st.container(border=True):
            step_header(3, "Benchmark Output")
            brows = st.session_state.get("bench_rows")
            if brows is None:
                st.info("Click **Run Benchmark** to compare generation speeds.")
            else:
                df_b = pd.DataFrame(brows)
                st.dataframe(df_b, use_container_width=True, hide_index=True)
                fig = px.bar(df_b, x="Generator", y="Speed (MB/s)", title="Throughput (MB/s)", color_discrete_sequence=[palette["accent"]])
                st.plotly_chart(style_plotly(fig, height=280), use_container_width=True)

with tab_pdf:
    c_in, c_right = st.columns([0.85, 2.0], gap="large")
    with c_in:
        with st.container(border=True):
            step_header(1, "Report Builder")
            gen_pdf = st.button("Build PDF Report", type="primary", use_container_width=True)

    if gen_pdf:
        pdf_bytes = generate_summary_pdf(run_verification_suite(), read_logs(newest_first=True))
        st.session_state["pdf_bytes"] = pdf_bytes
        log_event("EXPORT_PDF", "EntropyLab Report", f"{len(pdf_bytes)} bytes", "OK")

    with c_right:
        with st.container(border=True):
            step_header(2, "Processing")
            st.write("Compiles 15 live verification cases and sanitized audit logs into a 2-page PDF (no raw secrets).")
        with st.container(border=True):
            step_header(3, "Download PDF")
            pbytes = st.session_state.get("pdf_bytes")
            if pbytes is None:
                st.info("Click **Build PDF Report** on the left.")
            else:
                st.success(f"PDF ready ({len(pbytes):,} bytes).")
                st.download_button(
                    "Download EntropyLab_Report.pdf",
                    data=pbytes,
                    file_name="EntropyLab_Report.pdf",
                    mime="application/pdf",
                    use_container_width=True,
                )
