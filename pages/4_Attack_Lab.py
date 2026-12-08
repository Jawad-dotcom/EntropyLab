"""Page 4: MT19937 State-Recovery Attack Lab (random vs secrets)."""

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from core.attacks import MT_STATE_SIZE, run_mt_recovery_attack
from core.generators import MTGen, SecureGen
from core.logger import log_event
from ui_components import ICON_PATH, apply_ui_polish, page_banner, step_header, style_plotly

st.set_page_config(page_title="EntropyLab", page_icon=str(ICON_PATH) if ICON_PATH.exists() else None, layout="wide")
palette = apply_ui_polish()
page_banner(
    "4. Attack Lab: MT19937 State Recovery",
    "Observe 624 consecutive 32-bit outputs, untemper the internal state, clone `random`, and verify `secrets` resistance.",
)

col_in, col_right = st.columns([0.95, 1.9], gap="large")

with col_in:
    with st.container(border=True):
        step_header(1, "Attack Target")
        target_choice = st.radio(
            "Generator",
            [
                "Both (Side-by-Side)",
                "MTGen (Python random / MT19937)",
                "SecureGen (Python secrets / OS CSPRNG)",
            ],
        )
        seed_raw = st.text_input("MTGen Seed", value="1337")
        predict_count = st.slider("Future words to predict", 100, 2000, 1000, step=100)
        launch_attack = st.button("Launch Attack", type="primary", use_container_width=True)

if launch_attack:
    if not target_choice.startswith("SecureGen") and not seed_raw.strip():
        st.error("Please enter a seed for MTGen.")
    else:
        try:
            try:
                parsed_seed: int | str = int(seed_raw.strip())
            except ValueError:
                parsed_seed = seed_raw.strip()

            results: list[dict] = []
            with st.status("Running state-recovery attack...", expanded=True) as status:
                progress_bar = st.progress(0.0)

                def _update(msg: str, frac: float) -> None:
                    status.write(msg)
                    progress_bar.progress(frac)

                if target_choice.startswith("MTGen") or target_choice.startswith("Both"):
                    status.write("Targeting MTGen (MT19937)...")
                    mt_res = run_mt_recovery_attack(
                        MTGen(seed=parsed_seed),
                        predict_count=int(predict_count),
                        progress_callback=_update,
                    )
                    results.append(mt_res)
                    log_event("ATTACK_MT_RECOVERY", "MTGen", f"{MT_STATE_SIZE}->{predict_count}", f"{mt_res['exact_matches']}/{predict_count} ({mt_res['match_pct']:.1f}%)")

                if target_choice.startswith("SecureGen") or target_choice.startswith("Both"):
                    status.write("Targeting SecureGen (OS CSPRNG)...")
                    sec_res = run_mt_recovery_attack(
                        SecureGen(),
                        predict_count=int(predict_count),
                        progress_callback=_update,
                    )
                    results.append(sec_res)
                    log_event("ATTACK_MT_RECOVERY", "SecureGen", f"{MT_STATE_SIZE}->{predict_count}", f"{sec_res['exact_matches']}/{predict_count} ({sec_res['match_pct']:.1f}%)")

                status.update(label="Attack complete.", state="complete", expanded=False)

            st.session_state["attack_results"] = results
        except (ValueError, TypeError) as exc:
            st.error(f"Attack failed: {exc}")

attack_results = st.session_state.get("attack_results")

with col_right:
    with st.container(border=True):
        step_header(2, "Cryptanalysis Steps")
        st.markdown(
            "1. Collect **624 consecutive 32-bit words** (`19,968 bits`) -> "
            "2. Invert MT19937's 4 GF(2) tempering transforms (`untemper`) -> "
            "3. Load recovered state via `random.setstate()` -> "
            "4. Predict the next `N` outputs and compare."
        )

    with st.container(border=True):
        step_header(3, "Prediction Results")
        if not attack_results:
            st.info("Click **Launch Attack** to execute the state-recovery comparison.")
        else:
            for res in attack_results:
                st.markdown(f"#### `{res['target_name']}`")
                c1, c2, c3 = st.columns(3)
                c1.metric("Exact Matches", f"{res['exact_matches']} / {res['predict_count']}")
                c2.metric("Word Accuracy", f"{res['match_pct']:.2f}%")
                c3.metric("Bit Accuracy", f"{res['bit_match_pct']:.2f}%")

                if res["state_compromised"]:
                    st.error(f"COMPROMISED: Predicted {res['exact_matches']}/{res['predict_count']} (100.0%) future outputs.")
                else:
                    st.success(f"SECURE: {res['exact_matches']}/{res['predict_count']} exact matches (~50% bit guessing).")

                with st.expander("First 15 predicted vs actual 32-bit words"):
                    st.dataframe(pd.DataFrame(res["sample_preview"]), use_container_width=True, hide_index=True)

            if len(attack_results) == 2:
                fig = go.Figure(
                    data=[
                        go.Bar(
                            x=[r["target_name"] for r in attack_results],
                            y=[r["match_pct"] for r in attack_results],
                            text=[f"{r['match_pct']:.1f}%" for r in attack_results],
                            textposition="auto",
                            marker_color=["#F87171" if r["state_compromised"] else palette["accent"] for r in attack_results],
                        )
                    ]
                )
                fig.update_layout(
                    title="Prediction Accuracy After 624 Outputs (%)",
                    yaxis_title="Exact Match (%)",
                    yaxis_range=[0, 110],
                )
                st.plotly_chart(style_plotly(fig, height=260), use_container_width=True)
