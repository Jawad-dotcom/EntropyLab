"""Page 4: MT19937 State-Recovery Attack Lab (random vs secrets)."""

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from core.attacks import MT_STATE_SIZE, run_mt_recovery_attack
from core.generators import MTGen, SecureGen
from core.logger import log_event
from ui_components import apply_ui_polish, step_header

st.set_page_config(page_title="EntropyLab", layout="wide")
apply_ui_polish()

st.title("4. Attack Lab: MT19937 State-Recovery Cryptanalysis")
st.caption(
    "Observe 624 outputs from `random`, untemper its state, clone the generator, and predict 100% of "
    "future outputs—then watch the exact same attack fail on `secrets`."
)

col_in, col_proc, col_out = st.columns([0.95, 1.05, 1.4], gap="medium")

with col_in:
    with st.container(border=True):
        step_header(1, "Input")
        target_choice = st.radio(
            "Target Generator",
            [
                "Both (Run Side-by-Side Comparison)",
                "MTGen (Python random / MT19937)",
                "SecureGen (Python secrets / OS CSPRNG)",
            ],
        )
        seed_raw = st.text_input(
            "MTGen Seed (for reproducible demo)",
            value="1337",
            help="Used only for MTGen; SecureGen cannot be seeded.",
        )
        predict_count = st.slider(
            "Future 32-bit outputs to predict",
            min_value=100,
            max_value=2000,
            value=1000,
            step=100,
        )
        launch_attack = st.button("Launch State-Recovery Attack", type="primary", use_container_width=True)

if launch_attack:
    if not target_choice.startswith("SecureGen") and not seed_raw.strip():
        st.error("Please enter a non-empty seed for MTGen.")
    else:
        try:
            try:
                parsed_seed: int | str = int(seed_raw.strip())
            except ValueError:
                parsed_seed = seed_raw.strip()

            results: list[dict] = []
            with st.status("Executing state-recovery attack...", expanded=True) as status:
                progress_bar = st.progress(0.0)

                def _update(msg: str, frac: float) -> None:
                    status.write(msg)
                    progress_bar.progress(frac)

                if target_choice.startswith("MTGen") or target_choice.startswith("Both"):
                    status.write("Targeting `MTGen` (MT19937)...")
                    mt_res = run_mt_recovery_attack(
                        MTGen(seed=parsed_seed),
                        predict_count=int(predict_count),
                        progress_callback=_update,
                    )
                    results.append(mt_res)
                    log_event(
                        "ATTACK_MT_RECOVERY",
                        "MTGen",
                        f"{MT_STATE_SIZE}->{predict_count}",
                        f"{mt_res['exact_matches']}/{predict_count} ({mt_res['match_pct']:.1f}%)",
                    )

                if target_choice.startswith("SecureGen") or target_choice.startswith("Both"):
                    status.write("Targeting `SecureGen` (OS CSPRNG)...")
                    sec_res = run_mt_recovery_attack(
                        SecureGen(),
                        predict_count=int(predict_count),
                        progress_callback=_update,
                    )
                    results.append(sec_res)
                    log_event(
                        "ATTACK_MT_RECOVERY",
                        "SecureGen",
                        f"{MT_STATE_SIZE}->{predict_count}",
                        f"{sec_res['exact_matches']}/{predict_count} ({sec_res['match_pct']:.1f}%)",
                    )

                status.update(label="Attack simulation complete.", state="complete", expanded=False)

            st.session_state["attack_results"] = results
        except (ValueError, TypeError) as exc:
            st.error(f"Attack failed to run: {exc}")

attack_results = st.session_state.get("attack_results")

with col_proc:
    with st.container(border=True):
        step_header(2, "Processing")
        st.markdown(
            """
            1. **Observe:** Capture **624 consecutive 32-bit integers** (`19,968 bits`).
            2. **Untemper:** Invert MT19937's 4 GF(2) steps in reverse order:
               - `y ^= (y >> 18)`
               - `y ^= (y << 15) & 0xEFC60000`
               - `y ^= (y << 7) & 0x9D2C5680`
               - `y ^= (y >> 11)`
            3. **Clone:** Load recovered words into a fresh `random.Random` via `.setstate()`.
            4. **Predict & Verify:** Compare clone predictions against real future outputs.
            """
        )
        if attack_results:
            for res in attack_results:
                st.caption(
                    f"{res['target_name']}: {res['elapsed_ms']:.1f} ms "
                    f"(first word: `{res['observed_preview_hex'][0]}`)"
                )

with col_out:
    with st.container(border=True):
        step_header(3, "Output")
        if not attack_results:
            st.info("Click **Launch State-Recovery Attack** to watch MT19937 break live.")
        else:
            for res in attack_results:
                st.markdown(f"#### Target: `{res['target_name']}`")
                c1, c2, c3 = st.columns(3)
                c1.metric("Exact Matches", f"{res['exact_matches']} / {res['predict_count']}")
                c2.metric("Word Accuracy", f"{res['match_pct']:.2f}%")
                c3.metric("Bit Accuracy", f"{res['bit_match_pct']:.2f}%")

                if res["state_compromised"]:
                    st.error(
                        f"COMPROMISED: Predicted {res['exact_matches']}/{res['predict_count']} "
                        "(100%) of future outputs!"
                    )
                else:
                    st.success(
                        f"SECURE: Only {res['exact_matches']}/{res['predict_count']} exact matches "
                        "(~0% word match, ~50% random bit guessing)."
                    )

                with st.expander("Inspect first 15 predicted vs actual 32-bit outputs"):
                    st.dataframe(pd.DataFrame(res["sample_preview"]), use_container_width=True, hide_index=True)

            if len(attack_results) == 2:
                fig = go.Figure(
                    data=[
                        go.Bar(
                            x=[r["target_name"] for r in attack_results],
                            y=[r["match_pct"] for r in attack_results],
                            text=[f"{r['match_pct']:.1f}%" for r in attack_results],
                            textposition="auto",
                        )
                    ]
                )
                fig.update_layout(
                    template="plotly_dark",
                    title="Prediction Accuracy After Observing 624 Outputs (%)",
                    yaxis_title="Exact Word Match (%)",
                    yaxis_range=[0, 110],
                    height=260,
                    margin=dict(l=20, r=20, t=45, b=20),
                )
                st.plotly_chart(fig, use_container_width=True)
