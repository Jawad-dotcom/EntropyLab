"""Page 7: Interactive Test Runner & Sanitized Activity Log."""

import pandas as pd
import streamlit as st

from core.logger import clear_logs, get_log_text, log_event, read_logs
from core.verification import run_verification_suite
from ui_components import apply_ui_polish, step_header

st.set_page_config(page_title="EntropyLab", layout="wide")
apply_ui_polish()

st.title("7. Automated Tests & Sanitized Activity Log")
st.caption(
    "Execute live expected-vs-actual checks across every module and inspect or download "
    "`logs/activity.log` (fingerprints only—never raw secrets)."
)

tab_tests, tab_logs = st.tabs(["Automated Verification Suite", "Sanitized Activity Log"])

with tab_tests:
    col_in, col_proc, col_out = st.columns([0.85, 0.95, 1.65], gap="medium")

    with col_in:
        with st.container(border=True):
            step_header(1, "Input")
            st.write(
                "Runs 15 live test cases covering Logger safety, MTGen/SecureGen, "
                "Basic Stats, Keys, MT19937 Cracker, HMAC_DRBG, and NIST SP 800-22."
            )
            run_tests_clicked = st.button("Run Tests", type="primary", use_container_width=True)

    if run_tests_clicked:
        report = run_verification_suite()
        st.session_state["gui_test_report"] = report
        log_event(
            "TEST_SUITE",
            "EntropyLab Verification",
            f"{report['total']} cases",
            f"{report['passed']}/{report['total']} PASS",
        )

    report = st.session_state.get("gui_test_report")

    with col_proc:
        with st.container(border=True):
            step_header(2, "Processing")
            if report is None:
                st.write("Click **Run Tests** to execute the live verification suite.")
            else:
                st.markdown(
                    f"""
                    - Executed **{report['total']} live checks** directly against `core/` modules.
                    - Verified expected vs actual outcomes for valid, boundary, and bad inputs.
                    - Logged summary status (`{report['passed']}/{report['total']} PASS`) to `activity.log`.
                    """
                )
                st.caption("Run `pytest -v` in terminal for the full 31-test unit suite.")

    with col_out:
        with st.container(border=True):
            step_header(3, "Output")
            if report is None:
                st.info("No test run executed yet. Click **Run Tests** to begin.")
            else:
                m1, m2, m3 = st.columns(3)
                m1.metric("Total Cases", report["total"])
                m2.metric("Passed", report["passed"])
                m3.metric("Failed", report["failed"])

                if report["all_passed"]:
                    st.success(f"ALL {report['total']} VERIFICATION CASES PASSED")
                else:
                    st.error(f"{report['failed']} verification case(s) FAILED")

                st.dataframe(pd.DataFrame(report["cases"]), use_container_width=True, hide_index=True)

with tab_logs:
    col_lin, col_lproc, col_lout = st.columns([0.9, 1.0, 1.6], gap="medium")

    with col_lin:
        with st.container(border=True):
            step_header(1, "Input")
            newest_first = st.checkbox("Show newest entries first", value=True)
            entries_all = read_logs(newest_first=newest_first)
            ops = ["All"] + sorted({e["operation"] for e in entries_all})
            op_filter = st.selectbox("Filter by Operation", ops)

            raw_log_text = get_log_text()
            st.download_button(
                "Download activity.log",
                data=raw_log_text if raw_log_text else "No log entries yet.\n",
                file_name="activity.log",
                mime="text/plain",
                use_container_width=True,
            )
            if st.button("Clear Activity Log", use_container_width=True):
                clear_logs()
                st.success("Activity log cleared.")
                st.rerun()

    with col_lproc:
        with st.container(border=True):
            step_header(2, "Processing")
            st.markdown(
                """
                - Reads `logs/activity.log` via `core/logger.py`.
                - Enforces 5-column pipe format: `timestamp | operation | algorithm | length | result`.
                - Key events store only `sha256:<8hex>` fingerprints—never raw keys, seeds, or PEM text.
                """
            )

    with col_lout:
        with st.container(border=True):
            step_header(3, "Output")
            filtered = (
                entries_all
                if op_filter == "All"
                else [e for e in entries_all if e["operation"] == op_filter]
            )
            st.metric("Matching Events", len(filtered))
            if filtered:
                st.dataframe(pd.DataFrame(filtered), use_container_width=True, hide_index=True)
            else:
                st.info("No matching activity logged yet. Run generators or key tools to populate the log.")
