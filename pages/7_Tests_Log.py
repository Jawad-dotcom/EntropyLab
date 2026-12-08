"""Page 7: Interactive Test Runner & Sanitized Activity Log."""

import pandas as pd
import streamlit as st

from core.logger import clear_logs, get_log_text, log_event, read_logs
from core.verification import run_verification_suite
from ui_components import ICON_PATH, apply_ui_polish, page_banner, step_header

st.set_page_config(page_title="EntropyLab", page_icon=str(ICON_PATH) if ICON_PATH.exists() else None, layout="wide")
apply_ui_polish()
page_banner(
    "7. Automated Tests & Activity Log",
    "Run 15 live expected-vs-actual checks and inspect or download the sanitized `activity.log`.",
)

tab_tests, tab_logs = st.tabs(["Verification Suite", "Activity Log"])

with tab_tests:
    col_in, col_right = st.columns([0.85, 2.0], gap="large")
    with col_in:
        with st.container(border=True):
            step_header(1, "Test Runner")
            st.write("Executes 15 live checks across Logger, Generators, Stats, Keys, MT19937 Cracker, HMAC_DRBG, and NIST SP 800-22.")
            run_tests_clicked = st.button("Run Tests", type="primary", use_container_width=True)

    if run_tests_clicked:
        report = run_verification_suite()
        st.session_state["gui_test_report"] = report
        log_event("TEST_SUITE", "EntropyLab Verification", f"{report['total']} cases", f"{report['passed']}/{report['total']} PASS")

    report = st.session_state.get("gui_test_report")

    with col_right:
        with st.container(border=True):
            step_header(2, "Execution Summary")
            if report is None:
                st.write("Click **Run Tests** on the left.")
            else:
                st.write(f"Executed **{report['total']} live checks** against `core/` modules and logged the summary.")

        with st.container(border=True):
            step_header(3, "Test Results (Expected vs Actual)")
            if report is None:
                st.info("Click **Run Tests** to display the PASS/FAIL table.")
            else:
                m1, m2, m3 = st.columns(3)
                m1.metric("Total", report["total"])
                m2.metric("Passed", report["passed"])
                m3.metric("Failed", report["failed"])
                if report["all_passed"]:
                    st.success(f"ALL {report['total']} TESTS PASSED")
                else:
                    st.error(f"{report['failed']} TEST(S) FAILED")
                st.dataframe(pd.DataFrame(report["cases"]), use_container_width=True, hide_index=True)

with tab_logs:
    col_lin, col_lright = st.columns([0.9, 1.95], gap="large")
    with col_lin:
        with st.container(border=True):
            step_header(1, "Log Controls")
            newest_first = st.checkbox("Newest entries first", value=True)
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

    with col_lright:
        with st.container(border=True):
            step_header(2, "Audit Policy")
            st.write("Format: `timestamp | operation | algorithm | length | result`. Keys log SHA-256 8-hex fingerprints only.")

        with st.container(border=True):
            step_header(3, "Recorded Events")
            filtered = entries_all if op_filter == "All" else [e for e in entries_all if e["operation"] == op_filter]
            st.metric("Entries Shown", len(filtered))
            if filtered:
                st.dataframe(pd.DataFrame(filtered), use_container_width=True, hide_index=True)
            else:
                st.info("No matching activity logged yet. Run generators or key tools to populate the log.")
