"""Verify the GUI verification catalog passes 100% under pytest."""

from core.verification import run_verification_suite


def test_gui_verification_catalog_all_pass() -> None:
    """Every test case displayed on Page 7 must pass."""
    report = run_verification_suite()
    failures = [c for c in report["cases"] if c["Status"] != "PASS"]
    assert report["all_passed"] is True, f"Catalog failures: {failures}"
