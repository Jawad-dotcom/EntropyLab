"""Unit tests for Tier 3 bonus modules (RANDU, NRBG simulator, PDF export)."""

import pytest

from core.generators import (
    RANDUGen,
    check_randu_plane_invariant,
    repetition_count_test,
    sample_3d_triples,
    simulate_nrbg_seed,
)
from core.report_export import generate_summary_pdf
from core.verification import run_verification_suite


def test_randu_3d_plane_invariant() -> None:
    """Every consecutive RANDU triple must satisfy (x2 - 6*x1 + 9*x0) mod 2^31 == 0."""
    g = RANDUGen(seed=1)
    x0, x1, x2 = g.next_raw(), g.next_raw(), g.next_raw()
    assert check_randu_plane_invariant(x0, x1, x2) == 0

    pts = sample_3d_triples(RANDUGen(seed=3), num_points=50)
    assert len(pts["x"]) == 50 and all(0.0 <= v < 1.0 for v in pts["x"])


def test_nrbg_simulator_and_stuck_fault_rct() -> None:
    """Normal NRBG run passes RCT; stuck-sensor fault must fail RCT before seeding."""
    ok_res = simulate_nrbg_seed(num_samples=128, simulate_stuck_fault=False, rct_cutoff=12)
    assert ok_res["health_passed"] is True
    assert len(ok_res["conditioned_seed_hex"]) == 64

    bad_res = simulate_nrbg_seed(num_samples=128, simulate_stuck_fault=True, rct_cutoff=8)
    assert bad_res["health_passed"] is False
    assert bad_res["conditioned_seed_hex"] == ""
    assert repetition_count_test(b"\x00" * 10, cutoff=5)["passed"] is False


def test_pdf_export_valid_structure() -> None:
    """Pure-Python PDF generator must emit a valid %PDF-1.4 header, xref, and %%EOF."""
    report = run_verification_suite()
    pdf = generate_summary_pdf(report, [])
    assert pdf.startswith(b"%PDF-1.4")
    assert b"xref" in pdf
    assert pdf.rstrip().endswith(b"%%EOF")
