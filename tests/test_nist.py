"""Unit tests for NIST SP 800-22 subset implementation."""

import pytest

from core.generators import HMACDRBG
from core.stats.nist_tests import (
    approximate_entropy_test,
    block_frequency_test,
    cumulative_sums_test,
    monobit_test,
    run_nist_suite,
    runs_test,
)


def test_nist_monobit_worked_example() -> None:
    """Verify Monobit formula against NIST SP 800-22 §2.1.8 example."""
    res = monobit_test("1011010101")
    assert abs(res["p_value"] - 0.527089) < 1e-4


def test_nist_known_good_stream_passes() -> None:
    """A 40,000-bit HMAC-DRBG stream should pass all 5 NIST tests (p >= 0.01)."""
    stream = HMACDRBG(entropy_input=b"\x42" * 32, nonce=b"\x24" * 16).bytes(5000)
    suite = run_nist_suite(stream)
    assert suite["all_passed"] is True
    assert suite["passed_count"] == 5


def test_nist_known_bad_inputs_fail() -> None:
    """All-zeros, all-ones, and alternating patterns must be caught."""
    zeros = run_nist_suite(b"\x00" * 500)
    ones = run_nist_suite(b"\xff" * 500)
    assert zeros["passed_count"] == 0
    assert ones["passed_count"] == 0

    alt = "01" * 2000
    assert runs_test(alt)["passed"] is False
    assert approximate_entropy_test(alt)["passed"] is False
    assert cumulative_sums_test("0" * 500)["passed"] is False
    assert block_frequency_test("0" * 500, block_size=50)["passed"] is False

    with pytest.raises(ValueError):
        monobit_test("0102")
