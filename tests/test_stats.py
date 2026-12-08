"""Unit tests for core/stats/basic.py."""

import pytest

from core.generators import SecureGen
from core.stats.basic import analyze_bytes, analyze_integers, compute_lag1_autocorrelation


def test_analyze_bytes_random_vs_constant() -> None:
    """Secure random bytes should have high entropy; all-zeros must fail chi-square."""
    good = analyze_bytes(SecureGen().bytes(4096))
    assert 110.0 < good["mean"] < 145.0
    assert good["shannon_entropy_byte"] > 7.8
    assert good["min_entropy_byte"] > 6.5

    zeros = analyze_bytes(b"\x00" * 2048)
    assert zeros["mean"] == 0.0
    assert zeros["variance"] == 0.0
    assert zeros["shannon_entropy_byte"] == 0.0
    assert zeros["min_entropy_byte"] == 0.0
    assert zeros["lag1_autocorrelation"] == 0.0
    assert zeros["chi_square"]["passed"] is False


def test_analyze_integers_and_validation() -> None:
    """Integer analysis handles valid bounds and rejects empty/bad ranges."""
    rep = analyze_integers([1, 2, 3, 4, 5, 6] * 50, low=1, high=6)
    assert rep["chi_square"]["passed"] is True
    assert compute_lag1_autocorrelation([5, 5, 5, 5]) == 0.0

    with pytest.raises(ValueError):
        analyze_bytes(b"")
    with pytest.raises(ValueError):
        analyze_integers([], low=0, high=10)
