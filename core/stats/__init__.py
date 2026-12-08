"""Statistical analysis and NIST SP 800-22 randomness test suite."""

from core.stats.basic import (
    analyze_bytes,
    analyze_integers,
    bitstring_to_array,
    bytes_to_bitstring,
    chi_square_uniformity_test,
    compute_histogram,
    compute_lag1_autocorrelation,
    compute_min_entropy,
    compute_monobit_ratio,
    compute_shannon_entropy,
)
from core.stats.nist_tests import (
    approximate_entropy_test,
    block_frequency_test,
    cumulative_sums_test,
    monobit_test,
    run_nist_suite,
    runs_test,
)

__all__ = [
    "analyze_bytes",
    "analyze_integers",
    "approximate_entropy_test",
    "bitstring_to_array",
    "block_frequency_test",
    "bytes_to_bitstring",
    "chi_square_uniformity_test",
    "compute_histogram",
    "compute_lag1_autocorrelation",
    "compute_min_entropy",
    "compute_monobit_ratio",
    "compute_shannon_entropy",
    "cumulative_sums_test",
    "monobit_test",
    "run_nist_suite",
    "runs_test",
]
