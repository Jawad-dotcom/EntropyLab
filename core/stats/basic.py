"""Basic statistical analysis for random bytes, integers, and bitstrings.

Computes descriptive statistics, histograms, chi-square uniformity tests,
Shannon entropy, min-entropy, monobit balance, and lag-1 autocorrelation.
All functions are pure Python/NumPy/SciPy with zero Streamlit dependencies.
"""

from __future__ import annotations

from typing import Any, Optional, Sequence

import numpy as np
from scipy.stats import chisquare


def bytes_to_bitstring(data: bytes) -> str:
    """Convert non-empty ``bytes`` into a big-endian bitstring of '0' and '1'.

    Why:
        Bit-level checks (monobit ratio, NIST SP 800-22) operate on bit
        sequences rather than byte values.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"Expected bytes or bytearray, got {type(data).__name__}.")
    if len(data) == 0:
        raise ValueError("Input byte sequence cannot be empty.")
    return "".join(f"{byte:08b}" for byte in data)


def bitstring_to_array(bitstring: str) -> np.ndarray:
    """Validate a '0'/'1' bitstring and return a 1D uint8 NumPy array.

    Why:
        Vectorizing bit operations in NumPy keeps analysis fast on long streams.
    """
    if not isinstance(bitstring, str):
        raise TypeError(f"Expected bitstring str, got {type(bitstring).__name__}.")
    if not bitstring:
        raise ValueError("Bitstring cannot be empty.")
    invalid = set(bitstring) - {"0", "1"}
    if invalid:
        raise ValueError(
            f"Bitstring may only contain '0' and '1'; found {sorted(invalid)}."
        )
    return np.frombuffer(bitstring.encode("ascii"), dtype=np.uint8) - ord("0")


def compute_shannon_entropy(values: Sequence[int] | np.ndarray) -> float:
    """Compute Shannon entropy ``H(X) = -sum(p * log2(p))`` in bits per symbol.

    Why:
        Measures average information content per symbol. Uniform random bytes
        approach 8.0 bits/byte; uniform bits approach 1.0 bit/bit.
    """
    arr = np.asarray(values)
    if arr.size == 0:
        raise ValueError("Cannot compute Shannon entropy of an empty sequence.")
    _, counts = np.unique(arr, return_counts=True)
    probs = counts / arr.size
    return float(-np.sum(probs * np.log2(probs)) + 0.0)


def compute_min_entropy(values: Sequence[int] | np.ndarray) -> float:
    """Compute min-entropy ``H_inf(X) = -log2(max_x p(x))`` in bits per symbol.

    Why:
        Min-entropy captures worst-case predictability (NIST SP 800-90B): how
        many bits of security remain if an attacker always guesses the single
        most frequent outcome.
    """
    arr = np.asarray(values)
    if arr.size == 0:
        raise ValueError("Cannot compute min-entropy of an empty sequence.")
    _, counts = np.unique(arr, return_counts=True)
    max_prob = float(np.max(counts) / arr.size)
    return float(-np.log2(max_prob) + 0.0)


def compute_monobit_ratio(bitstring: str) -> dict[str, float | int]:
    """Compute counts and proportions of '0' and '1' bits in ``bitstring``.

    Why:
        An unbiased generator should produce close to 50% zeros and 50% ones.
    """
    bits = bitstring_to_array(bitstring)
    total = int(bits.size)
    ones = int(np.sum(bits))
    zeros = total - ones
    zero_ratio = zeros / total
    one_ratio = ones / total
    return {
        "total_bits": total,
        "zeros": zeros,
        "ones": ones,
        "zero_ratio": float(zero_ratio),
        "one_ratio": float(one_ratio),
        "balance_diff": float(abs(one_ratio - 0.5)),
    }


def compute_lag1_autocorrelation(values: Sequence[int | float] | np.ndarray) -> float:
    """Compute Pearson correlation between consecutive values ``X[i]`` and ``X[i+1]``.

    Why:
        Detects linear dependence between adjacent samples. Independent random
        values should have lag-1 autocorrelation near 0.0. Constant sequences
        (zero variance) return 0.0 safely instead of raising NaN warnings.
    """
    arr = np.asarray(values, dtype=np.float64)
    if arr.size < 2:
        raise ValueError("At least 2 values are required for lag-1 autocorrelation.")
    x = arr[:-1]
    y = arr[1:]
    std_x = float(np.std(x))
    std_y = float(np.std(y))
    if std_x == 0.0 or std_y == 0.0:
        return 0.0
    corr = np.corrcoef(x, y)[0, 1]
    return float(0.0 if np.isnan(corr) else corr)


def compute_histogram(
    values: Sequence[int] | np.ndarray,
    bins: int = 16,
    value_range: Optional[tuple[int, int]] = None,
) -> dict[str, list[float] | list[int]]:
    """Compute histogram counts and bin geometry for Plotly bar charts.

    Why:
        Pre-computing clean bin centers and counts in ``core/`` keeps plotting
        code thin and lets tests verify distribution shape without UI imports.
    """
    arr = np.asarray(values, dtype=np.float64)
    if arr.size == 0:
        raise ValueError("Cannot build a histogram for an empty sequence.")
    if bins < 1:
        raise ValueError(f"Histogram bins must be >= 1, got {bins}.")

    if value_range is not None:
        low, high = value_range
        hist_range = (float(low), float(high) + 1.0)
    else:
        hist_range = (float(np.min(arr)), float(np.max(arr)) + 1.0)

    counts, edges = np.histogram(arr, bins=bins, range=hist_range)
    centers = 0.5 * (edges[:-1] + edges[1:])
    return {
        "counts": [int(c) for c in counts],
        "bin_edges": [float(e) for e in edges],
        "bin_centers": [float(c) for c in centers],
    }


def chi_square_uniformity_test(
    values: Sequence[int] | np.ndarray,
    low: int,
    high: int,
    num_bins: Optional[int] = None,
    alpha: float = 0.01,
) -> dict[str, Any]:
    """Run Pearson's chi-square goodness-of-fit test against a discrete uniform law.

    Why:
        Tests whether observed samples are statistically consistent with equal
        probability across ``[low, high]``. By default, uses exact per-symbol
        bins when expected count per bin >= 5, or aggregates into 16 bins when
        the sample is smaller so the chi-square approximation remains valid.
    """
    arr = np.asarray(values, dtype=np.int64)
    if arr.size == 0:
        raise ValueError("Cannot run chi-square test on an empty sequence.")
    if low > high:
        raise ValueError(f"Invalid domain: low ({low}) > high ({high}).")
    if np.any(arr < low) or np.any(arr > high):
        raise ValueError(f"All values must fall within [{low}, {high}].")

    domain_size = high - low + 1
    if domain_size < 2:
        raise ValueError("Chi-square uniformity test requires at least 2 possible values.")

    if num_bins is None:
        # Use exact symbol bins when sample size supports expected >= 5 per bin.
        if arr.size >= 5 * domain_size:
            bins_used = domain_size
        else:
            bins_used = min(domain_size, 16)
    else:
        if num_bins < 2:
            raise ValueError(f"num_bins must be >= 2, got {num_bins}.")
        bins_used = min(num_bins, domain_size)

    if bins_used == domain_size:
        observed = np.bincount(arr - low, minlength=domain_size).astype(np.float64)
        expected = np.full(domain_size, arr.size / domain_size, dtype=np.float64)
    else:
        # Partition integer domain [low, high] into `bins_used` contiguous buckets
        # and compute exact expected count proportional to each bucket's width.
        bin_indices = ((arr - low) * bins_used) // domain_size
        observed = np.bincount(bin_indices, minlength=bins_used).astype(np.float64)
        bucket_widths = np.array(
            [
                ((k + 1) * domain_size + bins_used - 1) // bins_used
                - (k * domain_size + bins_used - 1) // bins_used
                for k in range(bins_used)
            ],
            dtype=np.float64,
        )
        expected = (bucket_widths / domain_size) * arr.size

    stat, p_value = chisquare(f_obs=observed, f_exp=expected)
    min_expected = float(np.min(expected))
    warning = (
        "Expected count per bin is below 5; increase sample size for a reliable p-value."
        if min_expected < 5.0
        else ""
    )

    return {
        "statistic": float(stat),
        "p_value": float(p_value),
        "dof": int(bins_used - 1),
        "bins_used": int(bins_used),
        "expected_per_bin": min_expected,
        "alpha": float(alpha),
        "passed": bool(p_value >= alpha),
        "warning": warning,
    }


def analyze_bytes(data: bytes, histogram_bins: int = 16) -> dict[str, Any]:
    """Compute the full basic statistical profile for a byte sequence.

    Why:
        Provides a single structured report for the Generate, Compare, and
        Stats pages covering descriptive stats, entropy, monobit balance,
        lag-1 autocorrelation, chi-square uniformity, and histogram data.
    """
    bitstring = bytes_to_bitstring(data)
    byte_arr = np.frombuffer(data, dtype=np.uint8)
    bit_arr = bitstring_to_array(bitstring)

    autocorr = compute_lag1_autocorrelation(byte_arr) if byte_arr.size >= 2 else 0.0

    return {
        "count_bytes": int(byte_arr.size),
        "count_bits": int(bit_arr.size),
        "mean": float(np.mean(byte_arr)),
        "variance": float(np.var(byte_arr, ddof=0)),
        "std_dev": float(np.std(byte_arr, ddof=0)),
        "min_value": int(np.min(byte_arr)),
        "max_value": int(np.max(byte_arr)),
        "shannon_entropy_byte": compute_shannon_entropy(byte_arr),
        "min_entropy_byte": compute_min_entropy(byte_arr),
        "shannon_entropy_bit": compute_shannon_entropy(bit_arr),
        "min_entropy_bit": compute_min_entropy(bit_arr),
        "monobit": compute_monobit_ratio(bitstring),
        "lag1_autocorrelation": autocorr,
        "chi_square": chi_square_uniformity_test(byte_arr, low=0, high=255),
        "histogram": compute_histogram(
            byte_arr, bins=histogram_bins, value_range=(0, 255)
        ),
    }


def analyze_integers(
    values: Sequence[int],
    low: int,
    high: int,
    histogram_bins: int = 16,
) -> dict[str, Any]:
    """Compute descriptive statistics, entropy, autocorrelation, and chi-square for integers."""
    arr = np.asarray(values, dtype=np.int64)
    if arr.size == 0:
        raise ValueError("Integer sequence cannot be empty.")
    if low > high:
        raise ValueError(f"Invalid range: low ({low}) > high ({high}).")

    domain_size = high - low + 1
    bins = min(histogram_bins, domain_size) if domain_size >= 1 else 1
    autocorr = compute_lag1_autocorrelation(arr) if arr.size >= 2 else 0.0
    chi_sq = (
        chi_square_uniformity_test(arr, low=low, high=high)
        if domain_size >= 2
        else {
            "statistic": 0.0,
            "p_value": 1.0,
            "dof": 0,
            "bins_used": 1,
            "expected_per_bin": float(arr.size),
            "alpha": 0.01,
            "passed": True,
            "warning": "Single-value range; uniformity test is trivial.",
        }
    )

    return {
        "count": int(arr.size),
        "mean": float(np.mean(arr)),
        "variance": float(np.var(arr, ddof=0)),
        "std_dev": float(np.std(arr, ddof=0)),
        "min_value": int(np.min(arr)),
        "max_value": int(np.max(arr)),
        "shannon_entropy": compute_shannon_entropy(arr),
        "min_entropy": compute_min_entropy(arr),
        "lag1_autocorrelation": autocorr,
        "chi_square": chi_sq,
        "histogram": compute_histogram(arr, bins=bins, value_range=(low, high)),
    }
