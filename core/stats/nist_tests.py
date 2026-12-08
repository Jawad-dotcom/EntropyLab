"""NIST SP 800-22 Rev. 1a statistical randomness test subset.

Implemented directly from the NIST SP 800-22 mathematical formulas (no third-party
NIST wrapper libraries):
    1. Frequency (Monobit) Test (Section 2.1)
    2. Frequency Test within a Block (Section 2.2)
    3. Runs Test (Section 2.3)
    4. Cumulative Sums (Cusum) Test (Section 2.13)
    5. Approximate Entropy Test (Section 2.12)

Each test returns a ``p_value`` and passes when ``p_value >= 0.01`` (alpha = 0.01).
Reminder: Passing statistical tests is necessary evidence, NOT proof, of
cryptographic randomness.
"""

from __future__ import annotations

import math
from typing import Any, Optional

import numpy as np
from scipy.special import gammaincc

from core.stats.basic import bitstring_to_array, bytes_to_bitstring

ALPHA_DEFAULT: float = 0.01


def _normal_cdf(x: float) -> float:
    """Standard normal cumulative distribution function ``Phi(x)``."""
    return 0.5 * math.erfc(-x / math.sqrt(2.0))


def _coerce_bits(data: str | bytes | bytearray) -> np.ndarray:
    """Accept a '0'/'1' bitstring or raw bytes and return a uint8 array of bits."""
    if isinstance(data, (bytes, bytearray)):
        bitstring = bytes_to_bitstring(bytes(data))
    elif isinstance(data, str):
        bitstring = data
    else:
        raise TypeError(
            f"Expected bitstring str or bytes, got {type(data).__name__}."
        )
    return bitstring_to_array(bitstring)


def monobit_test(
    data: str | bytes,
    alpha: float = ALPHA_DEFAULT,
) -> dict[str, Any]:
    """NIST SP 800-22 Section 2.1: Frequency (Monobit) Test.

    Why:
        Tests whether the proportion of zeros and ones across the entire
        bitstream is close to 1/2. Almost every downstream test fails if the
        global bit balance is skewed.
    """
    bits = _coerce_bits(data)
    n = int(bits.size)
    # Map 0 -> -1 and 1 -> +1
    s_n = int(np.sum(2 * bits.astype(np.int64) - 1))
    s_obs = abs(s_n) / math.sqrt(n)
    p_value = math.erfc(s_obs / math.sqrt(2.0))

    return {
        "test": "Frequency (Monobit)",
        "section": "SP 800-22 §2.1",
        "n_bits": n,
        "statistic": float(s_obs),
        "p_value": float(p_value),
        "passed": bool(p_value >= alpha),
        "note": "Recommended n >= 100 bits." if n < 100 else "",
    }


def block_frequency_test(
    data: str | bytes,
    block_size: Optional[int] = None,
    alpha: float = ALPHA_DEFAULT,
) -> dict[str, Any]:
    """NIST SP 800-22 Section 2.2: Frequency Test within a Block.

    Why:
        Detects localized bias inside M-bit chunks that could cancel out
        globally (for example, 1000 zeros followed by 1000 ones).
    """
    bits = _coerce_bits(data)
    n = int(bits.size)
    if n < 20:
        raise ValueError("Block Frequency test requires at least 20 bits.")

    if block_size is None:
        # Choose a valid block size M >= 20 keeping number of blocks N = n // M reasonable.
        m = 128 if n >= 2560 else max(20, n // 10)
    else:
        if isinstance(block_size, bool) or not isinstance(block_size, int):
            raise TypeError("block_size must be an integer.")
        m = block_size

    if m < 2 or m > n:
        raise ValueError(f"block_size M must satisfy 2 <= M <= {n}, got {m}.")

    num_blocks = n // m
    usable = bits[: num_blocks * m].reshape((num_blocks, m))
    proportions = np.mean(usable, axis=1)
    chi_sq = float(4.0 * m * np.sum((proportions - 0.5) ** 2))
    p_value = float(gammaincc(num_blocks / 2.0, chi_sq / 2.0))

    return {
        "test": "Block Frequency",
        "section": "SP 800-22 §2.2",
        "n_bits": n,
        "statistic": chi_sq,
        "p_value": p_value,
        "passed": bool(p_value >= alpha),
        "note": f"M={m}, N={num_blocks} blocks",
    }


def runs_test(
    data: str | bytes,
    alpha: float = ALPHA_DEFAULT,
) -> dict[str, Any]:
    """NIST SP 800-22 Section 2.3: Runs Test.

    Why:
        Checks whether the number of uninterrupted runs of identical bits
        oscillates at the expected random rate (rejecting both overly sticky
        and overly alternating sequences like ``010101...``).
    """
    bits = _coerce_bits(data)
    n = int(bits.size)
    if n < 2:
        raise ValueError("Runs test requires at least 2 bits.")

    pi = float(np.mean(bits))
    tau = 2.0 / math.sqrt(n)
    if abs(pi - 0.5) >= tau:
        # NIST pre-test failure: global monobit proportion is too skewed.
        return {
            "test": "Runs",
            "section": "SP 800-22 §2.3",
            "n_bits": n,
            "statistic": 0.0,
            "p_value": 0.0,
            "passed": False,
            "note": f"Failed monobit pre-test (|pi - 0.5| = {abs(pi - 0.5):.4f} >= tau = {tau:.4f}).",
        }

    transitions = int(np.sum(bits[:-1] != bits[1:]))
    v_obs = transitions + 1
    denom = 2.0 * math.sqrt(2.0 * n) * pi * (1.0 - pi)
    numer = abs(v_obs - 2.0 * n * pi * (1.0 - pi))
    p_value = math.erfc(numer / denom)

    return {
        "test": "Runs",
        "section": "SP 800-22 §2.3",
        "n_bits": n,
        "statistic": float(v_obs),
        "p_value": float(p_value),
        "passed": bool(p_value >= alpha),
        "note": f"Observed runs V_n={v_obs}",
    }


def _cusum_pvalue(partial_sums: np.ndarray, n: int) -> tuple[float, int]:
    """Compute NIST SP 800-22 Section 2.13.4 p-value from signed partial sums."""
    z = int(np.max(np.abs(partial_sums)))
    if z == 0:
        return 1.0, 0

    sqrt_n = math.sqrt(n)
    term1_start = math.floor((-n / z + 1.0) / 4.0)
    term1_end = math.floor((n / z - 1.0) / 4.0)
    sum1 = 0.0
    for k in range(term1_start, term1_end + 1):
        sum1 += _normal_cdf(((4 * k + 1) * z) / sqrt_n) - _normal_cdf(
            ((4 * k - 1) * z) / sqrt_n
        )

    term2_start = math.floor((-n / z - 3.0) / 4.0)
    term2_end = math.floor((n / z - 1.0) / 4.0)
    sum2 = 0.0
    for k in range(term2_start, term2_end + 1):
        sum2 += _normal_cdf(((4 * k + 3) * z) / sqrt_n) - _normal_cdf(
            ((4 * k + 1) * z) / sqrt_n
        )

    p_val = max(0.0, min(1.0, 1.0 - sum1 + sum2))
    return float(p_val), z


def cumulative_sums_test(
    data: str | bytes,
    alpha: float = ALPHA_DEFAULT,
) -> dict[str, Any]:
    """NIST SP 800-22 Section 2.13: Cumulative Sums (Forward & Backward).

    Why:
        Treats +/-1 bits as a random walk and checks whether the maximum
        excursion from zero is too large (drift/bias) or too small
        (artificially balanced). Reports the stricter ``min(p_fwd, p_bwd)``.
    """
    bits = _coerce_bits(data)
    n = int(bits.size)
    steps = 2 * bits.astype(np.int64) - 1

    fwd_sums = np.cumsum(steps)
    bwd_sums = np.cumsum(steps[::-1])

    p_fwd, z_fwd = _cusum_pvalue(fwd_sums, n)
    p_bwd, z_bwd = _cusum_pvalue(bwd_sums, n)
    p_value = min(p_fwd, p_bwd)

    return {
        "test": "Cumulative Sums",
        "section": "SP 800-22 §2.13",
        "n_bits": n,
        "statistic": float(max(z_fwd, z_bwd)),
        "p_value": float(p_value),
        "passed": bool(p_value >= alpha),
        "note": f"p_fwd={p_fwd:.4f} (z={z_fwd}), p_bwd={p_bwd:.4f} (z={z_bwd})",
    }


def _phi(bits: np.ndarray, block_len: int) -> float:
    """Compute circular m-bit pattern entropy ``phi^(m)`` for Approximate Entropy."""
    n = int(bits.size)
    if block_len == 0:
        return 0.0
    extended = np.concatenate([bits, bits[: block_len - 1]])
    counts = np.zeros(1 << block_len, dtype=np.int64)
    # Build integer pattern indices across all n overlapping windows cleanly.
    indices = np.zeros(n, dtype=np.int64)
    for offset in range(block_len):
        indices = (indices << 1) | extended[offset : offset + n]
    np.add.at(counts, indices, 1)

    nonzero = counts[counts > 0]
    probs = nonzero / float(n)
    return float(np.sum(probs * np.log(probs)))


def approximate_entropy_test(
    data: str | bytes,
    m: int = 2,
    alpha: float = ALPHA_DEFAULT,
) -> dict[str, Any]:
    """NIST SP 800-22 Section 2.12: Approximate Entropy Test.

    Why:
        Compares the frequency of overlapping ``m``-bit patterns against
        ``(m+1)``-bit patterns to detect repeating structure or low complexity.
    """
    bits = _coerce_bits(data)
    n = int(bits.size)
    if isinstance(m, bool) or not isinstance(m, int):
        raise TypeError("Template length m must be an integer.")
    if m < 1 or m > 10:
        raise ValueError("Template length m must be between 1 and 10.")
    if n < (1 << (m + 2)):
        raise ValueError(
            f"Approximate Entropy with m={m} requires at least {1 << (m + 2)} bits."
        )

    phi_m = _phi(bits, m)
    phi_m1 = _phi(bits, m + 1)
    apen = phi_m - phi_m1
    chi_sq = max(0.0, 2.0 * n * (math.log(2.0) - apen))
    p_value = float(gammaincc(float(1 << (m - 1)), chi_sq / 2.0))

    max_recommended_m = max(1, int(math.floor(math.log2(n))) - 5)
    note = f"m={m}, ApEn={apen:.5f}"
    if m > max_recommended_m:
        note += f" (NIST recommends m <= {max_recommended_m} for n={n})"

    return {
        "test": "Approximate Entropy",
        "section": "SP 800-22 §2.12",
        "n_bits": n,
        "statistic": float(chi_sq),
        "p_value": p_value,
        "passed": bool(p_value >= alpha),
        "note": note,
    }


def run_nist_suite(
    data: str | bytes,
    block_size: Optional[int] = None,
    apen_m: int = 2,
    alpha: float = ALPHA_DEFAULT,
) -> dict[str, Any]:
    """Execute all 5 implemented NIST SP 800-22 tests on ``data``.

    Why:
        Provides a unified pass/fail summary for the Stats & NIST page, the
        3-generator Compare page, and automated pytest checks.
    """
    results = [
        monobit_test(data, alpha=alpha),
        block_frequency_test(data, block_size=block_size, alpha=alpha),
        runs_test(data, alpha=alpha),
        cumulative_sums_test(data, alpha=alpha),
        approximate_entropy_test(data, m=apen_m, alpha=alpha),
    ]
    passed_count = sum(1 for r in results if r["passed"])
    return {
        "n_bits": results[0]["n_bits"],
        "alpha": float(alpha),
        "passed_count": passed_count,
        "total_tests": len(results),
        "all_passed": passed_count == len(results),
        "tests": results,
    }
