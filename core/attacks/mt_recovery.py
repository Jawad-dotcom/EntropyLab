"""Mersenne Twister (MT19937) state-recovery cryptanalysis demonstration.

Demonstrates why Python's ``random`` module (MT19937) is completely broken for
cryptographic use: observing 624 consecutive 32-bit outputs allows an attacker
to invert the linear GF(2) tempering transform, reconstruct the entire
19,968-bit internal state, clone the generator via ``random.setstate()``, and
predict 100% of future outputs.

Running the exact same attack against ``SecureGen`` (Python ``secrets``) yields
~0% exact word matches because the OS CSPRNG is non-linear and seeded from
kernel entropy.
"""

from __future__ import annotations

import random
import time
from typing import Any, Callable, Optional, Sequence

from core.generators.base import BaseGenerator

MT_STATE_SIZE: int = 624
_MASK_32: int = 0xFFFFFFFF

# Standard MT19937 tempering constants
_TEMPER_U: int = 11
_TEMPER_S: int = 7
_TEMPER_B: int = 0x9D2C5680
_TEMPER_T: int = 15
_TEMPER_C: int = 0xEFC60000
_TEMPER_L: int = 18

ProgressCallback = Optional[Callable[[str, float], None]]


def temper(state_word: int) -> int:
    """Apply the forward MT19937 tempering transform to a 32-bit state word.

    Why:
        Included alongside :func:`untemper` so tests and students can verify
        that ``untemper(temper(x)) == x`` for any 32-bit integer ``x``.
    """
    y = state_word & _MASK_32
    y ^= y >> _TEMPER_U
    y ^= (y << _TEMPER_S) & _TEMPER_B
    y ^= (y << _TEMPER_T) & _TEMPER_C
    y ^= y >> _TEMPER_L
    return y & _MASK_32


def _invert_right_shift_xor(y: int, shift: int) -> int:
    """Invert ``y = x ^ (x >> shift)`` over 32-bit unsigned integers.

    Why:
        In ``y = x ^ (x >> shift)``, the top ``shift`` most-significant bits of
        ``x`` are untouched in ``y`` (because ``x >> shift`` shifts zeros into
        those top positions). Knowing the top ``shift`` bits lets us recover
        the next ``shift`` bits iteratively from left to right.
    """
    x = y & _MASK_32
    recovered = shift
    while recovered < 32:
        x = (y ^ (x >> shift)) & _MASK_32
        recovered += shift
    return x


def _invert_left_shift_xor(y: int, shift: int, mask: int) -> int:
    """Invert ``y = x ^ ((x << shift) & mask)`` over 32-bit unsigned integers.

    Why:
        In ``y = x ^ ((x << shift) & mask)``, the bottom ``shift`` least-
        significant bits of ``x`` are untouched in ``y``. Knowing those low
        bits lets us recover ``shift`` more bits per pass from right to left.
    """
    x = y & _MASK_32
    recovered = shift
    while recovered < 32:
        x = (y ^ ((x << shift) & mask)) & _MASK_32
        recovered += shift
    return x


def untemper(output_word: int) -> int:
    """Invert MT19937 tempering to recover the raw 32-bit internal state word.

    Why:
        Each tempering operation is a bijection over 32-bit vectors in GF(2).
        Applying the inverses in reverse order (undo >> 18, << 15 & C,
        << 7 & B, >> 11) recovers the exact pre-tempered state word.
    """
    if isinstance(output_word, bool) or not isinstance(output_word, int):
        raise TypeError("Output word must be an integer.")
    if output_word < 0 or output_word > _MASK_32:
        raise ValueError("Output word must be a 32-bit unsigned integer [0, 2^32 - 1].")

    y = output_word
    y = _invert_right_shift_xor(y, _TEMPER_L)
    y = _invert_left_shift_xor(y, _TEMPER_T, _TEMPER_C)
    y = _invert_left_shift_xor(y, _TEMPER_S, _TEMPER_B)
    y = _invert_right_shift_xor(y, _TEMPER_U)
    return y & _MASK_32


def clone_mt_from_outputs(outputs: Sequence[int]) -> random.Random:
    """Reconstruct an exact ``random.Random`` clone from 624 consecutive 32-bit words.

    Why:
        MT19937 maintains an array of 624 32-bit state integers plus the array
        index (624 when a twist is next). Untempering 624 consecutive outputs
        recovers the full state tuple expected by ``random.setstate()``.
    """
    if len(outputs) != MT_STATE_SIZE:
        raise ValueError(
            f"MT19937 state recovery requires exactly {MT_STATE_SIZE} outputs, "
            f"got {len(outputs)}."
        )

    recovered_state = [untemper(word) for word in outputs]
    # CPython MT19937 state tuple: (version=3, 624 state words + index, gauss_next)
    mt_state = (3, tuple(recovered_state + [MT_STATE_SIZE]), None)

    cloned = random.Random()
    cloned.setstate(mt_state)
    return cloned


def run_mt_recovery_attack(
    target_gen: BaseGenerator,
    predict_count: int = 1000,
    progress_callback: ProgressCallback = None,
) -> dict[str, Any]:
    """Execute the 624-output MT19937 state-recovery attack against ``target_gen``.

    Why:
        Runs the exact same cryptanalysis workflow against both ``MTGen`` and
        ``SecureGen`` so users see 100% prediction on ``random`` and ~0%
        chance-level matches on ``secrets``.
    """
    if not hasattr(target_gen, "uint32"):
        raise TypeError("Target generator must provide a uint32() method.")
    if isinstance(predict_count, bool) or not isinstance(predict_count, int):
        raise TypeError("predict_count must be an integer.")
    if predict_count < 1 or predict_count > 10_000:
        raise ValueError("predict_count must be between 1 and 10,000.")

    start_time = time.perf_counter()

    if progress_callback:
        progress_callback("Step 1/4: Collecting 624 consecutive 32-bit outputs...", 0.25)
    observed = [target_gen.uint32() for _ in range(MT_STATE_SIZE)]

    if progress_callback:
        progress_callback("Step 2/4: Untempering 624 outputs to rebuild MT19937 state...", 0.55)
    cloned_rng = clone_mt_from_outputs(observed)

    if progress_callback:
        progress_callback(f"Step 3/4: Predicting next {predict_count} outputs from clone...", 0.80)
    predicted = [cloned_rng.getrandbits(32) for _ in range(predict_count)]
    actual = [target_gen.uint32() for _ in range(predict_count)]

    if progress_callback:
        progress_callback("Step 4/4: Comparing predicted vs actual outputs...", 1.0)

    exact_matches = sum(1 for p, a in zip(predicted, actual) if p == a)
    match_pct = (exact_matches / predict_count) * 100.0

    # Also compute bit-level agreement (random guessing achieves ~50%).
    bit_matches = sum(
        32 - (p ^ a).bit_count() for p, a in zip(predicted, actual)
    )
    bit_match_pct = (bit_matches / (predict_count * 32)) * 100.0

    elapsed_ms = (time.perf_counter() - start_time) * 1000.0
    sample_preview = [
        {
            "Step": f"+{i + 1}",
            "Predicted (Hex)": f"0x{p:08x}",
            "Actual (Hex)": f"0x{a:08x}",
            "Match": "YES" if p == a else "NO",
        }
        for i, (p, a) in enumerate(zip(predicted[:15], actual[:15]))
    ]

    return {
        "target_name": getattr(target_gen, "name", type(target_gen).__name__),
        "is_cryptographic": getattr(target_gen, "is_cryptographic", False),
        "observed_count": MT_STATE_SIZE,
        "predict_count": predict_count,
        "exact_matches": exact_matches,
        "match_pct": match_pct,
        "bit_match_pct": bit_match_pct,
        "state_compromised": exact_matches == predict_count,
        "elapsed_ms": elapsed_ms,
        "observed_preview_hex": [f"0x{w:08x}" for w in observed[:6]],
        "sample_preview": sample_preview,
    }
