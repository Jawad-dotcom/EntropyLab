"""Educational NRBG simulator (timing jitter + os.urandom, RCT health test, SHA-256 conditioning).

Demonstrates NIST SP 800-90B concepts:
    1. Raw noise harvesting (high-resolution timer deltas + optional OS entropy)
    2. Continuous Repetition Count Test (RCT) health check to detect stuck sources
    3. Cryptographic conditioning via SHA-256 to produce a 256-bit full-entropy seed
"""

from __future__ import annotations

import hashlib
import os
import time
from typing import Any

from core.stats.basic import compute_min_entropy, compute_shannon_entropy


def repetition_count_test(samples: bytes, cutoff: int = 8) -> dict[str, Any]:
    """NIST SP 800-90B §4.4.1 Repetition Count Test (RCT) on raw noise bytes.

    Why:
        Detects catastrophic entropy-source failures where the hardware or OS
        noise source gets stuck repeating the exact same value.
    """
    if not samples:
        raise ValueError("Cannot run Repetition Count Test on empty samples.")
    if cutoff < 2:
        raise ValueError("RCT cutoff must be >= 2.")

    last = samples[0]
    run_len = 1
    max_run = 1
    for byte in samples[1:]:
        if byte == last:
            run_len += 1
            if run_len > max_run:
                max_run = run_len
        else:
            last = byte
            run_len = 1

    return {
        "max_run": max_run,
        "cutoff": cutoff,
        "passed": max_run < cutoff,
    }


def collect_timing_jitter(num_samples: int = 256) -> bytes:
    """Harvest least-significant timing jitter bytes from ``perf_counter_ns()``."""
    if num_samples < 32 or num_samples > 10_000:
        raise ValueError("num_samples must be between 32 and 10,000.")

    raw = bytearray()
    prev = time.perf_counter_ns()
    acc = 0
    for i in range(num_samples):
        # Small variable work to expose OS scheduling & CPU pipeline jitter.
        acc = (acc * 1664525 + i + 1013904223) & 0xFFFFFFFF
        now = time.perf_counter_ns()
        delta = (now - prev) ^ (acc & 0xFF)
        raw.append(delta & 0xFF)
        prev = now
    return bytes(raw)


def simulate_nrbg_seed(
    num_samples: int = 256,
    mix_os_urandom: bool = True,
    simulate_stuck_fault: bool = False,
    rct_cutoff: int = 8,
) -> dict[str, Any]:
    """Simulate NRBG harvesting, RCT health testing, and SHA-256 conditioning.

    Why:
        Illustrates why raw physical jitter (often low min-entropy or vulnerable
        to stuck faults) must pass health tests and SHA-256 conditioning before
        seeding a DRBG.
    """
    if simulate_stuck_fault:
        raw_noise = b"\x2a" * num_samples
        os_mix = b""
    else:
        raw_noise = collect_timing_jitter(num_samples)
        os_mix = os.urandom(32) if mix_os_urandom else b""

    rct = repetition_count_test(raw_noise, cutoff=rct_cutoff)
    raw_shannon = compute_shannon_entropy(list(raw_noise))
    raw_min_ent = compute_min_entropy(list(raw_noise))

    if not rct["passed"]:
        return {
            "health_passed": False,
            "rct": rct,
            "raw_samples": len(raw_noise),
            "raw_shannon_byte": raw_shannon,
            "raw_min_entropy_byte": raw_min_ent,
            "conditioned_seed_hex": "",
            "conditioned_fingerprint": "",
            "error": (
                f"RCT health test FAILED (max repeated byte run = {rct['max_run']} "
                f">= cutoff {rct['cutoff']}). Output halted before seeding DRBG!"
            ),
        }

    # Condition raw jitter + optional os.urandom through SHA-256.
    seed_bytes = hashlib.sha256(raw_noise + os_mix).digest()
    return {
        "health_passed": True,
        "rct": rct,
        "raw_samples": len(raw_noise),
        "raw_shannon_byte": raw_shannon,
        "raw_min_entropy_byte": raw_min_ent,
        "conditioned_seed_hex": seed_bytes.hex(),
        "conditioned_fingerprint": hashlib.sha256(seed_bytes).hexdigest()[:8],
        "error": "",
    }
