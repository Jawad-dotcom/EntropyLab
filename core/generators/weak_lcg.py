"""Historically flawed Linear Congruential Generator (IBM RANDU) for visualization.

WARNING:
    RANDU (X_{n+1} = 65539 * X_n mod 2^31) is catastrophically weak and serves
    solely to demonstrate hyperplane lattice structure in 3D scatter plots.
"""

from __future__ import annotations

from typing import Any

from core.generators.base import (
    MAX_BITS,
    MAX_BYTES,
    BaseGenerator,
    validate_count,
    validate_range,
)

RANDU_MULTIPLIER: int = 65539
RANDU_MODULUS: int = 1 << 31  # 2^31 = 2,147,483,648


class RANDUGen(BaseGenerator):
    """IBM RANDU LCG generator exposing both ``BaseGenerator`` and 3D lattice helpers."""

    name: str = "IBM RANDU (Weak LCG)"
    is_cryptographic: bool = False

    def __init__(self, seed: int = 1) -> None:
        """Initialize RANDU with an odd positive seed mod 2^31."""
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise TypeError("RANDU seed must be an integer.")
        normalized = seed % RANDU_MODULUS
        if normalized == 0:
            normalized = 1
        # Traditional RANDU requires an odd seed to achieve full 2^29 period.
        if normalized % 2 == 0:
            normalized += 1
        self.seed_value: int = normalized
        self._state: int = normalized

    def next_raw(self) -> int:
        """Advance state via ``(65539 * state) mod 2^31`` and return the 31-bit integer."""
        self._state = (RANDU_MULTIPLIER * self._state) % RANDU_MODULUS
        return self._state

    def next_float(self) -> float:
        """Return the next normalized float in ``[0.0, 1.0)``."""
        return self.next_raw() / float(RANDU_MODULUS)

    def bytes(self, n: int) -> bytes:
        """Generate ``n`` bytes using high bits of RANDU outputs."""
        count = validate_count(n, "Byte count", MAX_BYTES)
        # Take bits 23..16 (higher bits of LCG have slightly longer periods than LSBs).
        return bytes((self.next_raw() >> 16) & 0xFF for _ in range(count))

    def bits(self, n: int) -> str:
        """Generate an ``n``-bit string from RANDU bytes."""
        count = validate_count(n, "Bit count", MAX_BITS)
        raw = self.bytes((count + 7) // 8)
        return "".join(f"{b:08b}" for b in raw)[:count]

    def randint(self, a: int, b: int) -> int:
        """Generate an integer in ``[a, b]`` using RANDU."""
        low, high = validate_range(a, b)
        span = high - low + 1
        return low + int(self.next_float() * span) % span


def sample_3d_triples(
    gen: BaseGenerator,
    num_points: int = 1500,
) -> dict[str, list[float] | float]:
    """Generate ``num_points`` consecutive 3D coordinates ``(x, y, z)`` in ``[0, 1)^3``.

    Why:
        For RANDU, consecutive triples satisfy ``X_{n+2} - 6 X_{n+1} + 9 X_n = 0 (mod 2^31)``,
        forcing every point onto just 15 parallel 2D planes in 3D space.
    """
    count = validate_count(num_points, "Point count", 20_000)
    xs: list[float] = []
    ys: list[float] = []
    zs: list[float] = []

    if isinstance(gen, RANDUGen):
        for _ in range(count):
            xs.append(gen.next_float())
            ys.append(gen.next_float())
            zs.append(gen.next_float())
    else:
        raw = gen.bytes(count * 12)
        denom = float(1 << 32)
        for i in range(count):
            base = i * 12
            xs.append(int.from_bytes(raw[base : base + 4], "big") / denom)
            ys.append(int.from_bytes(raw[base + 4 : base + 8], "big") / denom)
            zs.append(int.from_bytes(raw[base + 8 : base + 12], "big") / denom)

    return {"x": xs, "y": ys, "z": zs}


def check_randu_plane_invariant(x0: int, x1: int, x2: int) -> int:
    """Evaluate ``(x2 - 6*x1 + 9*x0) mod 2^31`` (always 0 for true RANDU triples)."""
    return (x2 - 6 * x1 + 9 * x0) % RANDU_MODULUS
