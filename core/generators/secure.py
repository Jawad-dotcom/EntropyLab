"""Cryptographically secure random number generator wrapping Python's ``secrets``.

On modern operating systems, ``secrets`` delegates to the OS kernel CSPRNG
(``BCryptGenRandom`` on Windows, ``getrandom()`` / ``/dev/urandom`` on Linux).
"""

from __future__ import annotations

import secrets

from core.generators.base import (
    MAX_BITS,
    MAX_BYTES,
    BaseGenerator,
    validate_count,
    validate_range,
)


class SecureGen(BaseGenerator):
    """OS-backed CSPRNG wrapper with the same interface as ``MTGen``."""

    name: str = "OS CSPRNG (Python secrets)"
    is_cryptographic: bool = True

    def bytes(self, n: int) -> bytes:
        """Return ``n`` cryptographically secure random bytes."""
        count = validate_count(n, "Byte count", MAX_BYTES)
        return secrets.token_bytes(count)

    def bits(self, n: int) -> str:
        """Return an ``n``-bit string of '0' and '1' from the OS CSPRNG."""
        count = validate_count(n, "Bit count", MAX_BITS)
        value = secrets.randbits(count)
        return format(value, f"0{count}b")

    def randint(self, a: int, b: int) -> int:
        """Return a uniformly distributed integer ``k`` in ``[a, b]`` (inclusive).

        Why:
            ``secrets`` exposes ``randbelow(n)`` (half-open ``[0, n)``) rather
            than ``randint(a, b)``. Using ``a + secrets.randbelow(b - a + 1)``
            relies on internal rejection sampling so there is zero modulo bias.
        """
        low, high = validate_range(a, b)
        span = high - low + 1
        return low + secrets.randbelow(span)

    def uint32(self) -> int:
        """Return a 32-bit unsigned integer from the OS CSPRNG.

        Why:
            Allows the Attack Lab to run the exact same state-recovery attempt
            against ``SecureGen`` and verify that prediction remains at chance.
        """
        return secrets.randbits(32)
