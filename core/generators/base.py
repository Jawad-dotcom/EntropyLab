"""Shared generator interface and input validation for EntropyLab RNGs."""

from __future__ import annotations

from abc import ABC, abstractmethod

MAX_BYTES: int = 10_000_000
MAX_BITS: int = 80_000_000


def validate_count(n: int, label: str, max_value: int) -> int:
    """Validate that ``n`` is a positive integer within ``[1, max_value]``.

    Why:
        Prevents crashes, negative/zero-length edge cases, and memory exhaustion
        from oversized requests on Streamlit Community Cloud.
    """
    if isinstance(n, bool) or not isinstance(n, int):
        raise TypeError(f"{label} must be an integer, got {type(n).__name__}.")
    if n < 1:
        raise ValueError(f"{label} must be at least 1, got {n}.")
    if n > max_value:
        raise ValueError(f"{label} cannot exceed {max_value:,}, got {n:,}.")
    return n


def validate_range(a: int, b: int) -> tuple[int, int]:
    """Validate inclusive integer bounds ``[a, b]`` ensuring ``a <= b``.

    Why:
        Provides clear, uniform error messages before calling underlying RNGs.
    """
    if isinstance(a, bool) or not isinstance(a, int):
        raise TypeError(f"Minimum bound 'a' must be an integer, got {type(a).__name__}.")
    if isinstance(b, bool) or not isinstance(b, int):
        raise TypeError(f"Maximum bound 'b' must be an integer, got {type(b).__name__}.")
    if a > b:
        raise ValueError(f"Invalid range: minimum ({a}) cannot exceed maximum ({b}).")
    return a, b


class BaseGenerator(ABC):
    """Abstract base class defining the common interface for all EntropyLab generators.

    Why:
        Giving non-cryptographic (MTGen) and cryptographic (SecureGen, HMAC_DRBG)
        generators an identical interface lets the UI, statistics, and attack
        modules swap and compare them cleanly.
    """

    name: str
    is_cryptographic: bool

    @abstractmethod
    def bytes(self, n: int) -> bytes:
        """Generate ``n`` random bytes."""

    @abstractmethod
    def bits(self, n: int) -> str:
        """Generate a bitstring of ``n`` characters ('0' and '1')."""

    @abstractmethod
    def randint(self, a: int, b: int) -> int:
        """Generate a random integer ``k`` satisfying ``a <= k <= b``."""
