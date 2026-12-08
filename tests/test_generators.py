"""Unit tests for MTGen and SecureGen generators."""

import pytest

from core.generators import MTGen, SecureGen


def test_mtgen_seed_reproducibility() -> None:
    """Same seed must yield identical bytes, bits, and randint sequences."""
    g1 = MTGen(seed=99)
    g2 = MTGen(seed=99)
    assert g1.bytes(32) == g2.bytes(32)
    assert g1.bits(128) == g2.bits(128)
    assert [g1.randint(1, 100) for _ in range(20)] == [
        g2.randint(1, 100) for _ in range(20)
    ]


def test_secure_gen_interface_and_uniqueness() -> None:
    """SecureGen must satisfy the shared interface with distinct outputs."""
    sg = SecureGen()
    assert sg.bytes(32) != sg.bytes(32)
    bits = sg.bits(256)
    assert len(bits) == 256 and set(bits) <= {"0", "1"}
    draws = [sg.randint(-5, 5) for _ in range(100)]
    assert all(-5 <= d <= 5 for d in draws)


@pytest.mark.parametrize(
    "fn",
    [
        lambda: SecureGen().bytes(0),
        lambda: SecureGen().bytes(-4),
        lambda: SecureGen().bits(True),
        lambda: SecureGen().randint(20, 10),
        lambda: MTGen(seed=True),
        lambda: MTGen(seed=[1, 2, 3]),  # type: ignore[arg-type]
    ],
)
def test_generator_invalid_inputs_raise(fn) -> None:
    """Invalid counts, reversed bounds, booleans, and bad seeds must raise."""
    with pytest.raises((ValueError, TypeError)):
        fn()
