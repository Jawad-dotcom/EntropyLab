"""Unit tests for MT19937 state-recovery attack."""

import pytest

from core.attacks import clone_mt_from_outputs, run_mt_recovery_attack, temper, untemper
from core.generators import MTGen, SecureGen


def test_temper_untemper_bijection() -> None:
    """untemper(temper(x)) must recover x for arbitrary 32-bit integers."""
    for x in (0, 1, 0xFFFFFFFF, 0x80000000, 0x9D2C5680, 0xEFC60000, 0x12345678):
        assert untemper(temper(x)) == x


def test_mt19937_attack_succeeds_and_secrets_resists() -> None:
    """Attack must achieve 100% match on MTGen and ~0% on SecureGen."""
    mt_report = run_mt_recovery_attack(MTGen(seed=2026), predict_count=1000)
    assert mt_report["exact_matches"] == 1000
    assert mt_report["state_compromised"] is True

    sec_report = run_mt_recovery_attack(SecureGen(), predict_count=1000)
    assert sec_report["exact_matches"] < 5
    assert sec_report["state_compromised"] is False


def test_clone_requires_624_outputs() -> None:
    """Providing fewer or more than 624 outputs must raise ValueError."""
    with pytest.raises(ValueError):
        clone_mt_from_outputs([0] * 100)
