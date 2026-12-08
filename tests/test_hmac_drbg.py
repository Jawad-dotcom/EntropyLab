"""Unit and NIST SP 800-90A tests for HMAC_DRBG."""

from pathlib import Path

import pytest

from core.generators.hmac_drbg import (
    HMACDRBG,
    ReseedRequiredError,
    parse_cavp_hmac_drbg_rsp,
    verify_cavp_vectors,
)

CAVP_VECTOR_PATH = Path(__file__).resolve().parent / "vectors" / "HMAC_DRBG.rsp"


def test_hmac_drbg_base_interface() -> None:
    """HMACDRBG must expose the unified .bytes(), .bits(), and .randint() API."""
    drbg = HMACDRBG(entropy_input=b"\x01" * 32, nonce=b"\x02" * 16)
    assert len(drbg.bytes(48)) == 48
    bits = drbg.bits(100)
    assert len(bits) == 100 and set(bits) <= {"0", "1"}
    vals = [drbg.randint(5, 10) for _ in range(30)]
    assert all(5 <= v <= 10 for v in vals)


def test_cavp_rsp_parser_flushes_across_hash_sections(tmp_path: Path) -> None:
    """Parser must flush the final SHA-256 vector before a [SHA-384] section."""
    sample_rsp = tmp_path / "sample.rsp"
    ent = "00" * 32
    nonce = "11" * 16
    drbg = HMACDRBG(entropy_input=bytes.fromhex(ent), nonce=bytes.fromhex(nonce))
    _ = drbg.generate(32)
    expected_hex = drbg.generate(32).hex()

    sample_rsp.write_text(
        "\n".join(
            [
                "[SHA-256]",
                "[PredictionResistance = False]",
                "[ReturnedBitsLen = 256]",
                "COUNT = 0",
                f"EntropyInput = {ent}",
                f"Nonce = {nonce}",
                "PersonalizationString = ",
                "AdditionalInput = ",
                "AdditionalInput = ",
                f"ReturnedBits = {expected_hex}",
                "[SHA-384]",
                "COUNT = 0",
                f"EntropyInput = {ent}",
                f"ReturnedBits = {'aa' * 48}",
            ]
        ),
        encoding="utf-8",
    )
    parsed = parse_cavp_hmac_drbg_rsp(sample_rsp)
    assert len(parsed) == 1
    assert parsed[0]["ReturnedBits"].hex() == expected_hex
    report = verify_cavp_vectors(sample_rsp)
    assert report["passed"] == 1 and report["failed"] == 0


def test_hmac_drbg_determinism_and_domain_separation() -> None:
    """Identical inputs must match; 1-bit personalization change must diverge."""
    ent = b"\x11" * 32
    nonce = b"\x22" * 16
    d1 = HMACDRBG(entropy_input=ent, nonce=nonce, personalization_string=b"app-a")
    d2 = HMACDRBG(entropy_input=ent, nonce=nonce, personalization_string=b"app-a")
    d3 = HMACDRBG(entropy_input=ent, nonce=nonce, personalization_string=b"app-b")

    assert d1.generate(64) == d2.generate(64)
    assert d1.generate(64) != d3.generate(64)


def test_hmac_drbg_reseed_counter_and_forced_reseed() -> None:
    """Exceeding reseed_interval must raise ReseedRequiredError until reseed()."""
    drbg = HMACDRBG(
        entropy_input=b"\xaa" * 32,
        nonce=b"\xbb" * 16,
        reseed_interval=2,
    )
    assert drbg.reseed_counter == 1
    _ = drbg.generate(32)
    assert drbg.reseed_counter == 2
    _ = drbg.generate(32)
    assert drbg.reseed_counter == 3

    with pytest.raises(ReseedRequiredError):
        drbg.generate(32)

    drbg.reseed(b"\xcc" * 32, additional_input=b"manual-reseed")
    assert drbg.reseed_counter == 1
    out = drbg.generate(32)
    assert len(out) == 32 and drbg.reseed_counter == 2


def test_hmac_drbg_official_cavp_vectors_if_present() -> None:
    """Verify against official NIST CAVP HMAC_DRBG.rsp when downloaded locally."""
    if not CAVP_VECTOR_PATH.exists():
        pytest.skip(
            "Download NIST CAVP drbgtestvectors (HMAC_DRBG.rsp) to "
            f"{CAVP_VECTOR_PATH} to execute official vector verification."
        )
    report = verify_cavp_vectors(CAVP_VECTOR_PATH)
    assert report["total"] > 0
    assert report["failed"] == 0, f"CAVP mismatches: {report['failures']}"
