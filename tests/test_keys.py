"""Unit tests for core/keys/ (symmetric, passphrase, asymmetric, HKDF)."""

import pytest

from core.keys import (
    WORDLIST,
    derive_hkdf_subkeys,
    generate_aes_key,
    generate_api_token,
    generate_diceware_passphrase,
    generate_ed25519_keypair,
    generate_hmac_key,
    generate_rsa_keypair,
)


def test_symmetric_keys_and_tokens() -> None:
    """AES keys, HMAC keys, and API tokens must meet length and format invariants."""
    for bits in (128, 192, 256):
        k = generate_aes_key(bits)
        assert len(k["key_bytes"]) == bits // 8
        assert len(k["hex"]) == (bits // 8) * 2
        assert k["strength"]["entropy_bits"] == float(bits)

    hk = generate_hmac_key(256)
    assert len(hk["key_bytes"]) == 32

    tok = generate_api_token(32, prefix="test_", fmt="urlsafe")
    assert tok["token"].startswith("test_")
    assert tok["bits"] == 256

    with pytest.raises(ValueError):
        generate_aes_key(512)


def test_diceware_wordlist_and_passphrase() -> None:
    """Built-in Diceware list must have 512 unique words (exact 9 bits/word)."""
    assert len(WORDLIST) == 512
    assert len(set(WORDLIST)) == 512
    pp = generate_diceware_passphrase(num_words=10, separator="-")
    assert len(pp["words"]) == 10
    assert pp["entropy_bits"] == 90.0


def test_asymmetric_keypairs_rsa_and_ed25519() -> None:
    """RSA-2048 and Ed25519 pairs must export PEM, hex, base64, and security bits."""
    rsa_k = generate_rsa_keypair(2048)
    assert "BEGIN PUBLIC KEY" in rsa_k["public_pem"]
    assert "BEGIN PRIVATE KEY" in rsa_k["private_pem"]
    assert rsa_k["equivalent_security_bits"] == 112

    rsa_enc = generate_rsa_keypair(2048, passphrase="strong-demo-password")
    assert "BEGIN ENCRYPTED PRIVATE KEY" in rsa_enc["private_pem"]

    ed_k = generate_ed25519_keypair()
    assert "BEGIN PUBLIC KEY" in ed_k["public_pem"]
    assert len(ed_k["public_hex"]) == 64
    assert ed_k["equivalent_security_bits"] == 128


def test_hkdf_derivation_determinism_and_separation() -> None:
    """Same inputs produce identical subkeys; distinct labels produce distinct subkeys."""
    master = b"\x0f" * 32
    salt = b"\xaa" * 16
    r1 = derive_hkdf_subkeys(master, salt=salt, labels=["enc", "mac"], num_subkeys=2)
    r2 = derive_hkdf_subkeys(master, salt=salt, labels=["enc", "mac"], num_subkeys=2)
    assert r1["subkeys"][0]["hex"] == r2["subkeys"][0]["hex"]
    assert r1["subkeys"][0]["hex"] != r1["subkeys"][1]["hex"]
