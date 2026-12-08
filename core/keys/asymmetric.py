"""Asymmetric key-pair generation (RSA-2048/3072 and Ed25519) via ``cryptography``.

All key pairs are generated using OpenSSL's CSPRNG through the audited
``cryptography`` library, supporting PEM, hex, and base64 exports.
"""

from __future__ import annotations

import base64
from typing import Any, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from core.keys.symmetric import assess_key_strength
from core.logger import compute_fingerprint

# NIST SP 800-57 Part 1 equivalent symmetric security strength in bits.
_RSA_EQUIVALENT_BITS: dict[int, int] = {
    2048: 112,
    3072: 128,
}


def _encryption_algorithm(passphrase: Optional[str]) -> serialization.KeySerializationEncryption:
    """Return PKCS#8 PEM encryption configuration for private keys."""
    if passphrase:
        return serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
    return serialization.NoEncryption()


def generate_rsa_keypair(
    key_size: int = 2048,
    passphrase: Optional[str] = None,
) -> dict[str, Any]:
    """Generate an RSA-2048 or RSA-3072 key pair and export PEM, hex, and base64.

    Why:
        RSA relies on large prime generation via a CSPRNG. We report both the
        modulus bit size (2048/3072) and the NIST equivalent symmetric security
        strength (112/128 bits) because asymmetric keys require larger sizes
        to resist factoring algorithms (GNFS).
    """
    if isinstance(key_size, bool) or key_size not in _RSA_EQUIVALENT_BITS:
        raise ValueError(
            f"RSA key size must be one of {tuple(_RSA_EQUIVALENT_BITS)}, got {key_size}."
        )

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
    )
    public_key = private_key.public_key()
    enc = _encryption_algorithm(passphrase)

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc,
    ).decode("ascii")
    private_der = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc,
    )

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    public_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    equivalent_bits = _RSA_EQUIVALENT_BITS[key_size]
    return {
        "algorithm": f"RSA-{key_size}",
        "key_bits": key_size,
        "equivalent_security_bits": equivalent_bits,
        "encrypted_private_pem": bool(passphrase),
        "private_pem": private_pem,
        "private_hex": private_der.hex(),
        "private_base64": base64.b64encode(private_der).decode("ascii"),
        "public_pem": public_pem,
        "public_hex": public_der.hex(),
        "public_base64": base64.b64encode(public_der).decode("ascii"),
        "fingerprint": compute_fingerprint(public_der),
        "private_fingerprint": compute_fingerprint(private_der),
        "strength": assess_key_strength(equivalent_bits),
    }


def generate_ed25519_keypair(passphrase: Optional[str] = None) -> dict[str, Any]:
    """Generate an Ed25519 signing key pair and export PEM, hex, and base64.

    Why:
        Ed25519 provides ~128-bit security with compact 32-byte keys, fast
        constant-time signing, and deterministic signatures without per-signature
        nonce failure risk.
    """
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    enc = _encryption_algorithm(passphrase)

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc,
    ).decode("ascii")
    private_der = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc,
    )
    private_raw = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    public_raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    equivalent_bits = 128
    return {
        "algorithm": "Ed25519",
        "key_bits": 256,
        "equivalent_security_bits": equivalent_bits,
        "encrypted_private_pem": bool(passphrase),
        "private_pem": private_pem,
        "private_hex": private_raw.hex(),
        "private_base64": base64.b64encode(private_der).decode("ascii"),
        "public_pem": public_pem,
        "public_hex": public_raw.hex(),
        "public_base64": base64.b64encode(public_raw).decode("ascii"),
        "fingerprint": compute_fingerprint(public_raw),
        "private_fingerprint": compute_fingerprint(private_raw),
        "strength": assess_key_strength(equivalent_bits),
    }
