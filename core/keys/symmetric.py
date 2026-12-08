"""Symmetric key, API token, and key-strength evaluation utilities.

All secret material is generated exclusively via ``SecureGen`` / ``secrets``
(OS CSPRNG), never Python's ``random`` module.
"""

from __future__ import annotations

import base64
import secrets
from typing import Any

from core.generators.secure import SecureGen
from core.logger import compute_fingerprint

_AES_SIZES: tuple[int, ...] = (128, 192, 256)
_TOKEN_FORMATS: tuple[str, ...] = ("urlsafe", "hex", "base64")


def assess_key_strength(entropy_bits: float) -> dict[str, Any]:
    """Classify key or passphrase strength from its effective entropy in bits.

    Why:
        Gives users an intuitive strength meter tied to standard cryptographic
        security margins (80-bit legacy, 112-bit 2TDEA/RSA-2048, 128-bit AES,
        256-bit post-quantum symmetric margin).
    """
    bits = max(0.0, float(entropy_bits))
    score_pct = min(100, int(round((bits / 256.0) * 100)))

    if bits < 80:
        rating = "Weak (< 80 bits)"
        color = "red"
    elif bits < 112:
        rating = "Moderate (80-111 bits)"
        color = "orange"
    elif bits < 128:
        rating = "Strong (112-127 bits)"
        color = "yellow"
    elif bits < 256:
        rating = "Cryptographic Grade (128-255 bits)"
        color = "green"
    else:
        rating = "Maximum Margin (256+ bits)"
        color = "green"

    return {
        "entropy_bits": round(bits, 2),
        "score_pct": score_pct,
        "rating": rating,
        "color": color,
    }


def _format_secret_bytes(raw: bytes, algorithm: str) -> dict[str, Any]:
    """Package raw secret key bytes into hex, base64, fingerprint, and strength."""
    bits = len(raw) * 8
    return {
        "algorithm": algorithm,
        "key_bytes": raw,
        "bits": bits,
        "bytes_len": len(raw),
        "hex": raw.hex(),
        "base64": base64.b64encode(raw).decode("ascii"),
        "fingerprint": compute_fingerprint(raw),
        "strength": assess_key_strength(bits),
    }


def generate_aes_key(bits: int = 256) -> dict[str, Any]:
    """Generate a cryptographically random AES key of 128, 192, or 256 bits.

    Why:
        AES keys require uniform, unpredictable bytes from an OS CSPRNG;
        any bias or predictable seed breaks confidentiality.
    """
    if isinstance(bits, bool) or bits not in _AES_SIZES:
        raise ValueError(f"AES key size must be one of {_AES_SIZES}, got {bits}.")
    raw = SecureGen().bytes(bits // 8)
    return _format_secret_bytes(raw, algorithm=f"AES-{bits}")


def generate_hmac_key(bits: int = 256) -> dict[str, Any]:
    """Generate a cryptographically random HMAC secret key (128 to 4096 bits).

    Why:
        NIST SP 800-107 recommends an HMAC key length at least equal to the
        hash output length (e.g., 256 bits for HMAC-SHA256) for full security.
    """
    if isinstance(bits, bool) or not isinstance(bits, int):
        raise TypeError(f"HMAC key bits must be an integer, got {type(bits).__name__}.")
    if bits < 128 or bits > 4096 or bits % 8 != 0:
        raise ValueError(
            "HMAC key size must be a multiple of 8 between 128 and 4096 bits."
        )
    raw = SecureGen().bytes(bits // 8)
    return _format_secret_bytes(raw, algorithm=f"HMAC-{bits}")


def generate_api_token(
    n_bytes: int = 32,
    prefix: str = "el_",
    fmt: str = "urlsafe",
) -> dict[str, Any]:
    """Generate a high-entropy bearer/API token using ``secrets``.

    Why:
        API tokens act as bearer credentials and must resist online and offline
        brute-force guessing (>= 128-256 bits of CSPRNG entropy).
    """
    if isinstance(n_bytes, bool) or not isinstance(n_bytes, int):
        raise TypeError(f"n_bytes must be an integer, got {type(n_bytes).__name__}.")
    if n_bytes < 16 or n_bytes > 128:
        raise ValueError("API token size must be between 16 and 128 bytes.")
    if fmt not in _TOKEN_FORMATS:
        raise ValueError(f"Token format must be one of {_TOKEN_FORMATS}, got {fmt!r}.")

    clean_prefix = prefix.strip()
    if any(ch.isspace() for ch in clean_prefix):
        raise ValueError("Token prefix cannot contain whitespace.")

    if fmt == "urlsafe":
        body = secrets.token_urlsafe(n_bytes)
    elif fmt == "hex":
        body = secrets.token_hex(n_bytes)
    else:
        body = base64.b64encode(secrets.token_bytes(n_bytes)).decode("ascii")

    token = f"{clean_prefix}{body}"
    bits = n_bytes * 8
    return {
        "algorithm": f"API-Token ({fmt})",
        "token": token,
        "bits": bits,
        "bytes_len": n_bytes,
        "format": fmt,
        "fingerprint": compute_fingerprint(token),
        "strength": assess_key_strength(bits),
    }
