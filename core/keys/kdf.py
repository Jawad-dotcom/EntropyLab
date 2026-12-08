"""HKDF-SHA256 key derivation (RFC 5869) using ``cryptography``.

Derives domain-separated sub-keys (e.g., encryption key, authentication key)
from a single master key using explicit salt and context ``info`` labels.
"""

from __future__ import annotations

import base64
from typing import Any, Optional, Sequence

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from core.generators.secure import SecureGen
from core.keys.symmetric import assess_key_strength
from core.logger import compute_fingerprint


def derive_hkdf_subkeys(
    master_key: bytes,
    salt: Optional[bytes] = None,
    info_prefix: str = "entropylab",
    labels: Optional[Sequence[str]] = None,
    num_subkeys: int = 2,
    subkey_bytes: int = 32,
) -> dict[str, Any]:
    """Derive ``num_subkeys`` independent sub-keys from ``master_key`` via HKDF-SHA256.

    Why:
        Cryptographic hygiene forbids reusing one key for both encryption and
        MAC/signing. HKDF uses Extract-then-Expand with domain-separated ``info``
        tags so compromising one context label never leaks sibling sub-keys.
    """
    if not isinstance(master_key, (bytes, bytearray)) or len(master_key) == 0:
        raise ValueError("Master key must be a non-empty byte sequence.")
    if isinstance(num_subkeys, bool) or not isinstance(num_subkeys, int):
        raise TypeError("num_subkeys must be an integer.")
    if num_subkeys < 1 or num_subkeys > 16:
        raise ValueError("num_subkeys must be between 1 and 16.")
    if isinstance(subkey_bytes, bool) or not isinstance(subkey_bytes, int):
        raise TypeError("subkey_bytes must be an integer.")
    if subkey_bytes < 16 or subkey_bytes > 64:
        raise ValueError("subkey_bytes must be between 16 and 64 bytes.")

    effective_salt = SecureGen().bytes(16) if salt is None else bytes(salt)
    clean_prefix = info_prefix.strip() or "entropylab"

    if labels is not None:
        if len(labels) != num_subkeys:
            raise ValueError("Number of labels must match num_subkeys.")
        resolved_labels = [lbl.strip() or f"subkey-{i+1}" for i, lbl in enumerate(labels)]
    else:
        resolved_labels = [f"subkey-{i+1}" for i in range(num_subkeys)]

    derived: list[dict[str, Any]] = []
    for label in resolved_labels:
        context_str = f"{clean_prefix}:{label}"
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=subkey_bytes,
            salt=effective_salt if effective_salt else None,
            info=context_str.encode("utf-8"),
        )
        okm = hkdf.derive(bytes(master_key))
        bits = subkey_bytes * 8
        derived.append(
            {
                "label": label,
                "info": context_str,
                "key_bytes": okm,
                "bits": bits,
                "hex": okm.hex(),
                "base64": base64.b64encode(okm).decode("ascii"),
                "fingerprint": compute_fingerprint(okm),
                "strength": assess_key_strength(bits),
            }
        )

    warning = (
        "Master key is shorter than 16 bytes (128 bits); use a stronger IKM in production."
        if len(master_key) < 16
        else ""
    )

    return {
        "algorithm": "HKDF-SHA256",
        "master_bits": len(master_key) * 8,
        "master_fingerprint": compute_fingerprint(bytes(master_key)),
        "salt_hex": effective_salt.hex(),
        "salt_base64": base64.b64encode(effective_salt).decode("ascii"),
        "subkeys": derived,
        "warning": warning,
    }
