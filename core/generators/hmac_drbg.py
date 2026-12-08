"""Educational NIST SP 800-90A Rev. 1 HMAC_DRBG (HMAC-SHA256) implementation.

Implements:
    - Instantiate (Section 10.1.2.3)
    - Reseed (Section 10.1.2.4)
    - Generate (Section 10.1.2.5)
    - Internal Update (Section 10.1.2.2)
    - Reseed counter tracking and forced reseed at ``reseed_interval``
    - Official NIST CAVP ``HMAC_DRBG.rsp`` parser & verifier

Disclaimer:
    This implementation is strictly educational to demonstrate NIST SP 800-90A
    mechanics. Production systems should use audited OS CSPRNGs (``secrets``)
    or validated cryptographic libraries.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
from typing import Any, Optional

from core.generators.base import (
    MAX_BITS,
    MAX_BYTES,
    BaseGenerator,
    validate_count,
    validate_range,
)

OUTLEN_BYTES: int = 32  # SHA-256 digest size = 256 bits
MAX_BYTES_PER_REQUEST: int = 65_536  # SP 800-90A Table 2 limit: 2^19 bits
DEFAULT_RESEED_INTERVAL: int = 10_000


class ReseedRequiredError(RuntimeError):
    """Raised when ``HMACDRBG`` reaches its ``reseed_interval`` without reseeding."""


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Compute HMAC-SHA256 digest of ``data`` under ``key``."""
    return hmac.new(key, data, hashlib.sha256).digest()


class HMACDRBG(BaseGenerator):
    """NIST SP 800-90A HMAC_DRBG using HMAC-SHA256."""

    name: str = "HMAC_DRBG (SHA-256 / SP 800-90A)"
    is_cryptographic: bool = True

    def __init__(
        self,
        entropy_input: Optional[bytes] = None,
        nonce: bytes = b"",
        personalization_string: bytes = b"",
        reseed_interval: int = DEFAULT_RESEED_INTERVAL,
        auto_reseed: bool = False,
    ) -> None:
        """Instantiate HMAC_DRBG with entropy, optional nonce, and personalization.

        Why:
            Follows SP 800-90A Section 10.1.2.3. If ``entropy_input`` is
            omitted, 32 bytes (256 bits) of entropy and a 16-byte nonce are
            drawn from ``os.urandom``.
        """
        if isinstance(reseed_interval, bool) or not isinstance(reseed_interval, int):
            raise TypeError("reseed_interval must be an integer.")
        if reseed_interval < 1:
            raise ValueError("reseed_interval must be >= 1.")

        if entropy_input is None:
            entropy_input = os.urandom(32)
            if not nonce:
                nonce = os.urandom(16)
        elif not isinstance(entropy_input, (bytes, bytearray)):
            raise TypeError("entropy_input must be bytes.")
        elif len(entropy_input) < 14:
            raise ValueError(
                "entropy_input must be at least 14 bytes (112-bit SP 800-90A minimum)."
            )

        self.reseed_interval: int = reseed_interval
        self.auto_reseed: bool = auto_reseed
        self._k: bytes = b"\x00" * OUTLEN_BYTES
        self._v: bytes = b"\x01" * OUTLEN_BYTES
        self.reseed_counter: int = 0
        self.total_bytes_generated: int = 0

        self.instantiate(
            bytes(entropy_input),
            bytes(nonce),
            bytes(personalization_string),
        )

    def _update(self, provided_data: Optional[bytes] = None) -> None:
        """Execute NIST SP 800-90A Section 10.1.2.2 ``HMAC_DRBG_Update``.

        Why:
            Mixes any ``provided_data`` into ``K`` and ``V`` using two HMAC
            steps (or four steps when ``provided_data`` is non-empty) so
            previous states cannot be inverted from new states (backtracking
            resistance).
        """
        data = b"" if provided_data is None else provided_data
        self._k = _hmac_sha256(self._k, self._v + b"\x00" + data)
        self._v = _hmac_sha256(self._k, self._v)

        if not data:
            return

        self._k = _hmac_sha256(self._k, self._v + b"\x01" + data)
        self._v = _hmac_sha256(self._k, self._v)

    def instantiate(
        self,
        entropy_input: bytes,
        nonce: bytes = b"",
        personalization_string: bytes = b"",
    ) -> None:
        """Initialize ``K``, ``V``, and ``reseed_counter`` per SP 800-90A 10.1.2.3."""
        seed_material = entropy_input + nonce + personalization_string
        self._k = b"\x00" * OUTLEN_BYTES
        self._v = b"\x01" * OUTLEN_BYTES
        self._update(seed_material)
        self.reseed_counter = 1

    def reseed(self, entropy_input: bytes, additional_input: bytes = b"") -> None:
        """Mix fresh entropy into internal state and reset ``reseed_counter`` to 1.

        Why:
            Restores security if earlier state was compromised (prediction
            resistance) and clears forced-reseed lockouts after ``reseed_interval``.
        """
        if not isinstance(entropy_input, (bytes, bytearray)) or len(entropy_input) < 16:
            raise ValueError("Reseed entropy_input must be at least 16 bytes.")
        seed_material = bytes(entropy_input) + bytes(additional_input)
        self._update(seed_material)
        self.reseed_counter = 1

    def generate(self, num_bytes: int, additional_input: bytes = b"") -> bytes:
        """Generate up to 65,536 bytes per SP 800-90A Section 10.1.2.5.

        Raises:
            ReseedRequiredError: If ``reseed_counter > reseed_interval`` and
                ``auto_reseed`` is False.
        """
        count = validate_count(num_bytes, "Byte count", MAX_BYTES_PER_REQUEST)

        if self.reseed_counter > self.reseed_interval:
            if self.auto_reseed:
                self.reseed(os.urandom(32))
            else:
                raise ReseedRequiredError(
                    f"Reseed required: reseed_counter ({self.reseed_counter}) exceeded "
                    f"reseed_interval ({self.reseed_interval})."
                )

        if additional_input:
            self._update(additional_input)

        output = bytearray()
        while len(output) < count:
            self._v = _hmac_sha256(self._k, self._v)
            output.extend(self._v)

        # Final update ensures backtracking resistance even if state leaks next.
        self._update(additional_input if additional_input else None)
        self.reseed_counter += 1
        self.total_bytes_generated += count
        return bytes(output[:count])

    def state_snapshot(self) -> dict[str, Any]:
        """Return non-secret operational metadata (counter & state hashes only).

        Why:
            Lets the UI inspect reseed state without leaking secret ``K`` or ``V``.
        """
        return {
            "reseed_counter": self.reseed_counter,
            "reseed_interval": self.reseed_interval,
            "reseed_required": self.reseed_counter > self.reseed_interval,
            "total_bytes_generated": self.total_bytes_generated,
            "k_sha256_prefix": hashlib.sha256(self._k).hexdigest()[:8],
            "v_sha256_prefix": hashlib.sha256(self._v).hexdigest()[:8],
        }

    # --- BaseGenerator polymorphic interface ---

    def bytes(self, n: int) -> bytes:
        """Generate ``n`` bytes, splitting across SP 800-90A 64 KiB request limits."""
        count = validate_count(n, "Byte count", MAX_BYTES)
        chunks = bytearray()
        remaining = count
        while remaining > 0:
            take = min(remaining, MAX_BYTES_PER_REQUEST)
            chunks.extend(self.generate(take))
            remaining -= take
        return bytes(chunks)

    def bits(self, n: int) -> str:
        """Generate an ``n``-bit string of '0' and '1' from HMAC_DRBG."""
        count = validate_count(n, "Bit count", MAX_BITS)
        n_bytes = (count + 7) // 8
        raw = self.bytes(n_bytes)
        bitstr = "".join(f"{b:08b}" for b in raw)
        return bitstr[:count]

    def randint(self, a: int, b: int) -> int:
        """Generate an unbiased integer in ``[a, b]`` via rejection sampling."""
        low, high = validate_range(a, b)
        span = high - low + 1
        if span == 1:
            return low
        bit_len = span.bit_length()
        byte_len = (bit_len + 7) // 8
        mask = (1 << bit_len) - 1
        while True:
            candidate = int.from_bytes(self.bytes(byte_len), "big") & mask
            if candidate < span:
                return low + candidate


def parse_cavp_hmac_drbg_rsp(rsp_path: Path) -> list[dict[str, Any]]:
    """Parse official NIST CAVP ``HMAC_DRBG.rsp`` test vectors for SHA-256.

    Supports NIST CAVP files from ``drbgvectors_no_reseed.zip``,
    ``drbgvectors_pr_false.zip``, and ``drbgvectors_pr_true.zip``.
    """
    path = Path(rsp_path)
    if not path.exists():
        raise FileNotFoundError(f"CAVP vector file not found: {path}")

    vectors: list[dict[str, Any]] = []
    current_algo: Optional[str] = None
    pr_enabled = False
    returned_bits_len = 0
    current: Optional[dict[str, Any]] = None

    def _flush_current() -> None:
        if current is not None and "ReturnedBits" in current:
            current["algorithm"] = current_algo
            current["prediction_resistance"] = pr_enabled
            current["returned_bits_len"] = returned_bits_len
            vectors.append(current)

    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        if line.startswith("[") and line.endswith("]"):
            header = line[1:-1].strip()
            if "=" in header:
                key, val = [part.strip() for part in header.split("=", 1)]
                if key == "PredictionResistance":
                    pr_enabled = val.lower() == "true"
                elif key == "ReturnedBitsLen":
                    returned_bits_len = int(val)
            else:
                _flush_current()
                current = None
                current_algo = header
            continue

        if "=" not in line:
            continue

        key, val = [part.strip() for part in line.split("=", 1)]
        if key == "COUNT":
            _flush_current()
            current = {
                "count": int(val),
                "AdditionalInput": [],
                "EntropyInputPR": [],
            }
            continue

        if current is None or current_algo != "SHA-256":
            continue

        if key == "AdditionalInput":
            current["AdditionalInput"].append(bytes.fromhex(val) if val else b"")
        elif key == "EntropyInputPR":
            current["EntropyInputPR"].append(bytes.fromhex(val) if val else b"")
        elif key in (
            "EntropyInput",
            "Nonce",
            "PersonalizationString",
            "EntropyInputReseed",
            "AdditionalInputReseed",
            "ReturnedBits",
        ):
            current[key] = bytes.fromhex(val) if val else b""

    _flush_current()
    return [v for v in vectors if v.get("algorithm") == "SHA-256"]


def verify_cavp_vectors(rsp_path: Path) -> dict[str, Any]:
    """Run all SHA-256 test vectors in ``rsp_path`` against :class:`HMACDRBG`."""
    vectors = parse_cavp_hmac_drbg_rsp(rsp_path)
    passed = 0
    failures: list[dict[str, Any]] = []

    for vec in vectors:
        n_bytes = len(vec["ReturnedBits"])
        drbg = HMACDRBG(
            entropy_input=vec["EntropyInput"],
            nonce=vec.get("Nonce", b""),
            personalization_string=vec.get("PersonalizationString", b""),
        )
        add_inputs: list[bytes] = vec.get("AdditionalInput", [b"", b""])

        if vec["prediction_resistance"]:
            for entropy_pr, add_in in zip(vec["EntropyInputPR"], add_inputs):
                drbg.reseed(entropy_pr, add_in)
                out = drbg.generate(n_bytes)
        else:
            if "EntropyInputReseed" in vec:
                drbg.reseed(
                    vec["EntropyInputReseed"],
                    vec.get("AdditionalInputReseed", b""),
                )
            drbg.generate(n_bytes, add_inputs[0] if len(add_inputs) > 0 else b"")
            out = drbg.generate(n_bytes, add_inputs[1] if len(add_inputs) > 1 else b"")

        if out == vec["ReturnedBits"]:
            passed += 1
        else:
            failures.append(
                {
                    "count": vec["count"],
                    "expected": vec["ReturnedBits"].hex()[:32],
                    "actual": out.hex()[:32],
                }
            )

    return {
        "total": len(vectors),
        "passed": passed,
        "failed": len(failures),
        "failures": failures[:10],
    }
