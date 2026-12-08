"""Unit tests for core/logger.py."""

from pathlib import Path

import pytest

from core.logger import ActivityLogger, compute_fingerprint


def test_fingerprint_length_and_determinism() -> None:
    """SHA-256 fingerprint must be deterministic and 8 lowercase hex chars."""
    fp1 = compute_fingerprint(b"abc123")
    fp2 = compute_fingerprint("abc123")
    assert fp1 == fp2
    assert len(fp1) == 8
    int(fp1, 16)  # valid hex


def test_log_key_event_never_writes_raw_secret(tmp_path: Path) -> None:
    """Logging a key must only write sha256:<8hex> and never the raw secret."""
    log_file = tmp_path / "activity.log"
    logger = ActivityLogger(log_file)
    secret = b"MY_SUPER_SECRET_256_BIT_KEY_DATA"
    line = logger.log_key_event("KEYGEN", "AES-256", "256 bits", secret)

    content = logger.read_raw_text()
    assert "MY_SUPER_SECRET" not in content
    assert f"sha256:{compute_fingerprint(secret)}" in line
    entries = logger.read_entries()
    assert len(entries) == 1
    assert entries[0]["operation"] == "KEYGEN"


def test_log_event_blocks_pem_headers_and_sanitizes_pipes(tmp_path: Path) -> None:
    """PEM private key markers must be rejected and pipes/newlines sanitized."""
    logger = ActivityLogger(tmp_path / "activity.log")
    with pytest.raises(ValueError):
        logger.log_event("KEYGEN", "RSA-2048", "2048", "-----BEGIN PRIVATE KEY-----")

    line = logger.log_event("GEN|TEST", "MT\nGen", "32", "OK|pass")
    assert line.count("|") == 4
    assert "\n" not in line.strip()
