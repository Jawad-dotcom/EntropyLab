"""Sanitized activity logging for EntropyLab cryptographic operations.

Writes pipe-delimited audit entries to ``logs/activity.log`` using the format:
``timestamp | operation | algorithm | length | result``

Security guarantee:
    Raw keys, private keys, seeds, and passphrases must NEVER be written to
    logs. Call :func:`log_key_event` for sensitive material so only the first
    8 hexadecimal characters of its SHA-256 fingerprint are recorded.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import logging
from pathlib import Path
import threading
from typing import Optional, Union

DEFAULT_LOG_PATH: Path = (
    Path(__file__).resolve().parent.parent / "logs" / "activity.log"
)

_SENSITIVE_MARKERS: tuple[str, ...] = (
    "-----BEGIN",
    "PRIVATE KEY",
    "OPENSSH",
)


def compute_fingerprint(material: Union[bytes, str]) -> str:
    """Return the first 8 hex characters of the SHA-256 digest of ``material``.

    Why:
        Allows users and auditors to identify and correlate generated keys
        without ever storing the secret key material itself in the log.
    """
    raw = material.encode("utf-8") if isinstance(material, str) else material
    if not raw:
        raise ValueError("Cannot compute fingerprint of empty material.")
    return hashlib.sha256(raw).hexdigest()[:8]


def _sanitize_field(value: Union[str, int]) -> str:
    """Normalize a log field to a single line without pipe delimiters.

    Why:
        Prevents log-injection attacks where newlines or ``|`` characters in
        user inputs could forge extra log entries or corrupt column parsing.
    """
    text = str(value).replace("\r", " ").replace("\n", " ").replace("|", "/")
    cleaned = text.strip()
    return cleaned if cleaned else "-"


def _guard_against_sensitive_text(text: str) -> None:
    """Reject strings that appear to contain raw PEM or private key headers.

    Why:
        Defense-in-depth check ensuring accidental callers of :func:`log_event`
        cannot dump raw private keys into ``activity.log``.
    """
    upper = text.upper()
    for marker in _SENSITIVE_MARKERS:
        if marker in upper:
            raise ValueError(
                "Sensitive key material must never be logged directly; "
                "use log_key_event() to log a SHA-256 fingerprint instead."
            )


class ActivityLogger:
    """Thread-safe audit logger for EntropyLab operations."""

    def __init__(self, log_path: Optional[Path] = None) -> None:
        """Initialize the logger targeting ``log_path`` (defaults to ``logs/activity.log``)."""
        self.log_path: Path = Path(log_path) if log_path is not None else DEFAULT_LOG_PATH
        self._lock = threading.Lock()
        # Use a unique internal logger name per resolved path so multiple test
        # instances with temporary paths do not interfere with each other.
        self._logger_name = f"entropylab.activity.{self.log_path.resolve()}"
        self._logger = self._configure_logger()

    def _configure_logger(self) -> logging.Logger:
        """Create or reuse a file-backed standard library logger without duplicate handlers."""
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        logger = logging.getLogger(self._logger_name)
        logger.setLevel(logging.INFO)
        logger.propagate = False

        target = str(self.log_path.resolve())
        has_handler = any(
            isinstance(h, logging.FileHandler) and h.baseFilename == target
            for h in logger.handlers
        )
        if not has_handler:
            handler = logging.FileHandler(target, mode="a", encoding="utf-8")
            handler.setFormatter(logging.Formatter("%(message)s"))
            logger.addHandler(handler)
        return logger

    def log_event(
        self,
        operation: str,
        algorithm: str,
        length: Union[int, str],
        result: str,
    ) -> str:
        """Record a non-sensitive operation entry and return the formatted log line.

        Format:
            ``timestamp | operation | algorithm | length | result``
        """
        _guard_against_sensitive_text(operation)
        _guard_against_sensitive_text(algorithm)
        _guard_against_sensitive_text(result)

        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        line = " | ".join(
            [
                timestamp,
                _sanitize_field(operation),
                _sanitize_field(algorithm),
                _sanitize_field(length),
                _sanitize_field(result),
            ]
        )
        with self._lock:
            self._configure_logger()
            self._logger.info(line)
            for handler in self._logger.handlers:
                handler.flush()
        return line

    def log_key_event(
        self,
        operation: str,
        algorithm: str,
        length: Union[int, str],
        key_material: Union[bytes, str],
    ) -> str:
        """Hash ``key_material`` and log only its 8-char SHA-256 fingerprint.

        Why:
            Satisfies the requirement to audit key operations while guaranteeing
            that raw keys, private keys, seeds, and passphrases never touch disk.
        """
        fingerprint = compute_fingerprint(key_material)
        return self.log_event(
            operation=operation,
            algorithm=algorithm,
            length=length,
            result=f"sha256:{fingerprint}",
        )

    def read_entries(self, newest_first: bool = False) -> list[dict[str, str]]:
        """Parse recorded log lines into structured dictionaries for GUI display."""
        if not self.log_path.exists():
            return []

        entries: list[dict[str, str]] = []
        with self._lock:
            lines = self.log_path.read_text(encoding="utf-8").splitlines()

        for line in lines:
            if not line.strip():
                continue
            parts = [part.strip() for part in line.split("|")]
            if len(parts) != 5:
                continue
            entries.append(
                {
                    "timestamp": parts[0],
                    "operation": parts[1],
                    "algorithm": parts[2],
                    "length": parts[3],
                    "result": parts[4],
                }
            )

        if newest_first:
            entries.reverse()
        return entries

    def read_raw_text(self) -> str:
        """Return the raw log file contents as a UTF-8 string for downloading."""
        if not self.log_path.exists():
            return ""
        with self._lock:
            return self.log_path.read_text(encoding="utf-8")

    def clear(self) -> None:
        """Truncate the activity log file while keeping file handlers valid."""
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            self.log_path.write_text("", encoding="utf-8")

    def close(self) -> None:
        """Flush, close, and detach file handlers (required on Windows before deleting)."""
        with self._lock:
            for handler in list(self._logger.handlers):
                handler.flush()
                handler.close()
                self._logger.removeHandler(handler)

    def __enter__(self) -> "ActivityLogger":
        """Enter context manager."""
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        """Close file handlers cleanly on exit."""
        self.close()


_default_logger = ActivityLogger()


def log_event(
    operation: str,
    algorithm: str,
    length: Union[int, str],
    result: str,
    log_path: Optional[Path] = None,
) -> str:
    """Convenience wrapper to log an operation to the default or custom log file."""
    target = _default_logger if log_path is None else ActivityLogger(log_path)
    return target.log_event(operation, algorithm, length, result)


def log_key_event(
    operation: str,
    algorithm: str,
    length: Union[int, str],
    key_material: Union[bytes, str],
    log_path: Optional[Path] = None,
) -> str:
    """Convenience wrapper to log a key operation using only a SHA-256 fingerprint."""
    target = _default_logger if log_path is None else ActivityLogger(log_path)
    return target.log_key_event(operation, algorithm, length, key_material)


def read_logs(
    newest_first: bool = False, log_path: Optional[Path] = None
) -> list[dict[str, str]]:
    """Return parsed log entries from the default or custom log file."""
    target = _default_logger if log_path is None else ActivityLogger(log_path)
    return target.read_entries(newest_first=newest_first)


def get_log_text(log_path: Optional[Path] = None) -> str:
    """Return raw log text for export/download from the default or custom log file."""
    target = _default_logger if log_path is None else ActivityLogger(log_path)
    return target.read_raw_text()


def clear_logs(log_path: Optional[Path] = None) -> None:
    """Clear the default or custom activity log file."""
    target = _default_logger if log_path is None else ActivityLogger(log_path)
    target.clear()
