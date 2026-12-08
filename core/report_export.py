"""Zero-dependency pure-Python PDF 1.4 report exporter for EntropyLab.

Generates a clean, valid PDF summary containing verification test results,
sanitized activity log statistics, and cryptographic security notes without
requiring native C libraries on Streamlit Community Cloud.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def _pdf_escape(text: str) -> str:
    """Escape PDF string literals and coerce characters to safe ASCII."""
    ascii_text = text.encode("ascii", errors="replace").decode("ascii")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pdf_from_pages(pages_lines: list[list[tuple[str, int, bool]]]) -> bytes:
    """Assemble a valid PDF-1.4 document with exact xref byte offsets.

    Each entry in ``pages_lines`` is a list of ``(text, font_size, bold)`` tuples.
    """
    objects: list[bytes] = []

    # Object 1: Catalog, Object 2: Pages (placeholder, updated once page IDs known)
    objects.append(b"")
    objects.append(b"")

    # Object 3: Regular Helvetica, Object 4: Bold Helvetica, Object 5: Courier
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

    page_obj_ids: list[int] = []
    for lines in pages_lines:
        stream_cmds = ["BT"]
        y = 755
        for text, size, is_bold in lines:
            font = "/F2" if is_bold else "/F1"
            stream_cmds.append(f"{font} {size} Tf 1 0 0 1 48 {y} Tm ({_pdf_escape(text)}) Tj")
            y -= int(size * 1.45)
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("ascii")

        content_id = len(objects) + 1
        objects.append(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream"
        )

        page_id = len(objects) + 1
        page_obj_ids.append(page_id)
        objects.append(
            (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
        )

    kids = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
    objects[1] = f"<< /Type /Pages /Kids [ {kids} ] /Count {len(page_obj_ids)} >>".encode("ascii")

    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for idx, obj in enumerate(objects, start=1):
        offsets.append(len(buf))
        buf.extend(f"{idx} 0 obj\n".encode("ascii"))
        buf.extend(obj)
        buf.extend(b"\nendobj\n")

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    buf.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)


def generate_summary_pdf(
    verification_report: dict[str, Any],
    recent_logs: list[dict[str, str]],
) -> bytes:
    """Build an executive PDF report summarizing EntropyLab test results & audit logs."""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    page1: list[tuple[str, int, bool]] = [
        ("EntropyLab - Cryptographic RNG & Key Generation Report", 16, True),
        (f"Generated: {now_utc}", 10, False),
        ("", 8, False),
        ("1. System Overview & Security Guarantees", 12, True),
        ("- Randomness Comparison: MT19937 (random) vs OS CSPRNG (secrets) vs HMAC_DRBG", 10, False),
        ("- Key Generation: AES-128/192/256, HMAC, Tokens, Diceware, RSA, Ed25519, HKDF", 10, False),
        ("- Audit Safety: Logs store only SHA-256 fingerprints; raw secrets are never saved.", 10, False),
        ("", 8, False),
        (
            f"2. Verification Test Suite ({verification_report['passed']}/{verification_report['total']} PASSED)",
            12,
            True,
        ),
    ]

    for case in verification_report["cases"]:
        line = f"[{case['Status']}] {case['Test Name']} -> {case['Actual']}"
        page1.append((line[:92], 9, False))

    page2: list[tuple[str, int, bool]] = [
        ("3. Recent Sanitized Activity Log (Last 18 Entries)", 12, True),
    ]
    if not recent_logs:
        page2.append(("No activity logged yet.", 10, False))
    else:
        for entry in recent_logs[:18]:
            line = (
                f"{entry['timestamp']} | {entry['operation']} | "
                f"{entry['algorithm']} | {entry['result']}"
            )
            page2.append((line[:94], 9, False))

    page2.extend(
        [
            ("", 10, False),
            ("4. Honest Limitations & Engineering Notes", 12, True),
            ("- Statistical tests (NIST SP 800-22, chi-square) provide evidence, not proof.", 10, False),
            ("- MT19937 passes basic statistics yet is broken in 624 outputs (100% match).", 10, False),
            ("- Custom HMAC_DRBG is educational; production code should use secrets/OpenSSL.", 10, False),
        ]
    )

    return _build_pdf_from_pages([page1, page2])
