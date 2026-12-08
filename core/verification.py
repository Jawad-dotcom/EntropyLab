"""Live verification test catalog for EntropyLab (used by pytest and Page 7 GUI).

Every test case executes real ``core/`` functions and returns a structured
record with ``Test Name``, ``Input``, ``Expected``, ``Actual``, and ``Status``.
Zero Streamlit imports are used here.
"""

from __future__ import annotations

from pathlib import Path
import tempfile
from typing import Any, Callable

from core.attacks import run_mt_recovery_attack, temper, untemper
from core.generators import HMACDRBG, MTGen, ReseedRequiredError, SecureGen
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
from core.logger import ActivityLogger
from core.stats.basic import analyze_bytes
from core.stats.nist_tests import approximate_entropy_test, run_nist_suite, runs_test


def _run_case(
    name: str,
    input_desc: str,
    expected_desc: str,
    fn: Callable[[], tuple[bool, str]],
) -> dict[str, str]:
    """Execute one verification case and capture PASS/FAIL without crashing."""
    try:
        passed, actual_desc = fn()
        status = "PASS" if passed else "FAIL"
    except Exception as exc:  # pragma: no cover - defensive guard for GUI runner
        status = "FAIL"
        actual_desc = f"Unexpected {type(exc).__name__}: {exc}"
    return {
        "Test Name": name,
        "Input": input_desc,
        "Expected": expected_desc,
        "Actual": actual_desc,
        "Status": status,
    }


def run_verification_suite() -> dict[str, Any]:
    """Run all end-to-end verification cases and return table rows + summary."""
    cases: list[dict[str, str]] = []

    def _case_logger_format() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as tmp:
            with ActivityLogger(Path(tmp) / "a.log") as lg:
                line = lg.log_event("GEN", "SecureGen", "32B", "OK")
                parts = [p.strip() for p in line.split("|")]
                ok = len(parts) == 5 and parts[1] == "GEN" and parts[4] == "OK"
                return ok, f"{len(parts)} pipe fields ({parts[1]} | {parts[4]})"

    cases.append(
        _run_case(
            "Logger: Pipe Format",
            "GEN | SecureGen | 32B | OK",
            "5 pipe-delimited fields",
            _case_logger_format,
        )
    )

    def _case_logger_no_secret() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as tmp:
            with ActivityLogger(Path(tmp) / "b.log") as lg:
                secret = b"TOP_SECRET_AES_KEY_MATERIAL_32B!"
                line = lg.log_key_event("KEYGEN", "AES-256", "256 bits", secret)
                raw = lg.read_raw_text()
                ok = ("TOP_SECRET" not in raw) and ("sha256:" in line)
                return ok, f"Logged '{line.split('|')[-1].strip()}' (no secret)"

    cases.append(
        _run_case(
            "Logger: Fingerprint Only",
            "32B secret bytes",
            "Only sha256:<8hex> logged",
            _case_logger_no_secret,
        )
    )

    def _case_logger_block_pem() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as tmp:
            with ActivityLogger(Path(tmp) / "c.log") as lg:
                try:
                    lg.log_event("KEYGEN", "RSA", "2048", "-----BEGIN PRIVATE KEY-----")
                    return False, "No exception raised"
                except ValueError:
                    return True, "ValueError raised (PEM blocked)"

    cases.append(
        _run_case(
            "Logger: Block Raw PEM",
            "result='-----BEGIN PRIVATE KEY-----'",
            "ValueError raised",
            _case_logger_block_pem,
        )
    )

    def _case_mt_seed_determinism() -> tuple[bool, str]:
        b1 = MTGen(42).bytes(16)
        b2 = MTGen(42).bytes(16)
        return b1 == b2, f"match={b1 == b2} ({b1[:4].hex()}...)"

    cases.append(
        _run_case(
            "MTGen: Seed Determinism",
            "MTGen(42).bytes(16) x2",
            "Identical byte outputs",
            _case_mt_seed_determinism,
        )
    )

    def _case_secure_gen() -> tuple[bool, str]:
        sg = SecureGen()
        b1, b2 = sg.bytes(32), sg.bytes(32)
        ints = [sg.randint(1, 6) for _ in range(50)]
        ok = (b1 != b2) and len(sg.bits(64)) == 64 and all(1 <= x <= 6 for x in ints)
        return ok, f"distinct_32B={b1 != b2}, ints_in_[1,6]={all(1 <= x <= 6 for x in ints)}"

    cases.append(
        _run_case(
            "SecureGen: Uniqueness & Bounds",
            "bytes(32) x2, bits(64), randint(1,6)",
            "Distinct bytes & values in [1,6]",
            _case_secure_gen,
        )
    )

    def _case_invalid_range() -> tuple[bool, str]:
        try:
            SecureGen().randint(10, 5)
            return False, "No exception raised"
        except ValueError:
            return True, "ValueError raised (min > max)"

    cases.append(
        _run_case(
            "Generators: Invalid Range",
            "SecureGen().randint(10, 5)",
            "ValueError raised",
            _case_invalid_range,
        )
    )

    def _case_basic_stats_zeros() -> tuple[bool, str]:
        rep = analyze_bytes(b"\x00" * 1000)
        ok = (
            rep["shannon_entropy_byte"] == 0.0
            and rep["min_entropy_byte"] == 0.0
            and rep["chi_square"]["passed"] is False
        )
        return ok, f"H={rep['shannon_entropy_byte']}, chi_pass={rep['chi_square']['passed']}"

    cases.append(
        _run_case(
            "Basic Stats: Constant Zeros",
            "1000 bytes of 0x00",
            "H=0.0, Chi-Square FAIL",
            _case_basic_stats_zeros,
        )
    )

    def _case_sym_keys_and_diceware() -> tuple[bool, str]:
        aes = generate_aes_key(256)
        hmac_k = generate_hmac_key(256)
        tok = generate_api_token(32)
        pp = generate_diceware_passphrase(12)
        ok = (
            len(aes["key_bytes"]) == 32
            and len(hmac_k["key_bytes"]) == 32
            and tok["token"].startswith("el_")
            and len(WORDLIST) == 512
            and pp["entropy_bits"] == 108.0
        )
        return ok, f"AES=256b, Diceware=12w/{pp['entropy_bits']:.0f}b"

    cases.append(
        _run_case(
            "Keys: Symmetric & Diceware",
            "AES-256, HMAC-256, Token, 12-word Diceware",
            "32B keys, el_ token, 108b passphrase",
            _case_sym_keys_and_diceware,
        )
    )

    def _case_asym_keys() -> tuple[bool, str]:
        rsa_k = generate_rsa_keypair(2048)
        ed_k = generate_ed25519_keypair()
        ok = (
            "BEGIN PRIVATE KEY" in rsa_k["private_pem"]
            and rsa_k["equivalent_security_bits"] == 112
            and "BEGIN PUBLIC KEY" in ed_k["public_pem"]
            and ed_k["equivalent_security_bits"] == 128
        )
        return ok, f"RSA-2048 (112b eq), Ed25519 (128b eq)"

    cases.append(
        _run_case(
            "Keys: RSA-2048 & Ed25519",
            "generate_rsa_keypair(2048), Ed25519",
            "Valid PEM & 112b/128b eq strength",
            _case_asym_keys,
        )
    )

    def _case_hkdf() -> tuple[bool, str]:
        res = derive_hkdf_subkeys(
            master_key=b"\x55" * 32,
            salt=b"\x11" * 16,
            labels=["enc", "mac"],
            num_subkeys=2,
        )
        k1, k2 = res["subkeys"][0]["hex"], res["subkeys"][1]["hex"]
        return k1 != k2, f"subkeys distinct={k1 != k2}"

    cases.append(
        _run_case(
            "Keys: HKDF Domain Separation",
            "32B master, labels ['enc','mac']",
            "2 distinct 256-bit subkeys",
            _case_hkdf,
        )
    )

    def _case_mt_attack() -> tuple[bool, str]:
        roundtrip = untemper(temper(0xDEADBEEF)) == 0xDEADBEEF
        res = run_mt_recovery_attack(MTGen(1337), predict_count=1000)
        ok = roundtrip and res["exact_matches"] == 1000 and res["state_compromised"]
        return ok, f"{res['exact_matches']}/1000 ({res['match_pct']:.1f}%)"

    cases.append(
        _run_case(
            "Attack: Crack MT19937",
            "MTGen(1337), 624 observed -> 1000 pred",
            "1000/1000 (100% compromised)",
            _case_mt_attack,
        )
    )

    def _case_sec_attack_fail() -> tuple[bool, str]:
        res = run_mt_recovery_attack(SecureGen(), predict_count=1000)
        ok = res["exact_matches"] < 5 and not res["state_compromised"]
        return ok, f"{res['exact_matches']}/1000 ({res['match_pct']:.1f}%)"

    cases.append(
        _run_case(
            "Attack: SecureGen Resists",
            "SecureGen(), 624 observed -> 1000 pred",
            "0/1000 (~0% match)",
            _case_sec_attack_fail,
        )
    )

    def _case_hmac_drbg_reseed() -> tuple[bool, str]:
        drbg = HMACDRBG(entropy_input=b"\xaa" * 32, nonce=b"\xbb" * 16, reseed_interval=2)
        _ = drbg.generate(32)
        _ = drbg.generate(32)
        blocked = False
        try:
            drbg.generate(32)
        except ReseedRequiredError:
            blocked = True
        drbg.reseed(b"\xcc" * 32)
        resumed = len(drbg.generate(32)) == 32 and drbg.reseed_counter == 2
        return blocked and resumed, f"blocked_at_limit={blocked}, resumed={resumed}"

    cases.append(
        _run_case(
            "HMAC_DRBG: Forced Reseed",
            "reseed_interval=2, 3rd generate()",
            "ReseedRequiredError then reset",
            _case_hmac_drbg_reseed,
        )
    )

    def _case_nist_good() -> tuple[bool, str]:
        stream = HMACDRBG(entropy_input=b"\x42" * 32, nonce=b"\x24" * 16).bytes(5000)
        suite = run_nist_suite(stream)
        return suite["all_passed"], f"{suite['passed_count']}/{suite['total_tests']} PASS"

    cases.append(
        _run_case(
            "NIST SP 800-22: Known-Good",
            "40,000 bits from HMAC_DRBG",
            "5/5 PASS (p >= 0.01)",
            _case_nist_good,
        )
    )

    def _case_nist_bad() -> tuple[bool, str]:
        zeros = run_nist_suite(b"\x00" * 500)
        alt_runs = runs_test("01" * 2000)
        alt_apen = approximate_entropy_test("01" * 2000)
        ok = (
            zeros["passed_count"] == 0
            and not alt_runs["passed"]
            and not alt_apen["passed"]
        )
        return ok, f"zeros={zeros['passed_count']}/5, alt_runs={alt_runs['passed']}, alt_apen={alt_apen['passed']}"

    cases.append(
        _run_case(
            "NIST SP 800-22: Known-Bad",
            "All-zeros (4k bits) & Alternating 01",
            "All-zeros 0/5; Alt fails Runs & ApEn",
            _case_nist_bad,
        )
    )

    passed_total = sum(1 for c in cases if c["Status"] == "PASS")
    return {
        "total": len(cases),
        "passed": passed_total,
        "failed": len(cases) - passed_total,
        "all_passed": passed_total == len(cases),
        "cases": cases,
    }
