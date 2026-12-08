# Technical Report: EntropyLab — Cryptographically Secure Random Number and Key Generation System

**Course:** Introduction to Cryptography — Project 1  
**Project Name:** EntropyLab  

---

## 1. Objectives

1. Implement random number generation in Python using both the non-cryptographic `random` module (MT19937) and the cryptographically secure `secrets` module (OS CSPRNG) behind a common interface.
2. Compare `random`, `secrets`, and an educational `HMAC_DRBG` (NIST SP 800-90A) across statistical distributions, NIST SP 800-22 randomness tests, and cryptanalytic predictability.
3. Build a practical cryptographic key-management suite (AES, HMAC, API tokens, Diceware passphrases, RSA-2048/3072, Ed25519, and HKDF-SHA256) backed exclusively by secure randomness sources.
4. Provide a transparent graphical interface displaying **Input -> Processing -> Output** for every operation, along with sanitized audit logging (`logs/activity.log`) that never stores raw secrets.
5. Demonstrate why statistical uniformity alone does not imply cryptographic security via a live 624-output MT19937 state-recovery attack and a 3D hyperplane visualization of IBM RANDU.

---

## 2. Introduction

Almost every modern cryptographic protocol—symmetric encryption (AES), message authentication (HMAC), key exchange, digital signatures (RSA, Ed25519), and session tokens—relies on unpredictable secret values. If an attacker can predict or reconstruct the random number generator's internal state, every downstream key and signature collapses regardless of cipher strength.

General-purpose PRNGs such as Python's `random` (Mersenne Twister MT19937) are designed for speed and statistical uniformity in simulations, **not** adversarial unpredictability. Conversely, cryptographic applications combine **Non-Deterministic Random Bit Generators (NRBGs, NIST SP 800-90B)** that harvest physical entropy with **Deterministic Random Bit Generators (DRBGs, NIST SP 800-90A)** that stretch conditioned seeds securely. EntropyLab implements and demonstrates this complete lifecycle in an interactive, testable Python system.

---

## 3. Working Methodology & System Architecture

EntropyLab separates pure cryptographic/mathematical logic (`core/`) from the Streamlit presentation layer (`app.py`, `ui_components.py`, `pages/`):

- **`core/` (Zero UI dependencies):**
  - `core/generators/`: `BaseGenerator` abstract interface, `MTGen` (`random.Random`), `SecureGen` (`secrets`), `HMACDRBG` (SP 800-90A), `nrbg.py` (timing jitter + RCT + SHA-256 conditioning), and `weak_lcg.py` (IBM RANDU).
  - `core/keys/`: `symmetric.py` (AES-128/192/256, HMAC, API tokens, bit-entropy meter), `passphrase.py` (512-word Diceware), `asymmetric.py` (RSA-2048/3072, Ed25519), and `kdf.py` (HKDF-SHA256).
  - `core/stats/`: `basic.py` (descriptive stats, Shannon & min-entropy, monobit ratio, lag-1 autocorrelation, chi-square uniformity) and `nist_tests.py` (5 NIST SP 800-22 tests from formulas).
  - `core/attacks/`: `mt_recovery.py` (MT19937 tempering/untempering and `random.setstate` cloning).
  - `core/logger.py`, `core/verification.py`, `core/report_export.py`.
- **`pages/` (Streamlit Multi-Page GUI):**
  - Eight interactive pages (`1_Generate.py` through `8_Bonus_Lab.py`), each structured explicitly into **1. Input -> 2. Processing -> 3. Output**.

---

## 4. Algorithms & Cryptographic Techniques

### 4.1 `MTGen` (`random`) vs `SecureGen` (`secrets`)
- **`MTGen`** wraps an isolated `random.Random(seed)` instance implementing **MT19937** (state size: 624 × 32-bit words = 19,968 bits, period $2^{19937}-1$). Isolating the instance prevents cross-session seed mutation.
- **`SecureGen`** wraps Python's `secrets`, which queries the operating system kernel CSPRNG (`BCryptGenRandom` on Windows; `getrandom()` / `/dev/urandom` on Linux). Bounded integers `randint(a, b)` compute `a + secrets.randbelow(b - a + 1)`, which internally uses **rejection sampling** to eliminate modulo bias.

### 4.2 MT19937 State-Recovery Attack (`core/attacks/mt_recovery.py`)
MT19937 maps each internal 32-bit word $x$ to output $y_4$ through four linear GF(2) tempering operations:
1. $y_1 = x \oplus (x \gg 11)$
2. $y_2 = y_1 \oplus ((y_1 \ll 7) \mathbin{\&} \texttt{0x9D2C5680})$
3. $y_3 = y_2 \oplus ((y_2 \ll 15) \mathbin{\&} \texttt{0xEFC60000})$
4. $y_4 = y_3 \oplus (y_3 \gg 18)$

Because right-shift-XOR leaves the top `shift` bits untouched and left-shift-XOR leaves the bottom `shift` bits untouched, every step is algebraically invertible. Observing 624 consecutive 32-bit outputs recovers the full state array, enabling an exact `random.Random` clone via `.setstate()`.

### 4.3 `HMAC_DRBG` (NIST SP 800-90A §10.1.2)
Maintains two 256-bit state values $(K, V)$ using HMAC-SHA256:
- **Instantiate:** Sets $K = \texttt{0x00}^{32}$, $V = \texttt{0x01}^{32}$, mixes `entropy_input || nonce || personalization_string` via `_update()`, and sets `reseed_counter = 1`.
- **Update (`_update`):** Updates $K = \text{HMAC}(K, V \parallel \texttt{0x00} \parallel \text{data})$ and $V = \text{HMAC}(K, V)$, repeating with separator `\texttt{0x01}` when `data` is non-empty.
- **Generate & Backtracking Resistance:** Produces 32-byte blocks via $V = \text{HMAC}(K, V)$, then immediately calls `_update()` to overwrite $(K, V)$ so future compromise cannot recover earlier outputs.
- **Reseed & Forced Reseed:** Increments `reseed_counter` per request and raises `ReseedRequiredError` once `reseed_counter > reseed_interval` until `reseed()` injects fresh entropy.

### 4.4 NRBG Architecture (NIST SP 800-90B)
Physical entropy sources (simulated via `time.perf_counter_ns()` timing deltas in `core/generators/nrbg.py`) can suffer low min-entropy or stuck sensors. Before seeding a DRBG:
1. **Health Test (Repetition Count Test):** Halts output if any byte repeats consecutively `cutoff` or more times.
2. **Conditioning:** Compresses raw samples through SHA-256 to concentrate entropy into a uniform 256-bit seed.

### 4.5 Cryptographic Key Generation & KDF (`core/keys/`)
- **Symmetric:** 128/192/256-bit AES keys, 128–4096-bit HMAC keys, and bearer tokens via `secrets`.
- **Diceware Passphrases:** Uniform selection (`secrets.choice`) from 512 unique words ($2^9$, exact 9.0 bits/word).
- **Asymmetric Keys:** RSA-2048 (112-bit NIST equivalent symmetric strength), RSA-3072 (128-bit equivalence), and Ed25519 (128-bit equivalence) via `cryptography`, exported in PKCS#8/SPKI PEM, hex, and base64, with optional private-key encryption.
- **HKDF-SHA256 (RFC 5869):** Extract-then-Expand using a 128-bit CSPRNG salt and domain-separated `info` tags (`prefix:label`).

### 4.6 Statistical Metrics & NIST SP 800-22 Subset (`core/stats/`)
- **Basic Statistics:** Mean, variance, std dev, 16-bin histogram, Pearson chi-square uniformity ($p \ge 0.01$), Shannon entropy $H = -\sum p_i \log_2 p_i$, min-entropy $H_\infty = -\log_2 \max p_i$, monobit ratio, and lag-1 autocorrelation.
- **NIST SP 800-22 (implemented from equations):** Frequency (Monobit), Block Frequency, Runs (including the monobit pre-test), Cumulative Sums (forward & backward), and Approximate Entropy.

---

## 5. Sanitized Activity Logging (`core/logger.py`)

Every operation writes one pipe-delimited UTC record to `logs/activity.log`:
```text
timestamp | operation | algorithm | length | result
```
- **Zero-secret guarantee:** `log_key_event()` hashes secret material with SHA-256 and logs only `sha256:<first 8 hex chars>`.
- **Defense in depth:** `_guard_against_sensitive_text()` raises `ValueError` if PEM headers (`-----BEGIN`, `PRIVATE KEY`) are passed to `log_event()`, and `_sanitize_field()` strips `\r`, `\n`, and `|` to prevent log injection.

---

## 6. Testing & Observed Results

Running `.\.venv\Scripts\pytest.exe -v` executes 32 tests across all modules: **31 passed, 1 skipped** (the 1 skipped test activates when the optional official NIST CAVP `HMAC_DRBG.rsp` file is placed in `tests/vectors/`).

| Test Name | Input | Expected | Observed Actual | Status |
| --- | --- | --- | --- | --- |
| Logger: Pipe Format | `GEN \| SecureGen \| 32B \| OK` | 5 pipe-delimited fields | `5 pipe fields (GEN \| OK)` | PASS |
| Logger: Fingerprint Only | 32B secret bytes | Only `sha256:<8hex>` logged | `Logged 'sha256:3a27822b' (no secret)` | PASS |
| Logger: Block Raw PEM | `result='-----BEGIN PRIVATE KEY-----'` | `ValueError` raised | `ValueError raised (PEM blocked)` | PASS |
| MTGen: Seed Determinism | `MTGen(42).bytes(16)` x2 | Identical byte outputs | `match=True (9d79b1a3...)` | PASS |
| SecureGen: Uniqueness & Bounds | `bytes(32)` x2, `bits(64)`, `randint(1,6)` | Distinct bytes & values in `[1,6]` | `distinct_32B=True, ints_in_[1,6]=True` | PASS |
| Generators: Invalid Range | `SecureGen().randint(10, 5)` | `ValueError` raised | `ValueError raised (min > max)` | PASS |
| Basic Stats: Constant Zeros | 1000 bytes of `0x00` | `H=0.0`, Chi-Square FAIL | `H=0.0, chi_pass=False` | PASS |
| Keys: Symmetric & Diceware | AES-256, HMAC-256, Token, 12-word Diceware | 32B keys, `el_` token, 108b passphrase | `AES=256b, Diceware=12w/108b` | PASS |
| Keys: RSA-2048 & Ed25519 | `generate_rsa_keypair(2048)`, `Ed25519` | Valid PEM & 112b/128b eq strength | `RSA-2048 (112b eq), Ed25519 (128b eq)` | PASS |
| Keys: HKDF Domain Separation | 32B master, labels `['enc','mac']` | 2 distinct 256-bit subkeys | `subkeys distinct=True` | PASS |
| Attack: Crack MT19937 | `MTGen(1337)`, 624 observed -> 1000 pred | `1000/1000` (100% compromised) | `1000/1000 (100.0%)` | PASS |
| Attack: SecureGen Resists | `SecureGen()`, 624 observed -> 1000 pred | `0/1000` (~0% match) | `0/1000 (0.0%)` | PASS |
| HMAC_DRBG: Forced Reseed | `reseed_interval=2`, 3rd `generate()` | `ReseedRequiredError` then reset | `blocked_at_limit=True, resumed=True` | PASS |
| NIST SP 800-22: Known-Good | 40,000 bits from `HMAC_DRBG` | 5/5 PASS ($p \ge 0.01$) | `5/5 PASS` | PASS |
| NIST SP 800-22: Known-Bad | All-zeros (4k bits) & Alternating `01` | All-zeros 0/5; Alt fails Runs & ApEn | `zeros=0/5, alt_runs=False, alt_apen=False` | PASS |

### Key Experimental Findings
1. **Why statistical tests are insufficient:** Both `MTGen` and `SecureGen` achieve Shannon entropy $\approx 7.96\text{ bits/byte}$ and pass chi-square and all 5 NIST SP 800-22 tests, yet `MTGen` is 100% predictable after 624 outputs.
2. **Why multiple NIST tests are necessary:** Alternating `010101...` achieves $p = 1.0$ on Monobit, Block Frequency, and Cumulative Sums, yet immediately fails Runs ($p = 0.0$) and Approximate Entropy ($p = 0.0$).
3. **Hyperplane weakness in RANDU:** Plotting consecutive triples from IBM RANDU reveals 15 parallel 2D planes, visually contrasting against `SecureGen`'s uniform 3D distribution.

---

## 7. Honest Limitations & Conclusion

- **Statistical testing is evidence, not proof:** Passing NIST SP 800-22 detects gross bias or structural patterns, but cannot certify unpredictability or replace cryptanalysis.
- **Educational `HMAC_DRBG`:** `HMACDRBG` faithfully implements NIST SP 800-90A algorithms for study, but lacks constant-time memory zeroization and OS fork-detection; production systems must use `secrets`, `os.urandom`, or audited OpenSSL/`cryptography` primitives.
- **Conclusion:** EntropyLab fulfills every functional, statistical, cryptanalytic, logging, and GUI requirement for a secure random number and key generation system, clearly illustrating both how cryptographic randomness is built and how weak PRNGs fail in practice.
