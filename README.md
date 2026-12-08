# EntropyLab

**Cryptographically Secure Random Number & Key Generation System**

EntropyLab is a Python and Streamlit applied-cryptography workbench built for *Introduction to Cryptography* (Project 1). It demonstrates how random bits are generated, statistically tested, cryptanalyzed when weak, conditioned through NIST SP 800-90A/B architectures, and used safely to derive cryptographic keys.

---

## Key Capabilities

1. **Unified Generator Interfaces (`MTGen` vs `SecureGen` vs `HMAC_DRBG`):**
   - `MTGen`: seedable wrapper around an isolated `random.Random` (Mersenne Twister MT19937) instance.
   - `SecureGen`: non-seedable CSPRNG wrapper around Python's `secrets` (OS kernel CSPRNG) using rejection sampling in `.randint(a, b)`.
   - `HMACDRBG`: educational NIST SP 800-90A Rev. 1 HMAC-SHA256 DRBG implementing `instantiate`, `generate`, `reseed`, `reseed_counter`, forced reseed limits, and a NIST CAVP `.rsp` vector parser.
2. **Statistical & NIST SP 800-22 Analysis:**
   - Mean, variance, standard deviation, histogram, Pearson chi-square uniformity ($p$-value), Shannon entropy, min-entropy, monobit balance, and lag-1 autocorrelation.
   - From-scratch implementation of 5 NIST SP 800-22 tests ($\alpha = 0.01$): Frequency (Monobit), Block Frequency, Runs, Cumulative Sums, and Approximate Entropy.
3. **Cryptographic Key Lab (`secrets` & `cryptography` only):**
   - Symmetric keys: AES-128/192/256, HMAC keys, URL-safe/hex/base64 API tokens.
   - Passphrases: 512-word ($2^9$, 9 bits/word) Diceware generator via `secrets.choice`.
   - Asymmetric key pairs: RSA-2048/3072 and Ed25519 with PKCS#8 PEM, DER hex, and base64 exports + NIST equivalent security-strength reporting.
   - Key Derivation: RFC 5869 HKDF-SHA256 sub-key derivation with domain-separated `info` labels.
   - Secret masking by default (explicit **Reveal** checkbox required for private keys and secret values).
4. **MT19937 State-Recovery Attack Lab:**
   - Collects 624 consecutive 32-bit outputs from `MTGen`, inverts the 4 GF(2) tempering steps (`untemper`), clones the state via `random.setstate()`, and predicts **1,000/1,000 (100%)** future outputs.
   - Runs the identical attack against `SecureGen` (`secrets`), yielding **0/1,000 (0%)** exact word matches (~50% bit-level chance).
5. **Sanitized Activity Audit Log:**
   - Writes `timestamp | operation | algorithm | length | result` to `logs/activity.log`.
   - Records only the first 8 hex characters of SHA-256 fingerprints (`sha256:<8hex>`) for keys; rejects raw PEM private-key markers and strips log-injection characters (`\n`, `|`).
6. **Bonus Lab (Visualizers, NRBG Simulator & PDF Export):**
   - IBM RANDU 3D scatter plot showing its 15-plane lattice flaw vs `SecureGen`.
   - 2D binary bitmaps, NRBG timing-jitter simulator with SP 800-90B Repetition Count Test (RCT) + SHA-256 conditioning, throughput benchmarks, and zero-dependency PDF report export.

---

## Project Structure

```text
.
├── app.py                      # Home overview & page directory
├── ui_components.py            # Sidebar logo, theme switcher (3 palettes), layout helpers
├── assets/
│   ├── entropylab_icon.svg
│   └── entropylab_logo.svg
├── pages/
│   ├── 1_Generate.py           # MTGen vs SecureGen generator + basic stats
│   ├── 2_Compare.py            # 3-way comparison (stats, NIST SP 800-22, histograms)
│   ├── 3_Key_Lab.py            # AES, HMAC, Tokens, Diceware, RSA, Ed25519, HKDF
│   ├── 4_Attack_Lab.py         # MT19937 624-word cracker vs SecureGen
│   ├── 5_Stats_NIST.py         # NIST SP 800-22 suite (good vs known-bad inputs)
│   ├── 6_Learn_NRBG_DRBG.py    # SP 800-90A/B/C architecture diagram & live DRBG demo
│   ├── 7_Tests_Log.py          # 15-case live verification runner + activity.log viewer
│   ├── 8_Bonus_Lab.py          # RANDU 3D, bitmap, NRBG sim, benchmarks, PDF export
│   └── 9_Docs_Glossary.py      # Zero-knowledge guide, crack-time calculator & docs viewer
├── core/                       # Pure Python/NumPy/SciPy logic (zero Streamlit imports)
│   ├── logger.py
│   ├── verification.py
│   ├── report_export.py
│   ├── generators/             # base.py, mt_random.py, secure.py, hmac_drbg.py, nrbg.py, weak_lcg.py
│   ├── keys/                   # symmetric.py, asymmetric.py, passphrase.py, kdf.py
│   ├── stats/                  # basic.py, nist_tests.py
│   └── attacks/                # mt_recovery.py
├── tests/                      # pytest unit & integration suite (31 passed, 1 optional CAVP)
├── docs/
│   └── TECHNICAL_REPORT.md     # Complete academic technical report
├── .streamlit/config.toml
└── requirements.txt
```

---

## Setup & Running Locally

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Run the interactive web interface (always using `.venv`):

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Run the automated test suite:

```powershell
.\.venv\Scripts\pytest.exe -v
```

### Optional: Official NIST CAVP Test Vectors for `HMAC_DRBG`
1. Download the DRBG test vector archive (e.g., `drbgvectors_pr_false.zip`) from the official NIST CAVP portal:
   `https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/random-numbers`
2. Extract `HMAC_DRBG.rsp` to `tests/vectors/HMAC_DRBG.rsp`.
3. Re-run `.\.venv\Scripts\pytest.exe -v` to verify every `[SHA-256]` vector in the official file.

---

## Free Public Hosting (Streamlit Community Cloud)

1. Push this directory to a public GitHub repository (`app.py` and `requirements.txt` at the repo root).
2. Sign in to [share.streamlit.io](https://share.streamlit.io) with GitHub.
3. Click **Create app**, choose your repository and branch (`main`), set **Main file path** to `app.py`, and pick Python `3.11` or `3.12`.
4. Click **Deploy** to get a shareable public `*.streamlit.app` URL.

---

## Security & Scope Limitations

- **Statistical tests are evidence, not proof:** Non-cryptographic PRNGs such as `MTGen` (`random`) pass chi-square and NIST SP 800-22 checks, yet 624 outputs allow complete state recovery.
- **Educational `HMAC_DRBG`:** `core/generators/hmac_drbg.py` demonstrates NIST SP 800-90A mechanics for study. Production applications must rely on audited OS CSPRNGs (`secrets`, `os.urandom`) or validated cryptographic libraries (`cryptography` / OpenSSL).
