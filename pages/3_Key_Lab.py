"""Page 3: Cryptographic Key Lab (Symmetric, Asymmetric, Passphrase, HKDF)."""

import streamlit as st

from core.keys import (
    derive_hkdf_subkeys,
    generate_aes_key,
    generate_api_token,
    generate_diceware_passphrase,
    generate_ed25519_keypair,
    generate_hmac_key,
    generate_rsa_keypair,
)
from core.logger import log_key_event
from ui_components import apply_ui_polish, step_header

st.set_page_config(page_title="EntropyLab", layout="wide")
apply_ui_polish()

st.title("3. Cryptographic Key Lab")
st.caption(
    "Generate symmetric keys, tokens, Diceware passphrases, RSA/Ed25519 key pairs, and HKDF "
    "sub-keys exclusively via `secrets` / OpenSSL CSPRNG. Secrets stay hidden until revealed."
)


def _render_strength_meter(strength: dict) -> None:
    """Display an entropy progress bar and security classification."""
    bits = strength["entropy_bits"]
    pct = strength["score_pct"]
    rating = strength["rating"]
    st.markdown(f"**Key Strength:** `{bits} bits` — {rating}")
    st.progress(pct / 100.0)


col_in, col_proc, col_out = st.columns([1.0, 1.0, 1.4], gap="medium")

with col_in:
    with st.container(border=True):
        step_header(1, "Input")
        key_type = st.selectbox(
            "Key / Credential Type",
            [
                "AES Symmetric Key",
                "HMAC Secret Key",
                "API Bearer Token",
                "Diceware Passphrase",
                "RSA Key Pair",
                "Ed25519 Key Pair",
                "HKDF-SHA256 Sub-Keys",
            ],
        )

        params: dict = {}
        if key_type == "AES Symmetric Key":
            params["bits"] = st.selectbox("Key Size (bits)", [128, 192, 256], index=2)
            st.caption("Use AES-256 for symmetric file or database encryption.")
        elif key_type == "HMAC Secret Key":
            params["bits"] = st.selectbox("Key Size (bits)", [128, 192, 256, 384, 512], index=2)
            st.caption("Use >= 256 bits for HMAC-SHA256 message authentication.")
        elif key_type == "API Bearer Token":
            params["n_bytes"] = st.slider("Entropy Bytes", 16, 64, 32, step=8)
            params["prefix"] = st.text_input("Prefix", value="el_")
            params["fmt"] = st.selectbox("Encoding", ["urlsafe", "hex", "base64"])
        elif key_type == "Diceware Passphrase":
            params["num_words"] = st.slider("Word Count (9 bits/word)", 4, 24, 12)
            params["separator"] = st.text_input("Word Separator", value="-")
        elif key_type == "RSA Key Pair":
            params["key_size"] = st.selectbox("Modulus Size (bits)", [2048, 3072], index=0)
            params["pem_pass"] = st.text_input(
                "Optional PEM Encryption Passphrase", type="password", value=""
            )
        elif key_type == "Ed25519 Key Pair":
            params["pem_pass"] = st.text_input(
                "Optional PEM Encryption Passphrase", type="password", value=""
            )
        else:
            params["master_hex"] = st.text_input(
                "Master Key (hex, blank = auto-generate 256-bit key)",
                value="",
            )
            params["info_prefix"] = st.text_input("Context `info` Prefix", value="entropylab")
            params["labels_csv"] = st.text_input(
                "Sub-key Labels (comma-separated)", value="encryption,authentication"
            )
            params["subkey_bytes"] = st.selectbox("Sub-key Length (bytes)", [16, 24, 32, 48, 64], index=2)

        gen_clicked = st.button("Generate Key Material", type="primary", use_container_width=True)

if gen_clicked:
    try:
        if key_type == "AES Symmetric Key":
            res = generate_aes_key(params["bits"])
            log_key_event("KEYGEN", res["algorithm"], f"{res['bits']} bits", res["key_bytes"])
        elif key_type == "HMAC Secret Key":
            res = generate_hmac_key(params["bits"])
            log_key_event("KEYGEN", res["algorithm"], f"{res['bits']} bits", res["key_bytes"])
        elif key_type == "API Bearer Token":
            res = generate_api_token(
                n_bytes=params["n_bytes"], prefix=params["prefix"], fmt=params["fmt"]
            )
            log_key_event("TOKEN_GEN", res["algorithm"], f"{res['bits']} bits", res["token"])
        elif key_type == "Diceware Passphrase":
            res = generate_diceware_passphrase(
                num_words=params["num_words"], separator=params["separator"]
            )
            log_key_event(
                "PASSPHRASE_GEN",
                res["algorithm"],
                f"{res['word_count']} words ({res['entropy_bits']:.0f} bits)",
                res["passphrase"],
            )
        elif key_type == "RSA Key Pair":
            pem_pass = params["pem_pass"] or None
            res = generate_rsa_keypair(key_size=params["key_size"], passphrase=pem_pass)
            log_key_event("KEYPAIR_GEN", res["algorithm"], f"{res['key_bits']} bits", res["public_pem"])
        elif key_type == "Ed25519 Key Pair":
            pem_pass = params["pem_pass"] or None
            res = generate_ed25519_keypair(passphrase=pem_pass)
            log_key_event("KEYPAIR_GEN", res["algorithm"], "256 bits", res["public_pem"])
        else:
            raw_hex = params["master_hex"].strip().replace("0x", "").replace("0X", "")
            if raw_hex:
                try:
                    master_bytes = bytes.fromhex(raw_hex)
                except ValueError as exc:
                    raise ValueError("Master key must be valid hexadecimal.") from exc
            else:
                master_bytes = generate_aes_key(256)["key_bytes"]

            labels = [lbl.strip() for lbl in params["labels_csv"].split(",") if lbl.strip()]
            if not labels:
                raise ValueError("Provide at least one comma-separated sub-key label.")

            res = derive_hkdf_subkeys(
                master_key=master_bytes,
                info_prefix=params["info_prefix"],
                labels=labels,
                num_subkeys=len(labels),
                subkey_bytes=params["subkey_bytes"],
            )
            res["duplicate_labels"] = len(set(labels)) != len(labels)
            log_key_event(
                "HKDF_DERIVE",
                res["algorithm"],
                f"{len(labels)}x{params['subkey_bytes']*8} bits",
                master_bytes,
            )

        res["kind"] = key_type
        st.session_state["key_lab_result"] = res
    except (ValueError, TypeError) as exc:
        st.error(f"Key generation error: {exc}")

res = st.session_state.get("key_lab_result")

with col_proc:
    with st.container(border=True):
        step_header(2, "Processing")
        if res is None:
            st.write("Select a key type on the left and click **Generate Key Material**.")
        else:
            st.markdown(f"- **Algorithm:** `{res['algorithm']}`")
            if res["kind"] in ("RSA Key Pair", "Ed25519 Key Pair"):
                st.markdown("- **CSPRNG Source:** OpenSSL CSPRNG via `cryptography`")
                st.markdown(
                    f"- **Key Size:** `{res['key_bits']} bits` "
                    f"(NIST equivalent symmetric strength: `{res['equivalent_security_bits']} bits`)"
                )
                st.markdown(
                    "- **Private PEM:** "
                    + ("PKCS#8 encrypted with passphrase" if res["encrypted_private_pem"] else "Unencrypted PKCS#8")
                )
            elif res["kind"] == "HKDF-SHA256 Sub-Keys":
                st.markdown("- **Salt Source:** 128-bit salt from `SecureGen` (`secrets`)")
                st.markdown("- **KDF Stages:** HKDF-Extract -> HKDF-Expand with per-label `info`")
                if res.get("duplicate_labels"):
                    st.warning("Duplicate labels detected; use unique labels for independent sub-keys.")
                if res.get("warning"):
                    st.warning(res["warning"])
            elif res["kind"] == "Diceware Passphrase":
                st.markdown(
                    f"- **Word Selection:** `{res['word_count']}` draws via `secrets.choice()` "
                    f"from `{res['wordlist_size']}`-word list (`{res['entropy_per_word']:.0f}` bits/word)"
                )
            else:
                st.markdown("- **CSPRNG Source:** Python `secrets` (OS kernel CSPRNG)")

            fp = res.get("master_fingerprint") or res.get("fingerprint")
            st.markdown(f"- **Audit Log:** Recorded only SHA-256 fingerprint `sha256:{fp}`")
            st.success("Cryptographically secure generation completed.")

with col_out:
    with st.container(border=True):
        step_header(3, "Output")
        if res is None:
            st.info("No key generated yet.")
        else:
            if "strength" in res:
                _render_strength_meter(res["strength"])
                st.divider()

            if res["kind"] in ("AES Symmetric Key", "HMAC Secret Key"):
                st.write(f"**SHA-256 Fingerprint:** `sha256:{res['fingerprint']}`")
                if st.checkbox("Reveal symmetric secret key", value=False):
                    st.warning("Secret key visible on screen. Do not share or commit.")
                    t1, t2 = st.tabs(["Hex", "Base64"])
                    t1.code(res["hex"], language="text")
                    t2.code(res["base64"], language="text")
                    st.download_button(
                        "Download Key (.hex)",
                        data=res["hex"],
                        file_name=f"{res['algorithm'].lower()}_{res['fingerprint']}.hex",
                        mime="text/plain",
                    )
                else:
                    st.info("Secret key hidden by default. Check **Reveal symmetric secret key** to view or export.")

            elif res["kind"] == "API Bearer Token":
                st.write(f"**SHA-256 Fingerprint:** `sha256:{res['fingerprint']}`")
                if st.checkbox("Reveal API token", value=False):
                    st.warning("Bearer token visible on screen.")
                    st.code(res["token"], language="text")
                else:
                    st.info("Token hidden by default. Check **Reveal API token** to inspect.")

            elif res["kind"] == "Diceware Passphrase":
                st.write(f"**SHA-256 Fingerprint:** `sha256:{res['fingerprint']}`")
                if st.checkbox("Reveal passphrase", value=False):
                    st.warning("Passphrase visible on screen.")
                    st.code(res["passphrase"], language="text")
                else:
                    st.info("Passphrase hidden by default. Check **Reveal passphrase** to view.")

            elif res["kind"] in ("RSA Key Pair", "Ed25519 Key Pair"):
                st.write(f"**Public Fingerprint:** `sha256:{res['fingerprint']}`")
                tp, th, tb = st.tabs(["PEM (Public)", "Hex (Public)", "Base64 (Public)"])
                with tp:
                    st.code(res["public_pem"], language="text")
                    st.download_button(
                        "Download Public Key (.pem)",
                        data=res["public_pem"],
                        file_name=f"{res['algorithm'].lower()}_{res['fingerprint']}_pub.pem",
                        mime="application/x-pem-file",
                    )
                th.code(res["public_hex"], language="text")
                tb.code(res["public_base64"], language="text")

                st.divider()
                if st.checkbox("Reveal Private Key (sensitive)", value=False):
                    st.warning("PRIVATE KEY EXPOSED: Never paste this into logs, chat, or Git repositories.")
                    pp, ph, pb = st.tabs(["PEM (Private)", "Hex (Private)", "Base64 (Private)"])
                    with pp:
                        st.code(res["private_pem"], language="text")
                        st.download_button(
                            "Download Private Key (.pem)",
                            data=res["private_pem"],
                            file_name=f"{res['algorithm'].lower()}_{res['fingerprint']}_priv.pem",
                            mime="application/x-pem-file",
                        )
                    ph.code(res["private_hex"], language="text")
                    pb.code(res["private_base64"], language="text")
                else:
                    st.info("Private key is hidden by default. Enable **Reveal Private Key** only when needed.")

            else:
                st.write(f"**Master Key Fingerprint:** `sha256:{res['master_fingerprint']}`")
                st.write(f"**Salt (Hex):** `{res['salt_hex']}`")
                if st.checkbox("Reveal derived sub-keys", value=False):
                    st.warning("Derived sub-keys visible on screen.")
                    for sub in res["subkeys"]:
                        with st.expander(f"{sub['label']} ({sub['info']}) — sha256:{sub['fingerprint']}", expanded=True):
                            _render_strength_meter(sub["strength"])
                            st.code(f"Hex:    {sub['hex']}\nBase64: {sub['base64']}", language="text")
                else:
                    st.info(f"Derived {len(res['subkeys'])} sub-key(s) safely. Check **Reveal derived sub-keys** to inspect.")
