"""
The RSA Heist: Digital Evidence Vault (Streamlit frontend).

Run with:  streamlit run main.py
(Run it from inside the RSA_Heist folder.)
"""

import base64
import binascii

import streamlit as st

from common_modulus import run_demo as run_common_modulus_demo
from digital_signature import sign_message, textbook_sign, textbook_verify, verify_signature
from encryption import decrypt_text, encrypt_text
from file_encryption import (
    MAX_FILE_BYTES,
    decrypt_file_bytes,
    encrypt_file_bytes,
    export_private_key_pem,
    export_public_key_pem,
)
from rsa_core import compare_decryption, generate_keys, raw_encrypt, short
from small_exponent import run_demo as run_small_exponent_demo
from tests import run_all_tests
from wiener_attack import run_demo as run_wiener_demo

PAGE_NAMES = ["Home", "RSA Encryption", "File Encryption", "Digital Signature", "RSA Attacks", "Testing"]

STYLE = """
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&family=IBM+Plex+Serif:wght@500;600&display=swap');
h1, h2, h3 { font-family: 'IBM Plex Serif', Georgia, serif !important; color: #17212B; }
h1 { font-weight: 600; letter-spacing: -0.02em; }
code, pre { font-family: 'IBM Plex Mono', ui-monospace, monospace !important; }
[data-testid="stVerticalBlockBorderWrapper"] { background: #FFFFFF; }
</style>
"""


# ---------- Keys kept in this browser session ----------

def get_vault_keys():
    """Return the vault key pair for this session, making it once if needed."""
    if "vault_keys" not in st.session_state:
        with st.spinner("Generating a 2048-bit RSA key pair with our own maths..."):
            st.session_state["vault_keys"] = generate_keys(2048)
    return st.session_state["vault_keys"]


def make_new_vault_keys():
    """Replace the vault key pair. Old ciphertexts will no longer decrypt."""
    with st.sidebar:
        with st.spinner("Generating a new key pair..."):
            st.session_state["vault_keys"] = generate_keys(2048)
    for key in ["ciphertext", "signed", "encrypted_file", "decrypted_file"]:
        st.session_state.pop(key, None)


# ---------- Home ----------

def home_page(public_key):
    st.title("The RSA Heist")
    st.subheader("Digital Evidence Vault")
    st.write(
        "A journalist must send sensitive evidence to an investigator. The vault makes sure only the "
        "investigator can read it, that any change is detected, and that the sender can be identified. "
        "Then the team switches sides and attacks weak RSA settings to see how they break."
    )

    with st.container(border=True):
        st.markdown("### How RSA works")
        st.write(
            "RSA gives every person two keys. The public key can be shared with anyone. "
            "The private key stays secret. Anyone can encrypt for you, but only your private key opens it."
        )
        st.latex(r"n = p \cdot q \qquad \varphi(n) = (p-1)(q-1) \qquad e \cdot d \equiv 1 \pmod{\varphi(n)}")
        st.latex(r"c = m^{e} \bmod n \qquad\qquad m = c^{d} \bmod n")
        st.write(
            "Here m is the message as a number, c is the ciphertext, (n, e) is the public key and d is the private exponent. "
            "Every step of this maths is written by hand in rsa_core.py."
        )

    with st.expander("Vault public key (safe to share)"):
        st.code(export_public_key_pem(public_key), language=None)


# ---------- RSA encryption ----------

def encryption_page(public_key, private_key):
    st.header("RSA Encryption")
    st.write(
        "Encrypt a text message with the public key. The vault uses RSA-OAEP padding, "
        "so the same message gives a different ciphertext every time."
    )

    with st.container(border=True):
        st.subheader("Encrypt")
        message = st.text_area("Message", placeholder="Type the evidence note here", height=120)
        if st.button("Encrypt message"):
            try:
                st.session_state["ciphertext"] = encrypt_text(public_key, message)
            except ValueError as error:
                st.error(str(error))
        if "ciphertext" in st.session_state:
            st.caption("Ciphertext (Base64)")
            st.code(st.session_state["ciphertext"], language=None)

    with st.container(border=True):
        st.subheader("Decrypt")
        ciphertext = st.text_area(
            "Ciphertext to decrypt",
            value=st.session_state.get("ciphertext", ""),
            height=120,
        )
        if st.button("Decrypt message"):
            try:
                st.caption("Original message")
                st.text(decrypt_text(private_key, ciphertext))
            except ValueError as error:
                st.error(str(error))

    with st.expander("Under the hood: textbook RSA maths on a number (no padding)"):
        st.write("This uses only c = m^e mod n and m = c^d mod n, with no padding.")
        number_text = st.text_input("Whole number to encrypt", value="1234567890")
        if st.button("Run the maths and compare CRT"):
            if not number_text.isdigit() or int(number_text) >= public_key["n"]:
                st.error("Enter a whole number smaller than n.")
            else:
                number = int(number_text)
                c = raw_encrypt(number, public_key)
                comparison = compare_decryption(c, private_key, repeats=5)
                st.caption("Ciphertext c = m^e mod n")
                st.code(short(c), language=None)
                st.caption("Decrypt the ordinary way: m = c^d mod n")
                st.code(f"{comparison['normal_result']}   ({comparison['normal_ms']:.2f} ms per decryption)")
                st.caption("Decrypt with the Chinese Remainder Theorem (bonus)")
                st.code(f"{comparison['crt_result']}   ({comparison['crt_ms']:.2f} ms per decryption)")
                if comparison["same_result"] and comparison["crt_result"] == number:
                    speed_up = comparison["normal_ms"] / comparison["crt_ms"]
                    st.success(f"Both methods return the original number. CRT was about {speed_up:.1f} times faster here.")
                else:
                    st.error("The two methods disagree. Check the keys.")


# ---------- File encryption ----------

def file_page(public_key, private_key):
    st.header("File Encryption")
    st.write(
        "RSA cannot encrypt a whole file directly, because it only holds a few hundred bytes. "
        "The vault makes a random AES-256-GCM key, encrypts the file with it, and protects that key with RSA-OAEP. "
        "GCM also detects any change, so a damaged file will not decrypt."
    )

    with st.container(border=True):
        st.subheader("1. Encrypt a file")
        uploaded = st.file_uploader(f"Choose a file (up to {MAX_FILE_BYTES // (1024 * 1024)} MB)", key="plain_upload")
        if uploaded is not None and st.button("Encrypt file"):
            try:
                blob = encrypt_file_bytes(public_key, uploaded.getvalue())
                st.session_state["encrypted_file"] = (uploaded.name, blob)
            except ValueError as error:
                st.error(str(error))
        if "encrypted_file" in st.session_state:
            name, blob = st.session_state["encrypted_file"]
            st.success(f"Encrypted {name}. The file is {len(blob):,} bytes.")
            st.download_button(
                "Download encrypted file",
                data=blob,
                file_name=f"{name}.vault",
                mime="application/octet-stream",
            )

    with st.container(border=True):
        st.subheader("2. Decrypt a file")
        vault_upload = st.file_uploader("Choose a .vault file", type=["vault"], key="vault_upload")
        if vault_upload is not None and st.button("Decrypt file"):
            try:
                original = decrypt_file_bytes(private_key, vault_upload.getvalue())
                name = vault_upload.name
                original_name = name[:-len(".vault")] if name.endswith(".vault") else "decrypted_" + name
                st.session_state["decrypted_file"] = (original_name, original)
            except ValueError as error:
                st.error(str(error))
        if "decrypted_file" in st.session_state:
            name, data = st.session_state["decrypted_file"]
            st.success(f"Decrypted {name}. Integrity check passed.")
            st.download_button("Download decrypted file", data=data, file_name=name, mime="application/octet-stream")

    with st.container(border=True):
        st.subheader("Keys")
        st.write("The private key never leaves this session unless you download it. Protect it with a passphrase.")
        st.download_button(
            "Download public key",
            data=export_public_key_pem(public_key),
            file_name="vault_public_key.pem",
            mime="application/x-pem-file",
        )
        passphrase = st.text_input("Passphrase for the private key (at least 8 characters)", type="password")
        if len(passphrase) >= 8:
            st.download_button(
                "Download private key (passphrase protected)",
                data=export_private_key_pem(private_key, passphrase),
                file_name="vault_private_key.pem",
                mime="application/x-pem-file",
            )
        else:
            st.caption("Enter a passphrase to enable the private key download.")


# ---------- Digital signature ----------

def show_verification(public_key, message, signature_text):
    """Show VALID or INVALID for a message and a Base64 signature."""
    try:
        signature = base64.b64decode("".join(signature_text.split()), validate=True)
    except (binascii.Error, ValueError):
        st.error("INVALID. The signature is not valid Base64, so it cannot be checked.")
        return
    if verify_signature(public_key, message, signature):
        st.success("VALID. The message was signed with the vault key and has not changed.")
    else:
        st.error("INVALID. The signature does not match this message. It was changed or never made by this key.")


def signature_page(public_key, private_key):
    st.header("Digital Signature")
    st.write(
        "The sender signs with the private key. The receiver checks with the public key. "
        "Changing even one letter of the message makes the check fail."
    )

    with st.container(border=True):
        st.subheader("Sign")
        message = st.text_area("Message to sign", height=100, key="sign_message")
        if st.button("Sign message"):
            if message.strip() == "":
                st.error("Write a message first.")
            else:
                signature = sign_message(private_key, message)
                st.session_state["signed"] = {
                    "message": message,
                    "signature": base64.b64encode(signature).decode("ascii"),
                }
        if "signed" in st.session_state:
            st.caption("Signature (Base64)")
            st.code(st.session_state["signed"]["signature"], language=None)

    signed = st.session_state.get("signed", {"message": "", "signature": ""})
    with st.container(border=True):
        st.subheader("Verify")
        check_message = st.text_area("Message received", value=signed["message"], height=100)
        check_signature = st.text_area("Signature received", value=signed["signature"], height=100)
        if st.button("Verify signature"):
            show_verification(public_key, check_message, check_signature)
        if st.button("Change the message, then verify"):
            if signed["message"] == "":
                st.error("Sign a message first, then try the tampering test.")
            else:
                changed = signed["message"] + " (edited)"
                st.caption(f"Changed message: {changed}")
                show_verification(public_key, changed, signed["signature"])

    with st.expander("Under the hood: textbook signature maths (no padding)"):
        st.write("Textbook signature: s = hash(message)^d mod n. Check: s^e mod n must equal the hash again.")
        if st.button("Run the textbook signature"):
            text = signed["message"] or "Evidence note"
            textbook = textbook_sign(private_key, text)
            st.caption("Signature number s")
            st.code(short(textbook), language=None)
            st.success(f"Check passed: {textbook_verify(public_key, text, textbook)}")


# ---------- RSA attacks ----------

def show_values(values):
    """Show a list of (label, value) pairs as code blocks."""
    for label, value in values:
        st.caption(label)
        st.code(short(value), language=None)


def common_modulus_tab():
    st.subheader("Common modulus attack")
    st.write(
        "Two public keys share the same n but use different exponents, e1 = 3 and e2 = 65537. "
        "The same message is encrypted for both. Because gcd(e1, e2) = 1, anyone can combine the two "
        "ciphertexts and recover the message. No private key is needed."
    )
    st.latex(r"s_1 e_1 + s_2 e_2 = 1 \qquad m = c_1^{\,s_1} \cdot c_2^{\,s_2} \bmod n")
    if st.button("Run Common Modulus Attack", key="run_common"):
        with st.spinner("Building the weak keys and running the attack..."):
            result = run_common_modulus_demo()
        st.markdown("**Example values**")
        show_values([("n (shared modulus)", result["n"]), ("c1", result["c1"]), ("c2", result["c2"])])
        st.caption(f"e1 = {result['e1']}    e2 = {result['e2']}")
        st.markdown("**Attack**")
        st.write(f"Bezout numbers: s1 = {result['s1']}, s2 = {result['s2']}. Check: {result['s1']} x {result['e1']} + ({result['s2']}) x {result['e2']} = 1.")
        st.markdown("**Results**")
        st.caption("Original message")
        st.text(result["original_message"])
        st.caption("Recovered message")
        st.text(result["recovered_message"])
        if result["success"]:
            st.success("Attack succeeded. The plaintext was recovered from two ciphertexts.")
        else:
            st.error("Attack failed.")
        st.markdown("**Why it worked**")
        st.write(
            "The attacker's numbers s1 and s2 cancel the exponents, so m^(s1 e1 + s2 e2) = m^1. "
            "Sharing n gives the attacker everything needed. Safer setup: never reuse n between keys."
        )


def small_exponent_tab():
    st.subheader("Small public exponent attack")
    st.write(
        "The sender uses e = 3 and no padding. If m^3 is smaller than n, the ciphertext is just m^3, "
        "so the attacker takes the cube root and reads the message. Padding (RSA-OAEP) stops this."
    )
    st.latex(r"c = m^3 \bmod n \qquad \text{if } m^3 < n \text{ then } m = \sqrt[3]{c}")
    if st.button("Run Small Exponent Attack", key="run_small"):
        with st.spinner("Generating a 1024-bit key with e = 3 and running the attack..."):
            result = run_small_exponent_demo()
        st.markdown("**Example values**")
        show_values([("n", result["n"]), ("c (no padding)", result["c_short"])])
        st.caption(f"e = {result['e']}")
        st.markdown("**Results**")
        st.caption("Short message, no padding")
        st.text(f"Original : {result['original_message']}")
        st.text(f"Recovered: {result['recovered_short']}")
        if result["short_success"]:
            st.success("Attack succeeded on the short message.")
        else:
            st.error("Attack failed on the short message.")
        st.caption("Long message, no padding")
        if result["long_success"]:
            st.warning("The attack worked on the long message.")
        else:
            st.info(f"The attack failed on the {result['long_message_length']}-byte message, because m^3 is bigger than n.")
        st.caption("Same short message with RSA-OAEP padding")
        st.code(short(result["c_oaep"]), language=None)
        st.text(f"Cube root attempt (first 16 bytes, hex): {result['oaep_attempt_hex']}")
        if result["oaep_success"]:
            st.error("The attack recovered the message despite padding.")
        else:
            st.success("The attack failed. The padded ciphertext is not a perfect cube, so there is no message to find.")
        st.markdown("**Why it worked**")
        st.write(
            "With e = 3 and a short message, nothing wraps around modulo n, so the ciphertext is an exact cube. "
            "Safer setup: use a padding scheme such as OAEP and a large enough e, such as 65537."
        )


def wiener_tab():
    st.subheader("Wiener attack")
    st.write(
        "The key uses a very small private exponent d (below n^(1/4) / 3). Wiener's attack looks at the "
        "continued fraction of e/n. One of its convergents is k/d, which reveals phi(n) and then p and q."
    )
    st.latex(r"e\,d - k\,\varphi(n) = 1 \qquad \frac{e}{n} \approx \frac{k}{d}")
    if st.button("Run Wiener Attack", key="run_wiener"):
        with st.spinner("Generating a weak 1024-bit key and running the attack..."):
            result = run_wiener_demo()
        st.markdown("**Example values (public)**")
        show_values([("n", result["n"]), ("e", result["e"])])
        st.markdown("**Results**")
        if result["success"]:
            st.caption(f"The secret d has {result['d_bits']} bits, while n has {result['n_bits']} bits.")
            show_values([("Recovered p", result["p"]), ("Recovered q", result["q"]), ("Recovered d", result["d"])])
            st.success("Attack succeeded. The recovered key decrypts a test number correctly.")
        else:
            st.error("Attack failed. The key was not weak enough for this method.")
        st.markdown("**Why it worked**")
        st.write(
            "A small d makes e/n very close to k/d, so the attack finds k/d quickly. "
            "Then phi(n) = (e d - 1) / k, and p and q follow. Safer setup: keep d large, "
            "which happens automatically when you generate keys with a standard method and e = 65537."
        )


def attacks_page():
    st.header("RSA Attacks: The Heist Challenges")
    st.write(
        "Each attack uses deliberately weak RSA settings. The keys are small and made only for this demo. "
        "Do not use these techniques against real systems."
    )
    common_tab, small_tab, wiener_tab_ui = st.tabs(["Common modulus", "Small exponent", "Wiener"])
    with common_tab:
        common_modulus_tab()
    with small_tab:
        small_exponent_tab()
    with wiener_tab_ui:
        wiener_tab()


# ---------- Testing ----------

def testing_page():
    st.header("Testing")
    st.write("Runs the same checks as `python tests.py`. Each test shows PASS or FAIL.")
    if st.button("Run all tests"):
        with st.spinner("Running the tests. This takes a few seconds..."):
            results = run_all_tests()
        passed = sum(1 for result in results if result["passed"])
        st.metric("Tests passed", f"{passed} of {len(results)}")
        for result in results:
            if result["passed"]:
                st.success(f"PASS  {result['name']}")
            else:
                st.error(f"FAIL  {result['name']}: {result['details']}")


# ---------- Page layout ----------

def main():
    st.set_page_config(page_title="The RSA Heist", page_icon="🔐", layout="wide")
    st.markdown(STYLE, unsafe_allow_html=True)

    st.sidebar.title("The RSA Heist")
    st.sidebar.caption("Digital Evidence Vault")
    page = st.sidebar.radio("Go to", PAGE_NAMES, label_visibility="collapsed")
    st.sidebar.divider()
    if st.sidebar.button("Make a new vault key"):
        make_new_vault_keys()

    if page == "RSA Attacks":
        attacks_page()
    elif page == "Testing":
        testing_page()
    else:
        public_key, private_key = get_vault_keys()
        if page == "Home":
            home_page(public_key)
        elif page == "RSA Encryption":
            encryption_page(public_key, private_key)
        elif page == "File Encryption":
            file_page(public_key, private_key)
        elif page == "Digital Signature":
            signature_page(public_key, private_key)


main()
