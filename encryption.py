"""
Digital Evidence Vault: encrypt and decrypt text messages.

Flow:  text -> UTF-8 bytes -> RSA-OAEP (padding.py) -> ciphertext -> Base64 text
RSA-OAEP can only hold a short message (about 190 bytes for a 2048-bit key).
For big files, use file_encryption.py instead.
"""

import base64
import binascii

from padding import oaep_decrypt, oaep_encrypt

SHA256_BYTES = 32


def max_message_bytes(public_key):
    """Longest message OAEP can hold: key size - 2 * hash size - 2."""
    key_bytes = (public_key["n"].bit_length() + 7) // 8
    return key_bytes - 2 * SHA256_BYTES - 2


def encrypt_text(public_key, text):
    """Encrypt a text message with the recipient's public key."""
    if not isinstance(text, str) or text.strip() == "":
        raise ValueError("The message must not be empty.")
    data = text.encode("utf-8")
    limit = max_message_bytes(public_key)
    if len(data) > limit:
        raise ValueError(
            f"The message is {len(data)} bytes. The limit is {limit} bytes."
        )
    ciphertext = oaep_encrypt(public_key, data)
    return base64.b64encode(ciphertext).decode("ascii")


def decrypt_text(private_key, ciphertext_text):
    """Decrypt Base64 ciphertext with the private key and return the text."""
    cleaned = "".join(ciphertext_text.split())  # remove spaces and new lines
    if cleaned == "":
        raise ValueError("Paste a ciphertext to decrypt.")
    try:
        ciphertext = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("The ciphertext is not valid Base64.")
    try:
        data = oaep_decrypt(private_key, ciphertext)
    except ValueError:
        raise ValueError(
            "Decryption failed. The key is wrong or the ciphertext was changed."
        )
    return data.decode("utf-8")
