"""
Digital signatures.

Secure version (used by the vault): RSA-PSS from padding.py.
Textbook version (for learning): signature = hash(message)^d mod n
and check = signature^e mod n. The textbook version has no padding, so
it is only shown as a demonstration.

Any change to the message changes its hash, so the check fails.
"""

import hashlib

from padding import pss_sign, pss_verify
from rsa_core import raw_decrypt, raw_encrypt


def to_bytes(message):
    """Accept text or bytes and return bytes."""
    if isinstance(message, str):
        return message.encode("utf-8")
    if isinstance(message, bytes):
        return message
    raise ValueError("The message must be text or bytes.")


def sign_message(private_key, message):
    """Sign a message with the sender's private key (RSA-PSS)."""
    return pss_sign(private_key, to_bytes(message))


def verify_signature(public_key, message, signature):
    """Check a signature with the sender's public key. Returns True or False."""
    if not isinstance(signature, bytes):
        return False
    return pss_verify(public_key, to_bytes(message), signature)


def digest_number(message, n):
    """SHA-256 hash of the message, read as a whole number and reduced mod n."""
    digest = hashlib.sha256(to_bytes(message)).digest()
    return int.from_bytes(digest, "big") % n


def textbook_sign(private_key, message):
    """Textbook signature: hash^d mod n. Uses our manual RSA maths."""
    return raw_decrypt(digest_number(message, private_key["n"]), private_key)


def textbook_verify(public_key, message, signature_number):
    """Textbook check: signature^e mod n must equal the hash of the message."""
    if not 0 <= signature_number < public_key["n"]:
        return False
    recovered = raw_encrypt(signature_number, public_key)
    return recovered == digest_number(message, public_key["n"])
