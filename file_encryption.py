"""
File encryption for the Digital Evidence Vault (hybrid encryption).

RSA is never used on the whole file, because RSA only holds a few hundred bytes.
Instead:
1. Make a random 256-bit AES key.
2. Encrypt the file with AES-256-GCM. GCM is authenticated encryption:
   if even one byte changes, decryption refuses to return the file.
3. Encrypt the small AES key with RSA-OAEP (padding.py).

Vault file layout:
    MAGIC (4 bytes) | wrapped key length (2 bytes) | wrapped key | nonce (12) | AES-GCM output
The header (everything before the AES-GCM output) is used as associated data,
so changing the header is also detected.
"""

import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from padding import oaep_decrypt, oaep_encrypt, to_library_private_key, to_library_public_key

MAGIC = b"RHV1"                      # marks a Digital Evidence Vault file, version 1
NONCE_BYTES = 12                     # standard size for AES-GCM
MAX_FILE_BYTES = 5 * 1024 * 1024     # 5 MB limit for this demo
MIN_PASSPHRASE_LENGTH = 8
TAG_BYTES = 16                       # AES-GCM authentication tag


def encrypt_file_bytes(public_key, file_bytes):
    """Encrypt the bytes of a file for the recipient's public key."""
    if len(file_bytes) == 0:
        raise ValueError("The file is empty.")
    if len(file_bytes) > MAX_FILE_BYTES:
        raise ValueError("The file is larger than the 5 MB demo limit.")
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_BYTES)
    wrapped_key = oaep_encrypt(public_key, aes_key)
    header = MAGIC + struct.pack(">H", len(wrapped_key)) + wrapped_key + nonce
    body = AESGCM(aes_key).encrypt(nonce, file_bytes, header)
    return header + body


def decrypt_file_bytes(private_key, vault_bytes):
    """Decrypt a vault file. Raises ValueError if the key is wrong or the file changed."""
    if len(vault_bytes) < 6 or not vault_bytes.startswith(MAGIC):
        raise ValueError("This is not a Digital Evidence Vault file.")
    (wrapped_length,) = struct.unpack(">H", vault_bytes[4:6])
    wrapped_end = 6 + wrapped_length
    header_end = wrapped_end + NONCE_BYTES
    if len(vault_bytes) < header_end + TAG_BYTES:
        raise ValueError("The file is too short. It may be cut off.")

    wrapped_key = vault_bytes[6:wrapped_end]
    nonce = vault_bytes[wrapped_end:header_end]
    header = vault_bytes[:header_end]
    body = vault_bytes[header_end:]

    try:
        aes_key = oaep_decrypt(private_key, wrapped_key)
    except ValueError:
        raise ValueError("Could not unlock the file key. The private key is wrong or the header was changed.")
    try:
        return AESGCM(aes_key).decrypt(nonce, body, header)
    except InvalidTag:
        raise ValueError("Integrity check failed. The encrypted file was modified.")


def export_public_key_pem(public_key):
    """Public key as PEM text. This is safe to share."""
    library_key = to_library_public_key(public_key)
    return library_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def export_private_key_pem(private_key, passphrase):
    """Private key as PEM text, encrypted with a passphrase. Never share it."""
    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise ValueError(f"The passphrase needs at least {MIN_PASSPHRASE_LENGTH} characters.")
    library_key = to_library_private_key(private_key)
    return library_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
    ).decode("ascii")
