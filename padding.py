"""
Secure padding: RSA-OAEP (encryption) and RSA-PSS (signatures).

The padding is done by the 'cryptography' library, which is widely tested.
We do not write our own padding, because small mistakes there break security.

How the two parts work together:
1. rsa_core.py makes the key numbers (n, e, d, p, q) by hand.
2. This file hands those numbers to the cryptography library.
3. The library adds random padding (OAEP or PSS) and performs the RSA step.

The textbook (unpadded) RSA maths stays in rsa_core.py, so it can be
shown separately and attacked in the RSA Heist challenges.
"""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding as lib_padding
from cryptography.hazmat.primitives.asymmetric import rsa


def oaep_padding():
    """RSA-OAEP settings: SHA-256 for the hash and for MGF1."""
    return lib_padding.OAEP(
        mgf=lib_padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def pss_padding():
    """RSA-PSS settings: SHA-256 for the hash and for MGF1, random salt."""
    return lib_padding.PSS(
        mgf=lib_padding.MGF1(algorithm=hashes.SHA256()),
        salt_length=lib_padding.PSS.MAX_LENGTH,
    )


def to_library_public_key(public_key):
    """Convert our {'n', 'e'} dictionary into a cryptography public key."""
    return rsa.RSAPublicNumbers(public_key["e"], public_key["n"]).public_key()


def to_library_private_key(private_key):
    """Convert our private dictionary into a cryptography private key."""
    public_numbers = rsa.RSAPublicNumbers(private_key["e"], private_key["n"])
    numbers = rsa.RSAPrivateNumbers(
        p=private_key["p"],
        q=private_key["q"],
        d=private_key["d"],
        dmp1=private_key["dp"],
        dmq1=private_key["dq"],
        iqmp=private_key["qinv"],
        public_numbers=public_numbers,
    )
    return numbers.private_key()


def oaep_encrypt(public_key, data):
    """Encrypt bytes with RSA-OAEP. Output is random every time."""
    return to_library_public_key(public_key).encrypt(data, oaep_padding())


def oaep_decrypt(private_key, ciphertext):
    """Decrypt RSA-OAEP ciphertext. Raises ValueError if it is wrong."""
    return to_library_private_key(private_key).decrypt(ciphertext, oaep_padding())


def pss_sign(private_key, data):
    """Sign bytes with RSA-PSS and SHA-256."""
    return to_library_private_key(private_key).sign(data, pss_padding(), hashes.SHA256())


def pss_verify(public_key, data, signature):
    """Return True only if the RSA-PSS signature matches the data."""
    try:
        to_library_public_key(public_key).verify(
            signature, data, pss_padding(), hashes.SHA256()
        )
        return True
    except InvalidSignature:
        return False
