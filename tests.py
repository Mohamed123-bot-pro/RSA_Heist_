"""
Tests for The RSA Heist project.

Run with:  python tests.py
Every test prints PASS or FAIL.
"""

import base64
import os
from functools import lru_cache

from common_modulus import common_modulus_attack, run_demo as run_common_modulus
from digital_signature import sign_message, textbook_sign, textbook_verify, verify_signature
from encryption import decrypt_text, encrypt_text
from file_encryption import decrypt_file_bytes, encrypt_file_bytes
from rsa_core import build_keys, crt_decrypt, generate_keys, mod_inverse, raw_decrypt, raw_encrypt
from small_exponent import run_demo as run_small_exponent
from wiener_attack import run_demo as run_wiener


@lru_cache(maxsize=1)
def vault_keys():
    """One 2048-bit key pair, made once and reused by the tests."""
    return generate_keys(2048)


@lru_cache(maxsize=1)
def other_vault_keys():
    """A second key pair, used to check that the wrong key is rejected."""
    return generate_keys(2048)


def expect_value_error(function, *arguments):
    """True when the call raises ValueError (a clean rejection of bad input)."""
    try:
        function(*arguments)
    except ValueError:
        return True
    return False


# ---------- Test 1: normal encryption and decryption ----------

def test_encrypt_decrypt_roundtrip():
    public_key, private_key = vault_keys()
    message = "The evidence is in folder 7."
    ciphertext = encrypt_text(public_key, message)
    assert ciphertext != message, "ciphertext should not look like the message"
    assert decrypt_text(private_key, ciphertext) == message, "decrypted text differs"
    raw_bytes = base64.b64decode(ciphertext)
    changed = base64.b64encode(bytes([raw_bytes[0] ^ 1]) + raw_bytes[1:]).decode("ascii")
    assert expect_value_error(decrypt_text, private_key, changed), "changed ciphertext was accepted"
    assert expect_value_error(decrypt_text, other_vault_keys()[1], ciphertext), "wrong key was accepted"


def test_raw_rsa_roundtrip():
    public_key, private_key = vault_keys()
    number = 123456789
    assert raw_decrypt(raw_encrypt(number, public_key), private_key) == number, "raw RSA roundtrip failed"


def test_crt_matches_ordinary_decryption():
    public_key, private_key = vault_keys()
    number = 9876543210
    c = raw_encrypt(number, public_key)
    assert crt_decrypt(c, private_key) == raw_decrypt(c, private_key) == number, "CRT result differs"


def test_file_encryption_roundtrip():
    public_key, private_key = vault_keys()
    original = os.urandom(20000)
    vault_file = encrypt_file_bytes(public_key, original)
    assert vault_file != original, "encrypted file should differ from the original"
    assert decrypt_file_bytes(private_key, vault_file) == original, "decrypted file differs"
    damaged = vault_file[:-1] + bytes([vault_file[-1] ^ 1])
    assert expect_value_error(decrypt_file_bytes, private_key, damaged), "modified file was accepted"
    assert expect_value_error(decrypt_file_bytes, other_vault_keys()[1], vault_file), "wrong key opened the file"


# ---------- Test 2: correct signature verifies ----------

def test_valid_signature_verifies():
    public_key, private_key = vault_keys()
    message = "Transfer approved by investigator A."
    signature = sign_message(private_key, message)
    assert verify_signature(public_key, message, signature), "valid signature was rejected"
    textbook = textbook_sign(private_key, message)
    assert textbook_verify(public_key, message, textbook), "textbook signature was rejected"


# ---------- Test 3: modified message detection ----------

def test_modified_message_detected():
    public_key, private_key = vault_keys()
    message = "Transfer approved by investigator A."
    signature = sign_message(private_key, message)
    assert not verify_signature(public_key, message + " (edited)", signature), "changed message was accepted"
    assert not verify_signature(public_key, message.replace("A", "B"), signature), "changed letter was accepted"
    textbook = textbook_sign(private_key, message)
    assert not textbook_verify(public_key, message.replace("A", "B"), textbook), "textbook: changed message accepted"


# ---------- Test 4: invalid signature detection ----------

def test_invalid_signature_rejected():
    public_key, private_key = vault_keys()
    other_public_key = other_vault_keys()[0]
    message = "Transfer approved by investigator A."
    signature = sign_message(private_key, message)
    flipped = bytes([signature[0] ^ 1]) + signature[1:]
    assert not verify_signature(public_key, message, flipped), "changed signature byte was accepted"
    assert not verify_signature(public_key, message, os.urandom(len(signature))), "random bytes were accepted"
    assert not verify_signature(other_public_key, message, signature), "signature from another key was accepted"
    assert not verify_signature(public_key, message, "not bytes"), "non-bytes signature was accepted"


# ---------- Test 5: invalid input handling ----------

def test_invalid_inputs_are_rejected():
    public_key, private_key = vault_keys()
    checks = {
        "empty message": expect_value_error(encrypt_text, public_key, "   "),
        "message too long": expect_value_error(encrypt_text, public_key, "x" * 500),
        "ciphertext not Base64": expect_value_error(decrypt_text, private_key, "not base64 !!!"),
        "ciphertext from random bytes": expect_value_error(
            decrypt_text, private_key, "AAAA" * 64
        ),
        "raw number too big": expect_value_error(raw_encrypt, public_key["n"] + 5, public_key),
        "signing a number": expect_value_error(sign_message, private_key, 12345),
        "e not coprime with phi": expect_value_error(build_keys, 61, 53, 4),
        "no modular inverse": expect_value_error(mod_inverse, 6, 9),
        "not a vault file": expect_value_error(decrypt_file_bytes, private_key, b"hello world"),
    }
    failed = [name for name, ok in checks.items() if not ok]
    assert not failed, "not rejected cleanly: " + ", ".join(failed)


# ---------- Challenges ----------

def test_common_modulus_attack_recovers_message():
    result = run_common_modulus()
    assert result["success"], "common modulus attack did not recover the message"


def test_common_modulus_needs_coprime_exponents():
    # gcd(3, 9) = 3, so the attack must refuse to run
    assert expect_value_error(common_modulus_attack, 3233, 3, 5, 9, 7), "gcd 3 and 9 was accepted"


def test_small_exponent_attack_recovers_short_message():
    result = run_small_exponent()
    assert result["short_success"], "cube root attack did not recover the short message"


def test_padding_defeats_small_exponent_attack():
    result = run_small_exponent()
    assert not result["oaep_success"], "cube root attack recovered an OAEP message"
    assert not result["is_perfect_cube"], "OAEP ciphertext was a perfect cube"


def test_wiener_attack_recovers_private_key():
    result = run_wiener()
    assert result["success"], "Wiener attack did not recover a working private key"


# ---------- Runner ----------

TESTS = [
    test_encrypt_decrypt_roundtrip,
    test_raw_rsa_roundtrip,
    test_crt_matches_ordinary_decryption,
    test_file_encryption_roundtrip,
    test_valid_signature_verifies,
    test_modified_message_detected,
    test_invalid_signature_rejected,
    test_invalid_inputs_are_rejected,
    test_common_modulus_attack_recovers_message,
    test_common_modulus_needs_coprime_exponents,
    test_small_exponent_attack_recovers_short_message,
    test_padding_defeats_small_exponent_attack,
    test_wiener_attack_recovers_private_key,
]


def run_test(test_function):
    """Run one test and return its name, result and details."""
    name = test_function.__name__.replace("test_", "").replace("_", " ").capitalize()
    try:
        test_function()
    except AssertionError as error:
        return {"name": name, "passed": False, "details": str(error)}
    except Exception as error:
        return {"name": name, "passed": False, "details": f"{type(error).__name__}: {error}"}
    return {"name": name, "passed": True, "details": "OK"}


def run_all_tests():
    """Run every test. Returns a list of result dictionaries."""
    return [run_test(test) for test in TESTS]


if __name__ == "__main__":
    results = run_all_tests()
    for result in results:
        status = "PASS" if result["passed"] else "FAIL"
        print(f"{status}  {result['name']}" + ("" if result["passed"] else f"  -> {result['details']}"))
    passed = sum(1 for result in results if result["passed"])
    print(f"\n{passed} of {len(results)} tests passed")
