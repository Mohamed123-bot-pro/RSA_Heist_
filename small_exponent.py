"""
Challenge 2: Small Public Exponent Attack

Setup (the weakness): e = 3 and the message is encrypted WITHOUT padding:
    c = m^3 mod n

The idea:
- If the message is short enough that m^3 < n, the "mod n" does nothing.
  So c = m^3 exactly, as a normal whole number.
- The attacker takes the integer cube root of c and gets m back.
- No key is needed. Only the public values c and e are used.

When it fails:
- If m^3 is larger than n, the "mod n" wraps around and the cube root is wrong.
- With proper padding (RSA-OAEP), the number that is encrypted is random and
  huge, so c is almost never a perfect cube. The attack finds nothing.
"""

from padding import oaep_encrypt
from rsa_core import generate_keys, integer_root, raw_encrypt, short


def small_exponent_attack(c, e=3):
    """Recover m from c = m^e, assuming m^e < n (no wrap-around)."""
    return integer_root(c, e)


def run_demo(bits=1024):
    """Show the attack on short and long messages, and against OAEP padding."""
    public_key, _ = generate_keys(bits, e=3)
    n = public_key["n"]

    # 1. Short message, no padding: the attack works
    short_message = b"Secret: meet at dawn"
    m_short = int.from_bytes(short_message, "big")
    c_short = raw_encrypt(m_short, public_key)
    root_short = small_exponent_attack(c_short, 3)
    recovered_short = root_short.to_bytes(len(short_message), "big")

    # 2. Longer message, no padding: m^3 > n, so the attack fails
    long_message = b"Long case file: " + b"transfer records and account numbers. " * 2
    m_long = int.from_bytes(long_message, "big")
    c_long = raw_encrypt(m_long, public_key)
    root_long = small_exponent_attack(c_long, 3)

    # 3. Short message WITH OAEP padding: the attack finds no cube root
    oaep_ciphertext = oaep_encrypt(public_key, short_message)
    c_oaep = int.from_bytes(oaep_ciphertext, "big")
    root_oaep = small_exponent_attack(c_oaep, 3)
    is_perfect_cube = root_oaep ** 3 == c_oaep
    attempt_bytes = root_oaep.to_bytes((root_oaep.bit_length() + 7) // 8, "big")

    return {
        "n": n,
        "e": 3,
        "original_message": short_message.decode("utf-8"),
        "c_short": c_short,
        "recovered_short": recovered_short.decode("utf-8", errors="replace"),
        "short_success": recovered_short == short_message,
        "long_message_length": len(long_message),
        "long_success": root_long == m_long,
        "c_oaep": c_oaep,
        "is_perfect_cube": is_perfect_cube,
        "oaep_attempt_hex": attempt_bytes[:16].hex(),
        "oaep_success": attempt_bytes == short_message,
    }


if __name__ == "__main__":
    result = run_demo()
    print("Small Public Exponent Attack (e = 3)")
    print("n =", short(result["n"]))
    print("Short message, no padding")
    print("  ciphertext c =", short(result["c_short"]))
    print("  original     :", result["original_message"])
    print("  recovered    :", result["recovered_short"])
    print("  attack succeeded:", result["short_success"])
    print("Long message, no padding")
    print("  attack succeeded:", result["long_success"], "(m^3 is bigger than n)")
    print("Same short message WITH OAEP padding")
    print("  c is a perfect cube:", result["is_perfect_cube"])
    print("  attack succeeded   :", result["oaep_success"])
