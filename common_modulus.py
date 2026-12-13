"""
Challenge 1: Common Modulus Attack

Setup (the weakness): two users share the same modulus n but use different
public exponents e1 and e2. The same message m is encrypted for both:
    c1 = m^e1 mod n      c2 = m^e2 mod n

The idea:
- If gcd(e1, e2) = 1, the Extended Euclidean Algorithm finds whole numbers
  s1 and s2 with  s1*e1 + s2*e2 = 1.
- Then  m = c1^s1 * c2^s2 mod n.
  Check:  c1^s1 * c2^s2 = m^(s1*e1) * m^(s2*e2) = m^(s1*e1 + s2*e2) = m^1 = m.
- A negative power such as c1^-2 means (inverse of c1)^2 mod n.

Conditions needed: same n, same m, gcd(e1, e2) = 1.
The attacker only needs the public values n, e1, e2, c1, c2. No private key.
"""

from rsa_core import (
    build_keys,
    extended_gcd,
    gcd,
    generate_prime,
    mod_inverse,
    mod_pow,
    raw_encrypt,
    short,
)


def common_modulus_attack(n, e1, c1, e2, c2):
    """Recover m from two ciphertexts of the same m with a shared modulus n."""
    g, s1, s2 = extended_gcd(e1, e2)
    if g != 1:
        raise ValueError("The attack needs gcd(e1, e2) = 1")
    if s1 < 0:
        c1 = mod_inverse(c1, n)  # negative power = power of the inverse
        s1 = -s1
    if s2 < 0:
        c2 = mod_inverse(c2, n)
        s2 = -s2
    return (mod_pow(c1, s1, n) * mod_pow(c2, s2, n)) % n


def make_shared_modulus_keys(bits=512, e1=3, e2=65537):
    """Two public keys with the SAME n and different exponents (a weak setup)."""
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and gcd(e1, phi) == 1 and gcd(e2, phi) == 1:
            break
    public_1, private_1 = build_keys(p, q, e1)
    public_2, private_2 = build_keys(p, q, e2)
    return public_1, private_1, public_2, private_2


def run_demo(message="Evidence #42: the transfer was approved"):
    """Full attack: encrypt, attack, compare. Returns a dictionary of results."""
    public_1, _, public_2, _ = make_shared_modulus_keys()
    n = public_1["n"]
    message_bytes = message.encode("utf-8")
    m = int.from_bytes(message_bytes, "big")

    c1 = raw_encrypt(m, public_1)
    c2 = raw_encrypt(m, public_2)

    # Show the Bezout numbers the attack uses
    _, s1, s2 = extended_gcd(public_1["e"], public_2["e"])
    recovered_number = common_modulus_attack(n, public_1["e"], c1, public_2["e"], c2)
    recovered_message = recovered_number.to_bytes(len(message_bytes), "big").decode("utf-8")

    return {
        "n": n,
        "e1": public_1["e"],
        "e2": public_2["e"],
        "c1": c1,
        "c2": c2,
        "s1": s1,
        "s2": s2,
        "original_message": message,
        "recovered_message": recovered_message,
        "success": recovered_message == message,
    }


if __name__ == "__main__":
    result = run_demo()
    print("Common Modulus Attack")
    print("n  =", short(result["n"]))
    print("e1 =", result["e1"], " e2 =", result["e2"])
    print("c1 =", short(result["c1"]))
    print("c2 =", short(result["c2"]))
    print("s1 =", result["s1"], " s2 =", result["s2"])
    print("Original message :", result["original_message"])
    print("Recovered message:", result["recovered_message"])
    print("Attack succeeded :", result["success"])
