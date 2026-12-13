"""
Challenge 3: Wiener Attack

Setup (the weakness): the private exponent d is very small,
specifically d < n^(1/4) / 3.

Public values the attacker has: n and e.

The idea (Wiener, 1990):
- The key equation is   e*d - k*phi(n) = 1   for some whole number k.
  So  e/n  is very close to  k/d.
- When d is small enough, k/d is one of the continued-fraction convergents
  of e/n. The attack tries every convergent k/d.
- For each candidate, phi = (e*d - 1) / k. If it is a whole number, we can
  find p and q: they are the roots of  x^2 - (n - phi + 1)*x + n = 0.
- If p * q == n, the private key is broken.
"""

import math
import secrets

from rsa_core import build_keys, gcd, generate_prime, integer_root, mod_inverse, raw_decrypt, raw_encrypt, short


def convergents(a, b):
    """Yield the convergents num/den of the fraction a/b, one at a time."""
    num_prev, num = 0, 1
    den_prev, den = 1, 0
    x, y = a, b
    while y != 0:
        quotient = x // y
        num_prev, num = num, quotient * num + num_prev
        den_prev, den = den, quotient * den + den_prev
        yield num, den
        x, y = y, x - quotient * y


def wiener_attack(e, n):
    """
    Try every convergent k/d of e/n.
    Returns (p, q, d) when the private key is found, otherwise None.
    """
    for k, d in convergents(e, n):
        if k == 0 or (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1                 # this equals p + q
        discriminant = s * s - 4 * n    # this equals (p - q)^2
        if discriminant < 0:
            continue
        root = math.isqrt(discriminant)
        if root * root != discriminant or (s + root) % 2 != 0:
            continue
        p = (s + root) // 2
        q = (s - root) // 2
        if p > 1 and q > 1 and p * q == n:
            return p, q, d
    return None


def generate_weak_key(bits=1024):
    """
    Make a deliberately weak RSA key with a small private exponent d.
    d is chosen below n^(1/4) / 3, which is the condition for Wiener's attack.
    """
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits // 2)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        limit = integer_root(n, 4) // 3
        d = (secrets.randbelow(limit // 2) + limit // 2) | 1  # odd, below limit
        if d < limit and gcd(d, phi) == 1:
            e = mod_inverse(d, phi)
            return build_keys(p, q, e)


def run_demo(bits=1024):
    """Make a weak key, attack it with only (n, e), then check the recovered key."""
    public_key, private_key = generate_weak_key(bits)
    n = public_key["n"]
    e = public_key["e"]

    result = wiener_attack(e, n)
    if result is None:
        return {"success": False, "n": n, "e": e}
    p, q, d = result

    # Check the recovered key: encrypt with the public key, decrypt with the stolen d
    test_number = 987654321987654321
    ciphertext = raw_encrypt(test_number, public_key)
    decrypted = raw_decrypt(ciphertext, {"n": n, "d": d})

    return {
        "success": p * q == n and decrypted == test_number,
        "n": n,
        "e": e,
        "d_bits": d.bit_length(),
        "n_bits": n.bit_length(),
        "p": p,
        "q": q,
        "d": d,
        "true_d_matches": d == private_key["d"],
        "test_number": test_number,
        "decrypted_number": decrypted,
    }


if __name__ == "__main__":
    result = run_demo()
    print("Wiener Attack")
    print("n =", short(result["n"]))
    print("e =", short(result["e"]))
    print("d has", result["d_bits"], "bits, n has", result["n_bits"], "bits")
    if result["success"]:
        print("Recovered p =", short(result["p"]))
        print("Recovered q =", short(result["q"]))
        print("Recovered d =", short(result["d"]))
        print("Recovered d matches the real d:", result["true_d_matches"])
        print("Recovered key decrypts a test number:", result["decrypted_number"] == result["test_number"])
    print("Attack succeeded:", result["success"])
