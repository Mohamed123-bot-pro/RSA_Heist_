"""
Core RSA mathematics, written by hand.

Nothing here calls a ready-made RSA function. This file contains:
- Miller-Rabin primality test and random prime generation
- gcd, extended gcd, modular inverse, square-and-multiply
- key generation: p, q, n, phi(n), e, d
- raw ("textbook") RSA encryption and decryption
- CRT (Chinese Remainder Theorem) decryption
- integer roots (used by the attacks)

Raw RSA has NO padding, so it is insecure on its own.
padding.py adds secure padding (OAEP / PSS) on top of the same keys.
"""

import secrets
import time

DEFAULT_PUBLIC_EXPONENT = 65537
SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]


def gcd(a, b):
    """Greatest common divisor (Euclid's algorithm)."""
    while b != 0:
        a, b = b, a % b
    return a


def extended_gcd(a, b):
    """Return (g, x, y) with a*x + b*y = g = gcd(a, b)."""
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_x, x = x, old_x - quotient * x
        old_y, y = y, old_y - quotient * y
    return old_r, old_x, old_y


def mod_inverse(a, m):
    """Return x with a*x % m == 1. It only exists when gcd(a, m) == 1."""
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError("No modular inverse exists (gcd is not 1)")
    return x % m


def mod_pow(base, exponent, modulus):
    """Square-and-multiply: compute base^exponent mod modulus quickly."""
    result = 1
    base = base % modulus
    while exponent > 0:
        if exponent % 2 == 1:
            result = (result * base) % modulus
        base = (base * base) % modulus
        exponent = exponent // 2
    return result


def integer_root(x, k):
    """Largest whole number r with r**k <= x (found by binary search)."""
    low, high = 0, 1
    while high ** k <= x:
        high = high * 2
    while low < high:
        middle = (low + high + 1) // 2
        if middle ** k <= x:
            low = middle
        else:
            high = middle - 1
    return low


def is_probable_prime(n, rounds=30):
    """Miller-Rabin test. Returns False when n is certainly composite."""
    if n < 2:
        return False
    for small in SMALL_PRIMES:
        if n % small == 0:
            return n == small
    # Write n - 1 as 2^r * d with d odd
    d = n - 1
    r = 0
    while d % 2 == 0:
        d = d // 2
        r = r + 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2  # random a in [2, n-2]
        x = mod_pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        found_minus_one = False
        for _ in range(r - 1):
            x = mod_pow(x, 2, n)
            if x == n - 1:
                found_minus_one = True
                break
        if not found_minus_one:
            return False  # a is a witness that n is composite
    return True


def generate_prime(bits):
    """Try random odd numbers of the given size until one is prime."""
    while True:
        candidate = secrets.randbits(bits)
        candidate = candidate | (1 << (bits - 1)) | 1  # full size and odd
        if is_probable_prime(candidate):
            return candidate


def build_keys(p, q, e=DEFAULT_PUBLIC_EXPONENT):
    """
    Build an RSA key pair from two primes p and q.
    Returns (public_key, private_key) as plain dictionaries.
    """
    if p == q:
        raise ValueError("p and q must be different primes")
    if e < 3 or e % 2 == 0:
        raise ValueError("e must be an odd number, 3 or larger")
    if p < q:  # keep p as the bigger prime (needed by CRT)
        p, q = q, p
    n = p * q                      # modulus
    phi = (p - 1) * (q - 1)        # Euler's totient phi(n)
    if gcd(e, phi) != 1:
        raise ValueError("e must share no common factor with phi(n)")
    d = mod_inverse(e, phi)        # private exponent: e*d = 1 mod phi
    public_key = {"n": n, "e": e}
    private_key = {
        "n": n,
        "e": e,
        "d": d,
        "p": p,
        "q": q,
        "dp": d % (p - 1),         # used by CRT
        "dq": d % (q - 1),         # used by CRT
        "qinv": mod_inverse(q, p),  # used by CRT
    }
    return public_key, private_key


def generate_keys(bits=2048, e=DEFAULT_PUBLIC_EXPONENT):
    """Generate a fresh RSA key pair. Retries until gcd(e, phi) == 1."""
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits // 2)
        if p != q and gcd(e, (p - 1) * (q - 1)) == 1:
            return build_keys(p, q, e)


def check_in_range(x, n):
    """A raw RSA input must be a whole number between 0 and n - 1."""
    if not isinstance(x, int):
        raise ValueError("Input must be a whole number")
    if x < 0 or x >= n:
        raise ValueError("Input must be between 0 and n - 1")


def raw_encrypt(m, public_key):
    """Textbook RSA encryption: c = m^e mod n. No padding!"""
    check_in_range(m, public_key["n"])
    return mod_pow(m, public_key["e"], public_key["n"])


def raw_decrypt(c, private_key):
    """Textbook RSA decryption: m = c^d mod n."""
    check_in_range(c, private_key["n"])
    return mod_pow(c, private_key["d"], private_key["n"])


def crt_decrypt(c, private_key):
    """
    Decrypt with the Chinese Remainder Theorem (faster).
    Instead of one exponent of size d modulo n, it does two smaller
    exponentiations modulo p and modulo q, then combines the answers.
    """
    check_in_range(c, private_key["n"])
    p = private_key["p"]
    q = private_key["q"]
    m_p = mod_pow(c % p, private_key["dp"], p)
    m_q = mod_pow(c % q, private_key["dq"], q)
    h = (private_key["qinv"] * (m_p - m_q)) % p
    return m_q + h * q


def compare_decryption(c, private_key, repeats=20):
    """Decrypt c the ordinary way and the CRT way, and time both."""
    start = time.perf_counter()
    for _ in range(repeats):
        normal = raw_decrypt(c, private_key)
    normal_seconds = time.perf_counter() - start

    start = time.perf_counter()
    for _ in range(repeats):
        with_crt = crt_decrypt(c, private_key)
    crt_seconds = time.perf_counter() - start

    return {
        "normal_result": normal,
        "crt_result": with_crt,
        "same_result": normal == with_crt,
        "normal_ms": normal_seconds * 1000 / repeats,
        "crt_ms": crt_seconds * 1000 / repeats,
    }


def short(number):
    """Shorten a very long number for printing."""
    text = str(number)
    if len(text) <= 60:
        return text
    return text[:30] + "..." + text[-12:]
