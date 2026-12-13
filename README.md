# The RSA Heist: Digital Evidence Vault

A Number Theory and Cryptography project. Part one is a working RSA vault for text, files and digital signatures. Part two uses three deliberately weak RSA setups to show how the attacks work: the common modulus attack, the small public exponent attack and Wiener's attack.

This is for learning only. Do not use it to protect real data.

## Requirements

Python 3.10 or newer. Tested with Python 3.12, Streamlit 1.68 and cryptography 50.0.

## Installation

Open a terminal inside the `RSA_Heist` folder and run:

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Running

Run the tests. Each test prints PASS or FAIL:

```bash
python tests.py
```

Run each attack on its own. Each script prints the example values and the result:

```bash
python common_modulus.py
python small_exponent.py
python wiener_attack.py
```

Start the Streamlit frontend. Run this from inside the `RSA_Heist` folder so that the theme file is found:

```bash
streamlit run main.py
```

The browser opens at http://localhost:8501. The sidebar has every section: Home, RSA Encryption, File Encryption, Digital Signature, RSA Attacks and Testing.

## Files

| File | What it does |
|---|---|
| `rsa_core.py` | The RSA maths written by hand: Miller-Rabin primes, extended Euclid, modular inverse, key generation, raw encrypt and decrypt, CRT decryption and integer roots. |
| `padding.py` | Secure padding. RSA-OAEP for encryption and RSA-PSS for signatures, both from the `cryptography` library. It also converts our keys into the library's format. |
| `encryption.py` | Encrypts and decrypts text messages (UTF-8, OAEP, Base64). |
| `digital_signature.py` | Secure signatures with PSS, plus a textbook signature that uses our own maths. |
| `file_encryption.py` | Hybrid file encryption with AES-256-GCM, RSA-OAEP for the AES key, and passphrase-protected private key export. |
| `common_modulus.py` | Challenge 1: the common modulus attack. |
| `small_exponent.py` | Challenge 2: the small exponent (cube root) attack and the OAEP comparison. |
| `wiener_attack.py` | Challenge 3: Wiener's attack, plus a generator for weak keys. |
| `tests.py` | The test suite. Also used by the Testing page. |
| `main.py` | The Streamlit frontend. |
| `.streamlit/config.toml` | Light theme settings. |

## How the maths and the padding work together

The project keeps two layers apart on purpose.

The first layer is `rsa_core.py`. It makes the key numbers p, q, n, phi(n), e and d by hand, using Miller-Rabin to find primes and the extended Euclidean algorithm to find d. It also performs the raw operations c = m^e mod n and m = c^d mod n. Raw RSA has no padding, which is why it is insecure. The attacks use this layer, because they exploit exactly that weakness.

The second layer is `padding.py`. It takes the same keys and adds randomness before the RSA step, using RSA-OAEP for encryption and RSA-PSS for signatures. The padding is done by the `cryptography` library, because writing padding by hand is easy to get wrong. The library then performs the modular exponentiation with the key.

So the flow for the vault is: `rsa_core.py` creates the key, `padding.py` converts it and applies OAEP or PSS, and the library performs the RSA step. The textbook functions in `rsa_core.py` and `digital_signature.py` stay available so you can see the bare maths next to the padded version. The tests check that padding stops the cube root attack, and that CRT gives the same answer as ordinary decryption.

## The three attacks

The common modulus attack needs two ciphertexts of the same message, encrypted under the same n with exponents that share no common factor. The attacker finds s1 and s2 with s1 e1 + s2 e2 = 1 and computes c1^s1 c2^s2 mod n, which equals m. The fix is to never reuse n.

The small exponent attack needs e = 3 and a short message without padding. Because m^3 is smaller than n, the ciphertext is an exact cube, so the integer cube root gives the message. The fix is to use OAEP padding and a standard exponent such as 65537.

Wiener's attack needs a private exponent d below n^(1/4) / 3. The continued fraction of e/n contains k/d, which reveals phi(n), and then p and q follow from a quadratic equation. The fix is to generate keys with standard methods, which give a large d.

## Limitations

The keys are small on purpose so that the attacks finish quickly. The vault uses 2048-bit keys, but a real system should use a well-reviewed library with side-channel protection and proper key storage. The Streamlit app keeps keys in the browser session only, so they disappear when the session ends. Text messages are limited to about 190 bytes by OAEP. Files are limited to 5 MB in this demo.
