# Decrypto - Interactive Cryptography Workbench

#Support Decrypto — Independent Cybersecurity Research

#I’m seeking voluntary donations to support my cybersecurity education, independent research and open-source development.

#All contributions are appreciated, regardless of size.

#Monero (XMR) donation address:

83hGas5eucvPevja4ZPpnd75iqnj1GivYeJSLjdGpAPMA41VF9YnkrDBo6U1vJvnCgV6TF2bdwvfXTNqg9RAaSCjFmoMkyF

#Thank you for supporting my journey.
## Dual-use security disclaimer and misuse risk

**This repository contains functional cryptographic analysis and key-reconstruction code, not just theoretical demonstrations.** A malicious operator could misuse existing functionality against vulnerable cryptographic material without the owner's consent.

Potential consequences, conditional on the presence of an exploitable weakness or access to sensitive material, include:

- **Disclosure:** unauthorised recovery of vulnerable RSA private-key material or exposure of protected data where the compromised key permits decryption.
- **Alteration and impersonation:** forged signatures or impersonation where a compromised key is trusted for signing or authentication.
- **Disruption:** computational resource consumption from repeated analysis, or operational interruption following key compromise and emergency revocation.
- **Destruction:** downstream loss of data or availability if a separate compromise grants destructive privileges. The repository does not itself implement destructive operations.

The workbench includes bounded analysis, weak-key checks, key reconstruction and local cryptographic exercises. Some legacy entry points can expose sensitive values in terminal output. Operator-declared authorisation and offline operation are not technical guarantees against misuse. Lab demonstrations are not evidence that a production system is vulnerable.

**Capability boundary:** No verified general-purpose method for recovering securely generated RSA-2048, RSA-3072 or RSA-4096 private keys from public keys is demonstrated by this repository. A failed or timed-out analysis is inconclusive. No sector-wide compromise, successful unauthorised attack or real-world victim impact is claimed.

Use only owned or explicitly authorised material. Do not publish recovered secrets or decrypted data. If a weakness is confirmed, notify the affected owner privately and coordinate remediation, including key rotation or revocation where appropriate. See [SECURITY.md](SECURITY.md) for reporting guidance.



## Interactive workbench

```sh
python -m pip install -r requirements.txt
python decrypto.py
```

The menu combines bounded factorisation, verified Wiener/shared-prime key recovery,
textbook integer decryption after recovery, genuine RSA-OAEP-SHA256 file decryption
with a supplied or recovered private key, PEM/DER public key and X.509 certificate
parsing, and the existing RSA/AES labs. New AES-CTR/ChaCha20 nonce-reuse labs have
fresh-nonce controls. AES-GCM/ChaCha20-Poly1305 controls cover empty messages,
modified tags and incorrect associated data. Certificate parsing is not trust validation.
Private factors stay in memory; output files are created without overwriting existing files.
For shared-prime recovery, the optional peer input accepts a local RSA public
key or X.509 certificate in PEM/DER format, or a decimal modulus. A shared-prime
match requires two distinct moduli with a nontrivial common factor.

For an offline report across a small set of public keys, run:

```sh
python rsa_local_assessment.py public.pem --peer peer1.pem --peer peer2.pem --seconds 5
```

This compares up to 32 locally supplied peer keys, screens for the ROCA
fingerprint and invokes the existing bounded recovery pipeline. The JSON report
omits private factors and plainly lists unassessed conditions. A duplicate
modulus is distinguished from a nontrivial common factor. A screen or failed
recovery is not a proof of security; a recovery depends on an applicable
weakness. The time budget covers recovery, not key parsing or peer comparisons.

Run a single lab with `python decrypto.py --lab nonce` or `--lab oaep`.
See [DECRYPTION_METHODS.md](DECRYPTION_METHODS.md) for the algorithm map and
[RESEARCH_STATUS.md](RESEARCH_STATUS.md) for research prerequisites and implementation gaps.
The legacy factorisation CLI below remains available unchanged. Statements about
that CLI not decrypting do not apply to the new workbench.

An offline Python laboratory implementation of classical integer-factorisation methods for learning and controlled exercises with arbitrary-precision integers. It implements the algorithms directly; it is not a simulator.

Use data you own or are explicitly authorised to assess. Factoring a weak RSA modulus may expose encrypted data or enable forged signatures. The local OAEP exercise decrypts with the lab private key; the factorisation CLI does not decrypt messages or recover a normal RSA-2048 private key.

## What it does

The command-line factorisation program accepts one decimal integer and tries a bounded sequence of methods:

- Small-prime elimination
- Miller-Rabin primality testing
- Fermat factorisation
- Pollard p-1, stage one
- Basic affine elliptic-curve factorisation, stage one
- Pollard-Brent

The factorisation CLI uses only the Python standard library. It has no network scanning, public-key or certificate parsing, private-key derivation, or decryption. The separate lab guide uses OpenSSL with a locally generated private key to demonstrate real RSA-OAEP encryption and decryption.

## Hands-on RSA lab

See [LAB_GUIDE.md](LAB_GUIDE.md) for an end-to-end local exercise: generate a standards-size RSA-2048 key pair, encrypt and decrypt a short message with RSA-OAEP, then try the factoriser on the public modulus. The decryption uses the private key already generated for the exercise; it is distinct from recovering a private key by factoring.

## Important limits

- The default input-size ceiling is **2056 bits**. This only limits the size of an accepted integer; it does not mean the program can factor every integer of that size.
- The default time budget is **10 seconds**.
- The default Fermat, Pollard p-1, and ECM settings are deliberately bounded. Pollard-Brent runs only until the time budget expires.
- The implementation does not include the General Number Field Sieve or an optimized production ECM engine. It is not expected to factor properly generated, balanced RSA-2048 moduli.
- Factors larger than 64 bits are reported as *probable primes*, not formally proven primes.
- A deterministic `--seed` is for reproducing laboratory runs only; it must not be used for cryptographic key generation.

A 2048-bit input can still be factored quickly when it is deliberately weak-for example, when it contains a very small factor. That demonstrates a weakness in the input, not that balanced RSA-2048 is breakable.

## Quick start

Requires Python 3.8 or later; there are no third-party dependencies.

```sh
python Main 3233
```

Expected output:

```text
3233 = 53 * 61
Verification: True
```

The input is a decimal integer. For example, the following uses a shorter time budget and raises the input-size limit:

```sh
python Main 3233 --seconds 5 --max-bits 2056
```

Run the test suite with:

```sh
python -m unittest test_factorisation.py
```


## Interactive public-key factorisation lab

For **locally generated or explicitly authorised RSA keys only**, install the
`cryptography` package and run:

```sh
python -m pip install cryptography
python public_key_lab.py --public-key rsa2048-lab-public.pem --seconds 10
```

For Buchanan's `getPrime(bits)` example with `bits=1024`, the two primes are
1024 bits **each**, while their product `n` is 2047 or 2048 bits. The CLI
therefore defaults to `--prime-bits 1024` and `--max-bits 2056`.
`--prime-bits` is an expected size for reporting and consistency checking;
it cannot reveal or verify the actual prime sizes without factoring `n`.

Omit `--public-key` to paste a PEM-encoded RSA public key when prompted.
The tool extracts the RSA modulus (`n`) and public exponent (`e`), attempts
factorisation using the existing bounded engine, prints verified candidate
prime factors if found, then asks whether to reconstruct the private key.
When reconstruction succeeds, it prints the private exponent `d` to the
terminal but does not save or export a private-key file. Treat terminal
output as sensitive. Do not run the command on someone else's keys without
explicit authorisation.

**Important:** The ordinary outcome for a properly generated RSA-2048 key
is that the program does *not* find its two prime factors within the budget.
A timeout proves neither security nor vulnerability. The separate OAEP lab
uses an already-known private key, not an RSA breakthrough.

Run offline tests with:

```sh
python -m unittest -v test_public_key_lab.py
```


## Selectable 2048-, 3072-, and 4096-bit textbook RSA generator

The offline `rsa_keygen_lab.py` script adapts Buchanan's prime-generation
demonstration. The selected size refers to **total modulus bits**, not bits
per prime: 2048 uses two 1024-bit primes, 3072 uses two 1536-bit primes, and
4096 uses two 2048-bit primes. The generator enforces the requested actual
modulus length, distinct primes, and invertibility of exponent 65537.

Install PyCryptodome and choose a size:

```sh
python -m pip install pycryptodome
python rsa_keygen_lab.py Hello 2048
python rsa_keygen_lab.py Hello 3072
python rsa_keygen_lab.py Hello 4096
```

To print sensitive private factors and exponent in a **private offline lab**
only, add `--show-private`. By default only public numbers, raw ciphertext,
decrypted plaintext and the verification outcome are printed. This is
**textbook RSA without secure padding**, suitable for demonstration only,
not production encryption and not a public-key factorisation attack.

```sh
python -m unittest -v test_rsa_keygen_lab.py
```

## Offline chosen-ciphertext attack lab

`chosen_ciphertext_lab.py` demonstrates the multiplicative malleability of
**textbook RSA** with a fixed local key (n=3233, e=17). The attacker modifies
a ciphertext by multiplying by `r**e mod n`, obtains the raw decrypted
integer from a **simulated** vulnerable oracle, and unblinds it using the
modular inverse of `r`. The expected recovered plaintext is 65.

```sh
python chosen_ciphertext_lab.py
python -m unittest -v test_chosen_ciphertext_lab.py
```

Expected known-vector values: ciphertext 2790, modified ciphertext 1258,
oracle response 455, recovered plaintext 65, verified True.

This is **plaintext recovery from a deliberately vulnerable raw RSA oracle**,
not recovery of the RSA private key, not factorisation of RSA-2048/3072/4096,
and not a demonstration against OAEP or any external service. The lab
performs no network activity.

## Three-way RSA oracle comparison

Run the offline comparison with locally generated RSA keys and OAEP-SHA256:

```sh
python -m pip install cryptography
python oracle_comparison_lab.py --bits 2048 --trials 8
python oracle_comparison_lab.py --bits 3072 --trials 8
python oracle_comparison_lab.py --bits 4096 --trials 8
python -m unittest -v test_oracle_comparison_lab.py
```

The lab contrasts (1) one-query plaintext recovery from a simulated raw
textbook-RSA decryption oracle, (2) a deliberately leaky boundary classifier
relevant to Manger-style attacks, and (3) rejection of modified ciphertexts
by RSA-OAEP-SHA256. The boundary classifier is **not** a complete Manger
plaintext-recovery implementation. OAEP rejection is **not** a constant-time
or comprehensive side-channel audit. No external services are contacted.
The 2048-bit configuration and four regression tests were verified locally;
3072- and 4096-bit configurations are supported but not yet independently
executed in that verification.

## Offline RSA-CRT single-branch fault lab

`crt_fault_lab.py` demonstrates a synthetic Bellcore-style RSA-CRT
signature fault against freshly generated **local** 2048-, 3072-, or
4096-bit RSA keys. It corrupts one CRT residue, checks that the faulty
signature fails public verification, recovers a nontrivial factor via
`gcd(s_fault**e - message, n)`, reconstructs a private exponent, and
checks decryption. A defensive signer verifies the CRT result before
release and rejects the fault.

```sh
python -m pip install cryptography
python crt_fault_lab.py --bits 2048
python crt_fault_lab.py --bits 3072
python crt_fault_lab.py --bits 4096
python -m unittest -v test_crt_fault_lab.py
```

All three key sizes and the 2048-bit regression test were run successfully
in the local isolated laboratory. This **does not** demonstrate inducing
faults in deployed implementations, recovering arbitrary public keys, or
factoring RSA moduli without a faulty signature. The lab does not contact
external systems or publish private key material.

## Responsible use

This project is intended for education, synthetic test cases, and controlled labs. Do not use it to investigate third-party keys or systems without explicit authorization. Treat any factorisation of a real key as a potential key compromise and follow the applicable disclosure process; do not publish recovered private material.

## Reuse

There is currently no license file in this repository. Ask the maintainer before reusing or redistributing the code.

## Validation and responsible use

See [validation guide](docs/validation.md), [security policy](SECURITY.md), [contributing guide](CONTRIBUTING.md), and [evidence-review governance](ASSESSMENT_GOVERNANCE.md). The dependency inventory does not run external engines. Laboratory results are not proof of general RSA security or breakage.
