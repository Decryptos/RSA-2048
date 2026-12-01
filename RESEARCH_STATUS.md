# Research status - reviewed 25 November 2026

## Recovery method coordination

When a peer modulus is supplied, recovery first tries shared-prime GCD, then
Wiener if no factor candidate was found, then bounded factorisation. Without a
peer, GCD is skipped. The first candidate is independently checked before a
key is reported recovered. Evidence lists attempted stages and whether each
found a candidate; a candidate alone is not a verified recovery. The stages
share a cooperative time budget. Within bounded factorisation, the remaining
time is divided among the enabled Fermat, Pollard p-1, ECM, optional SIQS,
and Pollard-Brent stages; unused time is redistributed to later stages. Slices
are cooperative, so a single operation can overrun, and preprocessing or
previous factor splits can still leave no time for a stage. Slicing may reduce
the chance of a single method finishing compared with giving it the full budget.
Independent fixed demonstrations
of CRT faults, raw RSA oracles and nonce reuse have different inputs and are
not part of this automatic recovery pipeline.

## End-to-end recovery control

`python -m unittest -v test_recovery_end_to_end` generates disposable local
2048-bit keys, constructs a public peer modulus with an intentionally shared
prime, and then starts recovery from the first key's public PEM and the peer
modulus. It verifies both recovered factors against the original, reconstructs
the private key, decrypts an OAEP-SHA256 ciphertext, and verifies a PSS-SHA256
signature with the original public key. No private key is read from a PEM or
written to disk. The deliberately shared prime is essential to this positive
control; this is not a general RSA-2048 factoring result. A separate normally
generated key is expected to remain inconclusive within a short budget; that
negative control does not prove the key secure.

Recovery uses a shared cooperative deadline for shared-factor, Wiener,
factorisation and primality checks. The deadline is checked between operations;
it is not a hard process-level timeout and individual arithmetic operations can
overrun it. The workbench prints a versioned evidence record containing public
input fingerprints, parameters, elapsed time, outcome and verification summary;
it does not include private factors or plaintext. Fingerprints are SHA-256 of
the ASCII decimal modulus, not proof of provenance. Output files containing
plaintext are created exclusively with owner-only permissions requested where
the platform supports them.

Implementation status is explicit. Published research results are not claims that
this repository reproduces the experiments or breaks ordinary RSA-2048.

| Requested technique | Implemented here | Prerequisite / limitation |
|---|---|---|
| Small private exponent | General Wiener continued-fraction recovery, beyond the old fixed demo | Deliberately small d; this is NOT the lattice attack near N^0.287 |
| N^0.287 lattice recovery | Research reference only | Li et al. report a 2048-bit experiment taking about a month. No tested lattice implementation is included |
| Cache timing / partial-prime lattice recovery | Research reference only | Requires a vulnerable implementation and usable trace data; public n alone is insufficient |
| ROCA | Independent small-prime subgroup fingerprint screen | Match is not proof; confirm with official detector. No ROCA factoring engine |
| Fault injection | Existing synthetic CRT residue-fault lab integrated in menu | Not physical HSM modulus replacement; no hardware access or fault injector |
| September 2026 signature forgery | Research reference only; existing raw-RSA oracle lab is separate | Paper uses a raw oracle, 2^32 queries and 1380 core-years; no SNFS implementation or private-key extraction claim |
| AES / ChaCha20 failures | Actual nonce-reuse and integrity controls | Synthetic local fixtures; no full-round mathematical break |
| Empty AEAD ciphertext | High-level API regression for AES-GCM and ChaCha20-Poly1305 | Not a reproduction or audit of OpenSSL EVP_Cipher CVE-2026-75803 |
| ECDSA / DSA nonce reuse, DH downgrades | Catalogue only | No curve/discrete-log or protocol attack implementation |
| ML-KEM / ML-DSA / SLH-DSA / FN-DSA / HAWK | Catalogue only | No post-quantum implementation or key-recovery engine |
| MD5 / SHA-1 / SHA-2 / SHA-3 / BLAKE | Catalogue only | Hashes are not encryption; no general preimage recovery |

## Verified sources and corrections

- [Li et al., 2023](https://doi.org/10.1007/s10623-023-01295-5): practical small-d results under special key parameters. Wiener has a narrower range and must not be described as reproducing this result.
- [Cache-Timing Attacks on RSA Key Generation](https://researchportal.tuni.fi/en/publications/cache-timing-attacks-on-rsa-key-generation/): empirical roughly 27% success after collecting and processing side-channel traces; not a public-key-only break.
- [Original ROCA researchers](https://crocs.fi.muni.cz/public/papers/rsa_ccs17): hardware-library prime structure; original costs for affected 2048-bit keys were measured in CPU-years, not generally minutes. Official offline detector: https://github.com/crocs-muni/roca.
- [Shea et al., 2026](https://opencryptology.org/2026/2131): 1024-bit raw-oracle signature forgery, not general RSA decryption or private-key recovery.
- [Red Hat CVE-2026-75803 advisory](https://access.redhat.com/security/cve/cve-2026-75803): narrow empty-ciphertext EVP_Cipher API conditions; standard TLS and typical EVP_Decrypt workflows are unaffected according to the advisory.
- [Anthropic's report](https://www.anthropic.com/research/discovering-cryptographic-weaknesses): published 28 July 2026, not October. HAWK and reduced-round AES results do not imply full AES or standardized PQC are broken.
- [NIST IR 8547 final, October 2026](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf): federal high-value/high-impact system deadlines are 31 December 2030 for key establishment and 31 December 2031 for signatures; quantum-vulnerable public-key algorithms are deprecated after 2030 and disallowed under NIST standards after 2035. These dates are policy scope, not mathematical expiry dates.

Other corrections: SHA-1 collisions attack the hash used in a signature protocol,
not RSA factoring. SHA-1 does not have a general 112-bit preimage claim here.
ECDSA, EdDSA and DSA are signatures; DH/ECDH are key agreement. Shor attacks
factoring and discrete logs, not literally every asymmetric construction.
Quantum resource figures depend on the hardware/error-correction model.
Symmetric/hash algorithm approval is application- and standard-specific;
ChaCha20 and BLAKE are not automatically NIST-approved because they are widely used.
PQC key/signature sizes vary by parameter set (for example ML-KEM-1024 has a
1568-byte public key); a single size must not be assigned to an entire family.
