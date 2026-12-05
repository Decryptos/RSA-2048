"""Interactive offline RSA public-key inspection and owner backup verification."""

import argparse
import getpass
import hashlib
from pathlib import Path
import secrets
import sys

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption, Encoding, PrivateFormat, PublicFormat,
    load_pem_private_key, load_pem_public_key,
)

SIZES = {"1": 2048, "2": 3072, "3": 4096}
MAX_PEM_BYTES = 64 * 1024


def fingerprint(key):
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("Expected an RSA public key.")
    der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def inspect_public(pem, expected_bits):
    if len(pem) > MAX_PEM_BYTES:
        raise ValueError("Public key input too large.")
    key = load_pem_public_key(pem)
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("The submitted key is not RSA.")
    if key.key_size != expected_bits:
        raise ValueError(f"Selected {expected_bits} bits, but the key has {key.key_size} bits.")
    return key


def verify_backup(public_key, encrypted_pem, password):
    """Validate an existing encrypted owner backup, without exporting secrets."""
    if len(encrypted_pem) > MAX_PEM_BYTES:
        raise ValueError("Backup input too large.")
    if not password:
        raise ValueError("An encrypted backup and its password are required.")
    private_key = load_pem_private_key(encrypted_pem, password=password)
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError("Backup is not an RSA private key.")
    if private_key.public_key().public_numbers() != public_key.public_numbers():
        raise ValueError("Backup does not match the public key.")
    challenge = secrets.token_bytes(32)
    scheme = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    signature = private_key.sign(challenge, scheme, hashes.SHA256())
    public_key.verify(signature, challenge, scheme, hashes.SHA256())
    return True


def self_test(bits):
    """Generate a fresh key and verify an encrypted in-memory backup."""
    if bits not in SIZES.values():
        raise ValueError("Unsupported RSA size.")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    public_key = private_key.public_key()
    password = secrets.token_bytes(32)
    backup = private_key.private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(password)
    )
    del private_key
    return verify_backup(public_key, backup, password)


def read_pem():
    print("Paste the PEM public key, then enter a blank line:")
    lines = []
    total = 0
    while True:
        line = input().strip()
        if not line:
            break
        total += len(line) + 1
        if total > MAX_PEM_BYTES:
            raise ValueError("Public key input too large.")
        lines.append(line)
    return "\n".join(lines).encode("ascii")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--self-test", action="store_true",
                      help="Generate a fresh key and test encrypted backup restoration.")
    mode.add_argument("--verify-backup", type=Path,
                      help="Verify an existing encrypted PKCS8 owner backup.")
    args = parser.parse_args(argv)
    print("Select your RSA public-key size:")
    for option, bits in SIZES.items():
        print(f"  {option}. {bits} bits")
    try:
        expected_bits = SIZES.get(input("Choice (1, 2, or 3): ").strip())
        if expected_bits is None:
            raise ValueError("Choose 1, 2, or 3.")
        if args.self_test:
            if not self_test(expected_bits):
                raise ValueError("Backup restoration test failed.")
            print(f"PASS: RSA-{expected_bits} encrypted backup restored and signature verified.")
            print("Generated in memory; no private key exported. This is not cryptanalysis.")
            return 0

        public_key = inspect_public(read_pem(), expected_bits)
        print(f"RSA modulus size: {public_key.key_size} bits")
        print(f"Public exponent: {public_key.public_numbers().e}")
        print(f"SHA-256 public-key fingerprint (SPKI DER): {fingerprint(public_key)}")
        if args.verify_backup is not None:
            with args.verify_backup.open("rb") as stream:
                backup = stream.read(MAX_PEM_BYTES + 1)
            if len(backup) > MAX_PEM_BYTES:
                raise ValueError("Backup input too large.")
            password = getpass.getpass("Existing backup password: ").encode("utf-8")
            verify_backup(public_key, backup, password)
            print("PASS: Backup matches public key and signature verified.")
            print("No private key exported.")
        else:
            print("Prime generation and private-key custody require separate evidence.")
        print("Public-key inspection does not establish entropy quality or recover a private key.")
        return 0
    except (EOFError, ValueError, TypeError, UnsupportedAlgorithm, InvalidSignature, OSError):
        print("Validation failed: check the selected size, PEM format and backup credentials.",
              file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
