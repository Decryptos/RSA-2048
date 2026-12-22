"""Local RSA key/certificate parsing and genuine OAEP-SHA256 decryption."""
import math

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding


def parse_rsa_public(data):
    loaders = (serialization.load_pem_public_key, serialization.load_der_public_key,
               lambda b: x509.load_pem_x509_certificate(b).public_key(),
               lambda b: x509.load_der_x509_certificate(b).public_key())
    for loader in loaders:
        try:
            key = loader(data)
        except (ValueError, UnsupportedAlgorithm):
            continue
        if not isinstance(key, rsa.RSAPublicKey):
            raise ValueError("Expected an RSA public key or RSA certificate")
        return key
    raise ValueError("Invalid or unsupported PEM/DER RSA public key or X.509 certificate") from None


def oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def decrypt_oaep(key, ciphertext):
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("An RSA private key is required")
    if len(ciphertext) != (key.key_size + 7) // 8:
        raise ValueError("Ciphertext must be exactly one RSA block")
    return key.decrypt(ciphertext, oaep())


def recovered_key(result):
    if result.get("status") != "recovered":
        raise ValueError("No verified recovered key available")
    try:
        p, q, d, n, e = (result[k] for k in ("p", "q", "d", "n", "e"))
    except (KeyError, TypeError):
        raise ValueError("Incomplete recovered RSA key") from None
    values = (p, q, d, n, e)
    if any(isinstance(value, bool) or not isinstance(value, int) for value in values):
        raise ValueError("Recovered RSA key values must be integers")
    if p <= 1 or q <= 1 or p == q or p * q != n or n < 4:
        raise ValueError("Recovered RSA factors failed product and distinctness verification")
    lam = math.lcm(p - 1, q - 1)
    if not 1 < e < n or math.gcd(e, lam) != 1:
        raise ValueError("Recovered RSA public exponent is not valid")
    if d <= 0:
        raise ValueError("Recovered RSA private exponent is not positive")
    canonical_d = pow(e, -1, lam)
    if (e * d - 1) % lam != 0:
        raise ValueError("Recovered RSA private exponent failed inverse verification")
    if not all(pow(pow(message, e, n), canonical_d, n) == message
               for message in (0, 1, 2, n - 1)):
        raise ValueError("Recovered RSA key failed round-trip verification")
    try:
        return rsa.RSAPrivateNumbers(
            p, q, canonical_d,
            canonical_d % (p - 1),
            canonical_d % (q - 1),
            pow(q, -1, p),
            rsa.RSAPublicNumbers(e, n),
        ).private_key()
    except (TypeError, ValueError) as exc:
        raise ValueError("Recovered RSA key failed private-key validation") from exc


def known_key_demo():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    message = b"Decrypto real RSA-OAEP round trip"
    ciphertext = key.public_key().encrypt(message, oaep())
    return {"bits": key.key_size, "decrypted": decrypt_oaep(key, ciphertext).decode(),
            "verified": decrypt_oaep(key, ciphertext) == message,
            "method": "locally generated private key; no attack"}
