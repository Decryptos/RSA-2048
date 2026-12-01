"""Offline end-to-end controls; all generated keys are disposable lab fixtures."""
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from decrypto_crypto import decrypt_oaep, oaep, parse_rsa_public, recovered_key
from rsa_recovery import recover


class RecoveryEndToEndTests(unittest.TestCase):
    def test_shared_prime_fixture_recovers_2048_bit_key_from_public_pem(self):
        original = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        source = original.private_numbers()
        other_numbers = other.private_numbers()
        # Deliberately construct a second public modulus sharing a prime.
        peer_n = source.p * other_numbers.q
        self.assertNotEqual(peer_n, source.public_numbers.n)
        pem = original.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        public = parse_rsa_public(pem).public_numbers()
        result = recover(public.n, public.e, seconds=10, peer_n=peer_n)
        self.assertEqual(result["status"], "recovered")
        self.assertEqual(result["method"], "shared prime GCD")
        self.assertEqual(result["p"] * result["q"], public.n)
        self.assertEqual({result["p"], result["q"]}, {source.p, source.q})
        reconstructed = recovered_key(result)
        self.assertEqual(reconstructed.public_key().public_numbers(), public)
        message = b"local RSA recovery verification"
        ciphertext = original.public_key().encrypt(message, oaep())
        self.assertEqual(decrypt_oaep(reconstructed, ciphertext), message)
        signature = reconstructed.sign(message, padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH
        ), hashes.SHA256())
        original.public_key().verify(signature, message, padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH
        ), hashes.SHA256())

    def test_independent_generated_key_does_not_recover_within_budget(self):
        original = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = original.public_key().public_numbers()
        result = recover(public.n, public.e, seconds=0.2)
        self.assertEqual(result["status"], "inconclusive")
        self.assertNotIn("d", result)


if __name__ == "__main__":
    unittest.main()
