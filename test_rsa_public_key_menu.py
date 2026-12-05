import unittest
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat, PrivateFormat, BestAvailableEncryption,
)
from rsa_public_key_menu import inspect_public, fingerprint, self_test, verify_backup


class AssuranceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.pub = cls.key.public_key()
        cls.pem = cls.pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        cls.password = b"test-only-password"
        cls.backup = cls.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8,
                                           BestAvailableEncryption(cls.password))

    def test_all_sizes(self):
        for bits in (2048, 3072, 4096):
            with self.subTest(bits=bits):
                self.assertTrue(self_test(bits))

    def test_inspection(self):
        self.assertEqual(fingerprint(inspect_public(self.pem, 2048)), fingerprint(self.pub))

    def test_wrong_size(self):
        with self.assertRaises(ValueError):
            inspect_public(self.pem, 3072)

    def test_invalid_pem(self):
        with self.assertRaises(ValueError):
            inspect_public(b"not a key", 2048)

    def test_non_rsa(self):
        pem = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaises(ValueError):
            inspect_public(pem, 2048)

    def test_matching_backup(self):
        self.assertTrue(verify_backup(self.pub, self.backup, self.password))

    def test_wrong_password(self):
        with self.assertRaises(ValueError):
            verify_backup(self.pub, self.backup, b"wrong")

    def test_wrong_key(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with self.assertRaises(ValueError):
            verify_backup(other.public_key(), self.backup, self.password)

    def test_oversize_input(self):
        with self.assertRaises(ValueError):
            inspect_public(b"x" * 65537, 2048)


if __name__ == "__main__":
    unittest.main()
