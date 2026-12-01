import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from rsa_local_assessment import assess


class LocalAssessmentTests(unittest.TestCase):
    def test_multiple_peers_shared_prime_duplicate_and_independent(self):
        first = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        independent = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        a, b = first.private_numbers(), independent.private_numbers()
        shared = rsa.RSAPublicNumbers(65537, a.p * b.q).public_key()
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for i, key in enumerate((first.public_key(), first.public_key(),
                                      independent.public_key(), shared)):
                path = Path(directory) / f"key{i}.pem"
                path.write_bytes(key.public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))
                paths.append(path)
            report = assess(paths[0], paths[1:], seconds=10)
        self.assertIn("duplicate", report["peer_comparisons"][0]["status"])
        self.assertIn("no nontrivial", report["peer_comparisons"][1]["status"])
        self.assertIn("nontrivial common divisor", report["peer_comparisons"][2]["status"])
        self.assertEqual(report["recovery"]["status"], "recovered")
        self.assertEqual(report["recovery"]["method"], "shared prime GCD")
        self.assertNotIn(str(a.p), json.dumps(report))
        self.assertNotIn(str(a.q), json.dumps(report))
        self.assertNotIn(str(a.d), json.dumps(report))
        self.assertIn("side channels", report["not_assessed"])

    def test_rejects_non_rsa_key_and_invalid_budget(self):
        key = ec.generate_private_key(ec.SECP256R1()).public_key()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ec.pem"
            path.write_bytes(key.public_bytes(serialization.Encoding.PEM,
                                             serialization.PublicFormat.SubjectPublicKeyInfo))
            with self.assertRaises(ValueError):
                assess(path, seconds=1)
            with self.assertRaises(ValueError):
                assess(path, seconds=float("nan"))


if __name__ == "__main__":
    unittest.main()
