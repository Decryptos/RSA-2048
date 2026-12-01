import unittest
import tempfile
import os
from pathlib import Path
from unittest.mock import patch
from rsa_recovery import recover, wiener, shared_factor, roca_fingerprint, evidence_record


class RecoveryTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "POSIX mode bits required")
    def test_sensitive_output_is_private_and_no_overwrite(self):
        from decrypto import write_new
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plain.bin"
            with patch("builtins.input", return_value=str(path)):
                write_new(b"secret")
                with self.assertRaises(FileExistsError):
                    write_new(b"replacement")
            self.assertEqual(path.stat().st_mode & 0o077, 0)
            self.assertEqual(path.read_bytes(), b"secret")

    def test_evidence_omits_private_values(self):
        key = recover(3233, 17, seconds=1, peer_n=53 * 71)
        record = evidence_record(3233, 17, 1, key, 0.01, 53 * 71)
        self.assertEqual(record["status"], "recovered")
        self.assertTrue({"p", "q", "d", "n"}.isdisjoint(record))

    def test_expired_wiener_deadline(self):
        with self.assertRaises(TimeoutError):
            wiener(3233, 17, deadline=0)

    def test_normal_2048_bit_key_is_inconclusive_in_short_budget(self):
        from cryptography.hazmat.primitives.asymmetric import rsa
        public = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_numbers()
        result = recover(public.n, public.e, seconds=0.05)
        self.assertEqual(result["status"], "inconclusive")

    def test_roca_subgroup_screen_is_not_factorisation(self):
        # Algebraic positive: power of 65537, intentionally NOT an RSA key.
        self.assertTrue(roca_fingerprint(65537 ** 17))
        self.assertFalse(roca_fingerprint(3 * 5))
    def test_wiener_factors_verified(self):
        p, q, d = 1009, 1013, 5
        e = pow(d, -1, (p - 1) * (q - 1))
        self.assertEqual(set(wiener(p * q, e)), {p, q})

    def test_normal_public_exponent_is_not_a_small_d_result(self):
        self.assertIsNone(wiener(1009 * 1013, 65537))

    def test_shared_factor_and_negative_controls(self):
        self.assertEqual(shared_factor(53 * 61, 53 * 71), (53, 61))
        self.assertIsNone(shared_factor(53 * 61, 67 * 71))
        self.assertIsNone(shared_factor(53 * 61, 53 * 61))

    def test_real_integer_decryption_after_recovery(self):
        key = recover(3233, 17, seconds=1, peer_n=53 * 71)
        self.assertEqual(key["status"], "recovered")
        self.assertEqual(pow(2790, key["d"], key["n"]), 65)

    def test_rejects_invalid_budgets_and_exponent(self):
        for seconds in (0, -1, float("nan"), float("inf"), 61):
            with self.assertRaises(ValueError):
                recover(3233, 17, seconds)
        with self.assertRaises(ValueError):
            wiener(3233, 1)
