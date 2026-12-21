import unittest
import tempfile
import os
from pathlib import Path
from unittest.mock import patch
from rsa_recovery import recover, wiener, shared_factor, roca_fingerprint, evidence_record


class RecoveryTests(unittest.TestCase):
    def test_shared_prime_short_circuits_other_methods(self):
        from factor_engine import load_engine
        with patch("rsa_recovery.wiener", side_effect=AssertionError("Wiener should not run")), \
             patch.object(load_engine(), "factor", side_effect=AssertionError("factor should not run")):
            result = recover(3233, 17, 1, peer_n=53 * 71)
        self.assertEqual(result["status"], "recovered")
        self.assertEqual(result["attempts"], [{"method": "shared prime GCD", "outcome": "candidate"}])

    def test_wiener_follows_shared_prime_miss(self):
        from factor_engine import load_engine
        p, q, d = 1009, 1013, 5
        e = pow(d, -1, (p - 1) * (q - 1))
        with patch.object(load_engine(), "factor", side_effect=AssertionError("factor should not run")):
            result = recover(p * q, e, 1, peer_n=53 * 71)
        self.assertEqual(result["status"], "recovered")
        self.assertEqual([a["outcome"] for a in result["attempts"]], ["no candidate", "candidate"])
        self.assertEqual(result["method"], "Wiener continued fractions")

    def test_factorisation_follows_other_misses(self):
        result = recover(3233, 17, 1, peer_n=67 * 71)
        self.assertEqual(result["status"], "recovered")
        self.assertEqual([a["method"] for a in result["attempts"]],
                         ["shared prime GCD", "Wiener continued fractions", "bounded factorisation"])
        self.assertEqual([a["outcome"] for a in result["attempts"]],
                         ["no candidate", "no candidate", "candidate"])
        record = evidence_record(3233, 17, 1, result, 0.01, 67 * 71)
        self.assertEqual(record["attempts"], result["attempts"])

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

    def test_rejects_boolean_and_fractional_moduli(self):
        with self.assertRaises(ValueError):
            recover(True, 17)
        with self.assertRaises(ValueError):
            recover(3233.0, 17)
        with self.assertRaises(ValueError):
            shared_factor(3233, True)

    def test_non_invertible_recovered_exponent_is_inconclusive(self):
        result = recover(3233, 3, seconds=1, peer_n=61 * 71)
        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(result["reason"],
                         "public exponent is not invertible for the recovered factors")
