"""Fixed offline regression controls, not a general factorisation benchmark."""
import json
import time
import unittest

from cryptography.hazmat.primitives.asymmetric import rsa
from factor_engine import load_engine
from sympy import isprime


def classify(n, result):
    """A miss is inconclusive; invalid output is a failure, not a finding."""
    if result is None:
        return "inconclusive"
    if type(result) is not int or not 1 < result < n or n % result:
        return "invalid_output"
    return "nontrivial_divisor_verified"


def toy_decomposition_verdict(n, divisor):
    """Classify fixed-size educational results, never search for factors."""
    if type(n) is not int or not 2 <= n <= 65535:
        raise ValueError("Only small laboratory fixtures")
    if divisor is None:
        return "prime_input" if isprime(n) else "inconclusive"
    if type(divisor) is not int:
        return "invalid_output"
    if divisor in (1, n):
        return "trivial"
    if classify(n, divisor) != "nontrivial_divisor_verified":
        return "invalid_output"
    cofactor = n // divisor
    if isprime(divisor) and isprime(cofactor):
        return "complete_prime_pair"
    return "partial_split"


def toy_prime_pair_verified(n, divisor):
    """Verify complete decomposition only for tiny synthetic test fixtures."""
    return toy_decomposition_verdict(n, divisor) == "complete_prime_pair"


def stable_record(fixture, bits, outcome):
    return {"schema": 1, "fixture": fixture, "bits": bits,
            "method": "fermat", "steps_limit": 1000, "outcome": outcome}


class BoundaryControls(unittest.TestCase):
    def test_complete_prime_pair_vs_partial_split(self):
        self.assertTrue(toy_prime_pair_verified(3233, 53))
        self.assertFalse(toy_prime_pair_verified(105, 15))
        self.assertFalse(toy_prime_pair_verified(105, 3))
        self.assertFalse(toy_prime_pair_verified(91, 8))
        with self.assertRaises(ValueError):
            toy_prime_pair_verified(2**2047, 2)

    def test_toy_verdict_categories(self):
        cases = ((15, 3, "complete_prime_pair"), (45, 9, "partial_split"),
                 (105, 3, "partial_split"), (15, 0, "invalid_output"),
                 (15, -3, "invalid_output"), (15, 3.0, "invalid_output"),
                 (15, True, "invalid_output"), (15, 4, "invalid_output"),
                 (15, 1, "trivial"), (15, 15, "trivial"),
                 (97, None, "prime_input"), (15, None, "inconclusive"),
                 (49, 7, "complete_prime_pair"))
        for n, divisor, expected in cases:
            with self.subTest(n=n, divisor=divisor):
                self.assertEqual(toy_decomposition_verdict(n, divisor), expected)

    def test_carmichael_numbers_are_not_prime_inputs(self):
        for n in (561, 1105, 1729, 2465, 2821):
            with self.subTest(n=n):
                self.assertEqual(toy_decomposition_verdict(n, None), "inconclusive")

    def test_expired_cooperative_deadline(self):
        engine = load_engine()
        with self.assertRaises(engine.FactorisationTimeout):
            engine.fermat_factor(3233, 1000, time.monotonic() - 1)

    def test_stable_report_without_timing(self):
        expected = {"schema": 1, "fixture": "fixed_toy_close_primes",
                    "bits": 12, "method": "fermat", "steps_limit": 1000,
                    "outcome": "nontrivial_divisor_verified"}
        self.assertEqual(stable_record("fixed_toy_close_primes", 12,
                                      "nontrivial_divisor_verified"), expected)
        self.assertNotIn("elapsed_s", expected)

    def test_reject_invalid_outputs(self):
        for value in (0, 1, 91, 8, -7, 7.0, True):
            with self.subTest(value=value):
                self.assertEqual(classify(91, value), "invalid_output")
        self.assertEqual(classify(91, None), "inconclusive")

    def test_known_toy_positive_control(self):
        n = 53 * 61
        engine = load_engine()
        start = time.monotonic()
        result = engine.fermat_factor(n, 1000, start + 2)
        status = classify(n, result)
        self.assertEqual(status, "nontrivial_divisor_verified")
        self.assertIn(result, (53, 61))
        self.assertTrue(toy_prime_pair_verified(n, result))
        report = stable_record("fixed_toy_close_primes", n.bit_length(), status)
        report["elapsed_s"] = round(time.monotonic() - start, 6)
        print(json.dumps(report, sort_keys=True), flush=True)

    def test_generated_2048_control(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        n = key.public_key().public_numbers().n
        del key
        self.assertEqual(n.bit_length(), 2048)
        engine = load_engine()
        start = time.monotonic()
        result = engine.fermat_factor(n, 1000, start + 2)
        status = classify(n, result)
        self.assertNotEqual(status, "invalid_output")
        report = stable_record("ephemeral_local_rsa", n.bit_length(), status)
        report["elapsed_s"] = round(time.monotonic() - start, 6)
        print(json.dumps(report, sort_keys=True), flush=True)
        # A verified divisor is a review event, not an automatic proof of key
        # recovery. Fail this regression rather than hide an unexpected result.
        self.assertEqual(status, "inconclusive",
                         "Unexpected divisor: review the local control independently")


if __name__ == "__main__":
    unittest.main(verbosity=2)
