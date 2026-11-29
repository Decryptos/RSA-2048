"""Fixed offline regression controls, not a general factorisation benchmark."""
import json
import math
import time
import unittest

from cryptography.hazmat.primitives.asymmetric import rsa
from factor_engine import load_engine


def classify(n, result):
    """A miss is inconclusive; invalid output is a failure, not a finding."""
    if result is None:
        return "inconclusive"
    if type(result) is not int or not 1 < result < n or n % result:
        return "invalid_output"
    return "nontrivial_divisor_verified"


class BoundaryControls(unittest.TestCase):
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
        self.assertEqual(result * (n // result), n)
        print(json.dumps({"fixture": "fixed_toy_close_primes", "bits": n.bit_length(),
                          "method": "fermat", "steps_limit": 1000,
                          "elapsed_s": round(time.monotonic() - start, 6),
                          "outcome": status}), flush=True)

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
        print(json.dumps({"fixture": "ephemeral_local_rsa", "bits": n.bit_length(),
                          "method": "fermat", "steps_limit": 1000,
                          "elapsed_s": round(time.monotonic() - start, 6),
                          "outcome": status}), flush=True)
        # A verified divisor is a review event, not an automatic proof of key
        # recovery. Fail this regression rather than hide an unexpected result.
        self.assertEqual(status, "inconclusive",
                         "Unexpected divisor: review the local control independently")


if __name__ == "__main__":
    unittest.main(verbosity=2)
