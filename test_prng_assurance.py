import unittest
from prng_assurance import source_policy, fresh_process_check


class TestPRNGAssurance(unittest.TestCase):
    def test_noncrypto_import_and_seed(self):
        self.assertEqual(source_policy("import random as r\nr.seed(1)"),
                         ["explicit_noncryptographic_seed", "noncryptographic_random_import"])

    def test_noncrypto_from_import(self):
        self.assertEqual(source_policy("from random import randint"),
                         ["noncryptographic_random_import"])

    def test_os_backed_source(self):
        self.assertEqual(source_policy("import secrets\nsecrets.token_bytes(32)"), [])

    def test_system_random_from_import(self):
        self.assertEqual(source_policy("from random import SystemRandom"), [])

    def test_comment_is_not_code(self):
        self.assertEqual(source_policy("# import random"), [])

    def test_aliased_seed_function(self):
        self.assertIn("explicit_noncryptographic_seed",
                      source_policy("from random import seed as s\ns(1)"))

    def test_seeded_constructor(self):
        self.assertEqual(source_policy("from random import Random as R\nrng = R(42)"),
                         ["explicit_noncryptographic_seed", "noncryptographic_random_import",
                          "noncryptographic_random_instance"])

    def test_instance_seed(self):
        self.assertIn("explicit_noncryptographic_seed",
                      source_policy("import random as r\nrng = r.Random()\nrng.seed(7)"))

    def test_unseeded_constructor(self):
        self.assertEqual(source_policy("from random import Random\nrng = Random()"),
                         ["noncryptographic_random_import", "noncryptographic_random_instance"])

    def test_system_random_instance(self):
        self.assertEqual(source_policy("from random import SystemRandom as R\nrng = R()"), [])

    def test_fresh_process(self):
        result = fresh_process_check()
        self.assertEqual(result["status"], "pass")
        self.assertIn(result["process_method"], ("fork", "spawn"))


if __name__ == "__main__":
    unittest.main()
