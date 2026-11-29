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

    def test_fresh_process(self):
        result = fresh_process_check()
        self.assertEqual(result["status"], "pass")
        self.assertIn(result["process_method"], ("fork", "spawn"))


if __name__ == "__main__":
    unittest.main()
