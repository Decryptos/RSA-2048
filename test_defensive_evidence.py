import unittest
from dataclasses import replace
from defensive_evidence import ControlRecord, review, summarize

BASE = ControlRecord("alteration", "pass", True, True, "a" * 64, 0.1)


class EvidenceTests(unittest.TestCase):
    def test_passing_controls(self):
        self.assertEqual(review(BASE)["status"], "pass")

    def test_failing_observation(self):
        self.assertEqual(review(replace(BASE, observation="fail"))["status"], "fail")

    def test_missing_or_failed_controls(self):
        for value in (False, None):
            self.assertEqual(review(replace(BASE, positive_control=value))["status"], "inconclusive")
            self.assertEqual(review(replace(BASE, negative_control=value))["status"], "inconclusive")

    def test_not_tested(self):
        self.assertEqual(review(replace(BASE, observation="not_tested"))["status"], "inconclusive")

    def test_invalid_inputs(self):
        for changes in ({"category": "other"}, {"observation": "maybe"},
                        {"elapsed_s": float("inf")}, {"elapsed_s": -1},
                        {"elapsed_s": True}, {"positive_control": 1},
                        {"evidence_sha256": "invalid"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                review(replace(BASE, **changes))

    def test_duplicate_category(self):
        with self.assertRaises(ValueError):
            summarize([BASE, replace(BASE, evidence_sha256="b" * 64)])

    def test_duplicate_evidence(self):
        with self.assertRaises(ValueError):
            summarize([BASE, replace(BASE, category="disclosure")])

    def test_no_universal_claim(self):
        result = summarize([BASE])
        self.assertEqual(result["outcomes"]["disclosure"], "not_tested")
        self.assertEqual(result["universal_immunity"], "not_established")


if __name__ == "__main__":
    unittest.main()
