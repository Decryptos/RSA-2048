import unittest
from dataclasses import replace
from defensive_evidence import ControlRecord, review, summarize, review_artifact

BASE = ControlRecord("alteration", "pass", True, True, "a" * 64, 0.1)


class EvidenceTests(unittest.TestCase):
    def test_versioned_report_schema(self):
        self.assertEqual(review(BASE)["schema_version"], 1)
        self.assertEqual(summarize([BASE])["schema_version"], 1)
        self.assertEqual(review_artifact(BASE, b"test")["schema_version"], 1)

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


    def test_artifact_digest_match(self):
        from hashlib import sha256
        artifact = b"local defensive test record"
        record = replace(BASE, evidence_sha256=sha256(artifact).hexdigest())
        self.assertTrue(review_artifact(record, artifact)["digest_matches"])
        self.assertEqual(review_artifact(record, artifact)["status"], "pass")

    def test_artifact_digest_mismatch_is_inconclusive(self):
        result = review_artifact(BASE, b"changed bytes")
        self.assertFalse(result["digest_matches"])
        self.assertEqual(result["status"], "inconclusive")

    def test_artifact_requires_bytes(self):
        with self.assertRaises(TypeError):
            review_artifact(BASE, "not bytes")

    def test_artifact_size_limit(self):
        with self.assertRaises(ValueError):
            review_artifact(BASE, b"x" * (8 * 1024 * 1024 + 1))

if __name__ == "__main__":
    unittest.main()
