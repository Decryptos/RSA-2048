import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from assessment_governance import authorize, assess, read_json


class GovernanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.allowed = self.root / "allowed"
        self.allowed.mkdir()
        self.artifact = self.allowed / "control.txt"
        self.artifact.write_bytes(b"synthetic defensive control")
        self.auth = dict(engagement_id="E1", operator="test", client="test",
                         written_auth_ref="synthetic SOW", scope=["file:" + str(self.allowed)],
                         valid_from="2020-01-01T00:00:00+00:00",
                         valid_until="2099-01-01T00:00:00+00:00")
        self.authorization = self.root / "authorization.json"
        self.authorization.write_text(json.dumps(self.auth))
        self.record = self.root / "record.json"
        self.metadata = dict(id="F1", category="alteration", observation="pass",
                             positive_control=True, negative_control=True,
                             evidence_sha256=hashlib.sha256(self.artifact.read_bytes()).hexdigest(),
                             elapsed_s=0.1)
        self.record.write_text(json.dumps(self.metadata))
        self.output = self.root / "reports"

    def test_accept_and_audit(self):
        p = assess(self.authorization, self.artifact, self.record, self.output)
        self.assertEqual(read_json(p)["verification"], "unverified")
        self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        events = [json.loads(line)["event"] for line in (self.output / "audit.jsonl").read_text().splitlines()]
        self.assertEqual(events, ["attempt", "scope_record_accepted", "review_completed", "review_saved"])

    def test_expired_blank_naive_and_network_scope(self):
        for changes in ({"valid_until":"2021-01-01T00:00:00+00:00"},
                        {"written_auth_ref":" "}, {"valid_from":"2020-01-01T00:00:00"},
                        {"scope":["host:localhost"]}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                authorize(dict(self.auth, **changes), self.artifact)

    def test_outside_and_symlink(self):
        other = self.root / "outside.txt"
        other.write_text("outside")
        link = self.allowed / "link"
        link.symlink_to(other)
        for path in (other, link):
            with self.assertRaises(ValueError):
                authorize(self.auth, path)

    def test_mismatched_evidence_rejected(self):
        self.artifact.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            assess(self.authorization, self.artifact, self.record, self.output)
        self.assertFalse((self.output / "F1.json").exists())
        self.assertIn("review_rejected", (self.output / "audit.jsonl").read_text())

    def test_path_traversal_id_rejected(self):
        self.record.write_text(json.dumps(dict(self.metadata, id="../bad")))
        with self.assertRaises(ValueError):
            assess(self.authorization, self.artifact, self.record, self.output)

    def test_no_overwrite(self):
        p = assess(self.authorization, self.artifact, self.record, self.output)
        before = p.read_bytes()
        with self.assertRaises(FileExistsError):
            assess(self.authorization, self.artifact, self.record, self.output)
        self.assertEqual(p.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
