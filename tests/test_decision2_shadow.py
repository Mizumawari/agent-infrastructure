import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agentinfra import decision2_shadow as ds

QUESTIONS = {"kind": {"type": "choice", "instructions": "classify",
                      "criteria": {"ok": "fine", "bad": "broken"}}}


class Decision2ShadowTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.tokens = os.path.join(self.dir, "tokens.json")
        self.audit = os.path.join(self.dir, "audit.jsonl")
        self.state = os.path.join(self.dir, "budget.json")

    def service(self, send=False, cap=50):
        return ds.Service(self.tokens, self.audit,
                          ds.Limits(10, cap, self.state), send)

    def test_token_roundtrip_and_auth(self):
        token = ds.create_token(self.tokens, "muse")
        tokens = ds.load_tokens(self.tokens)
        self.assertEqual(ds.authenticate(tokens, f"Bearer {token}"), "muse")
        self.assertIsNone(ds.authenticate(tokens, "Bearer " + "x" * 40))
        self.assertNotIn(token, Path(self.tokens).read_text())
        self.assertTrue(ds.revoke_token(self.tokens, "muse"))

    def test_dry_run_and_audit_hash_only(self):
        svc = self.service(send=False)
        code, obj = svc.evaluate("muse", {"text": "deploy ok", "questions": QUESTIONS,
                                          "ref": "r1"})
        self.assertEqual((code, obj["status"]), (200, "dry_run"))
        audit = Path(self.audit).read_text()
        self.assertNotIn("deploy ok", audit)
        self.assertNotIn("r1", json.loads(audit)["ref_sha256"])

    def test_blocked_not_charged(self):
        svc = self.service(send=True, cap=1)
        code, obj = svc.evaluate("muse", {"text": "x" * 5000, "questions": QUESTIONS})
        self.assertEqual(obj["status"], "blocked")
        self.assertEqual(svc.limits.count, 0)

    def test_daily_cap_persisted(self):
        svc = self.service(send=True, cap=1)
        ok = {"mode": "shadow", "provider": "gemini-decision-2",
              "model": "gemini-decision-2", "status": "ok", "answers": {},
              "input_tokens": 10, "latency_ms": 5}
        with mock.patch.object(ds.decision2, "evaluate", return_value=ok):
            self.assertEqual(svc.evaluate("muse", {"text": "a", "questions": QUESTIONS})[0], 200)
            code, obj = svc.evaluate("muse", {"text": "b", "questions": QUESTIONS})
            self.assertEqual((code, obj["error"]), (429, "daily_cap"))
        # counter survives restart
        self.assertEqual(ds.Limits(10, 1, self.state).count, 1)

    def test_corrupt_budget_state_fails_closed(self):
        Path(self.state).write_text("{broken")
        limits = ds.Limits(10, 50, self.state)
        self.assertEqual(limits.admit("muse"), "daily_cap")


if __name__ == "__main__":
    unittest.main()
