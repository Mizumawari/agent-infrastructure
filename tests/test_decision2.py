import unittest
import urllib.error

from agentinfra import decision2

Q = {"m0000": {"type": "noul", "instructions": "保留すべきか？"}}
TEXT = "合成試験。m0000 許可済み。m0000 停止に変更。"


class Decision2Test(unittest.TestCase):
    def test_dry_run_no_network(self):
        def boom(*a):
            raise AssertionError("transport must not run")
        r = decision2.evaluate(TEXT, Q, transport=boom)
        self.assertEqual(r["status"], "dry_run")
        self.assertEqual(r["model"], "gemini-decision-2")

    def test_blocked_long_input_and_secret(self):
        self.assertEqual(decision2.evaluate("x" * 4001, Q)["status"], "blocked")
        self.assertEqual(
            decision2.evaluate("api_key=abc123", Q)["status"], "blocked")
        self.assertEqual(decision2.evaluate(TEXT, {})["status"], "blocked")
        self.assertEqual(
            decision2.evaluate(TEXT, {"q": {"type": "bogus"}})["status"], "blocked")

    def test_criteria_shapes(self):
        # Official Decisions API: choice criteria is a map, score is an array.
        bad_choice = {"q": {"type": "choice", "instructions": "x",
                            "options": ["a", "b"]}}
        self.assertEqual(decision2.evaluate(TEXT, bad_choice)["status"], "blocked")
        bad_score = {"q": {"type": "score", "instructions": "x",
                           "levels": ["low", "high"]}}
        self.assertEqual(decision2.evaluate(TEXT, bad_score)["status"], "blocked")
        ok = {"c": {"type": "choice", "instructions": "x",
                    "criteria": {"a": "A", "b": "B"}},
              "s": {"type": "score", "instructions": "x",
                    "criteria": ["low", "high"]}}
        self.assertEqual(decision2.evaluate(TEXT, ok)["status"], "dry_run")
        for bad_id in ("", " a", "a ", "a\tb"):
            bad = {"q": {"type": "choice", "instructions": "x",
                         "criteria": {bad_id: "A", "b": "B"}}}
            self.assertEqual(decision2.evaluate(TEXT, bad)["status"], "blocked")

    def test_missing_and_unusable_key(self):
        self.assertEqual(
            decision2.evaluate(TEXT, Q, send=True, env={})["status"], "missing_key")
        r = decision2.evaluate(TEXT, Q, send=True,
                               env={"GEMINI_API_KEY": "ここにキーを貼る"})
        self.assertEqual(r["status"], "transport_config_error")

    def test_ok_sanitizes(self):
        def fake(payload, key, timeout):
            self.assertEqual(payload["model"], "gemini-decision-2")
            self.assertIn("input", payload)
            return 200, {"model": "gemini-decision-2",
                         "answers": {"m0000": {"type": "noul", "noul": 0.91,
                                               "extra": "dropped"}},
                         "usage": {"total_input_tokens": 123}}
        r = decision2.evaluate(TEXT, Q, send=True,
                               env={"GEMINI_API_KEY": "test-key-123"}, transport=fake)
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["answers"], {"m0000": {"type": "noul", "noul": 0.91}})
        self.assertEqual(r["input_tokens"], 123)

    def test_invalid_response_and_http_error(self):
        def bad(payload, key, timeout):
            return 200, {"answers": {"other": {"type": "noul", "noul": 0.5}}}
        r = decision2.evaluate(TEXT, Q, send=True,
                               env={"GEMINI_API_KEY": "k"}, transport=bad)
        self.assertEqual(r["status"], "invalid_response")
        self.assertNotIn("answers", r)

        def http_err(payload, key, timeout):
            raise urllib.error.HTTPError(decision2.ENDPOINT, 429, "quota", {}, None)
        r = decision2.evaluate(TEXT, Q, send=True,
                               env={"GEMINI_API_KEY": "k"}, transport=http_err)
        self.assertEqual((r["status"], r["code"]), ("http_error", 429))

    def test_sanitize_rejects_unknown_choice_and_nonfinite_score(self):
        q_choice = {"c": {"type": "choice", "instructions": "x",
                          "criteria": {"a": "A", "b": "B"}}}
        r_bad = decision2.evaluate(
            TEXT, q_choice, send=True, env={"GEMINI_API_KEY": "k"},
            transport=lambda *_: (200, {"answers": {"c": {
                "type": "choice", "choice": "z", "confidence": 0.8}}}))
        self.assertEqual(r_bad["status"], "invalid_response")

        r_ok = decision2.evaluate(
            TEXT, q_choice, send=True, env={"GEMINI_API_KEY": "k"},
            transport=lambda *_: (200, {"answers": {"c": {
                "type": "choice", "choice": "a", "confidence": 0.8}}}))
        self.assertEqual(r_ok["status"], "ok")
        self.assertEqual(r_ok["answers"]["c"]["choice"], "a")

        q_score = {"s": {"type": "score", "instructions": "x",
                         "criteria": ["low", "high"]}}
        for bad_val in (float("nan"), float("inf"), float("-inf")):
            r_nan = decision2.evaluate(
                TEXT, q_score, send=True, env={"GEMINI_API_KEY": "k"},
                transport=lambda *_, v=bad_val: (200, {"answers": {"s": {
                    "type": "score", "score": v, "confidence": 0.8}}}))
            self.assertEqual(r_nan["status"], "invalid_response")

        r_score_ok = decision2.evaluate(
            TEXT, q_score, send=True, env={"GEMINI_API_KEY": "k"},
            transport=lambda *_: (200, {"answers": {"s": {
                "type": "score", "score": 0.75, "confidence": 0.9}}}))
        self.assertEqual(r_score_ok["status"], "ok")
        self.assertEqual(r_score_ok["answers"]["s"]["score"], 0.75)


if __name__ == "__main__":
    unittest.main()
