import json
import tempfile
import unittest
from pathlib import Path

from agentinfra import jev_batch as jb


def req(items, batch_id="b1"):
    return {"schema": jb.REQUEST_SCHEMA, "batch_id": batch_id, "items": items}


def ok_evaluator(calls):
    def evaluate(item):
        calls.append(item["item_id"])
        return {"status": "ok", "model": "jev-1.16.0",
                "answers": {"kind": {"choice": "result", "confidence": 0.9}},
                "latency_ms": 250.0, "input_tokens": 613}
    return evaluate


class JevBatchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = jb.State(Path(self.tmp.name) / "state")

    def tearDown(self):
        self.tmp.cleanup()

    def run_batch(self, doc, evaluate, **kw):
        kw.setdefault("pace_seconds", 0)
        return jb.process(doc, state=self.state, evaluate=evaluate, **kw)

    def test_ok_and_totals_no_body_echo(self):
        calls = []
        r = self.run_batch(req([{"item_id": "a", "text": "合成の報告です。"},
                                {"item_id": "b", "text": "別の合成報告。"}]),
                           ok_evaluator(calls))
        self.assertEqual(calls, ["a", "b"])
        self.assertEqual(r["totals"]["ok"], 2)
        self.assertEqual(r["totals"]["input_tokens"], 1226)
        self.assertNotIn("合成の報告", json.dumps(r, ensure_ascii=False))

    def test_idempotent_rerun_no_double_charge(self):
        calls = []
        doc = req([{"item_id": "a", "text": "x"}])
        self.run_batch(doc, ok_evaluator(calls))
        r = self.run_batch(doc, ok_evaluator(calls))
        self.assertEqual(calls, ["a"])  # cached final results, no re-charge
        self.assertEqual(r["totals"]["ok"], 1)

    def test_batch_id_reuse_different_content_refused(self):
        calls = []
        self.run_batch(req([{"item_id": "a", "text": "x"}]), ok_evaluator(calls))
        r = self.run_batch(req([{"item_id": "a", "text": "y"}]), ok_evaluator(calls))
        self.assertEqual(r["error"], "batch_id_reused_with_different_content")
        self.assertEqual(calls, ["a"])

    def test_validation_rejections(self):
        calls = []
        r = self.run_batch(req([
            {"item_id": "long", "text": "あ" * 4001},
            {"item_id": "sec", "text": "token=abcdefgh12345678"},
            {"item_id": "dup", "text": "x"},
            {"item_id": "dup", "text": "y"},
            {"item_id": "fine", "text": "通常の抜粋"},
        ]), ok_evaluator(calls))
        by_id = {i["item_id"]: i for i in r["items"]}
        self.assertEqual(by_id["long"]["error"], "text_too_long")
        self.assertEqual(by_id["sec"]["error"], "secret_tripwire")
        self.assertEqual(calls, ["dup", "fine"])
        self.assertEqual(r["totals"]["rejected"], 3)

    def test_daily_slice_stops_and_resumes_next_day(self):
        calls = []
        doc = req([{"item_id": f"i{n}", "text": "x"} for n in range(3)])
        r = self.run_batch(doc, ok_evaluator(calls), daily_slice=2)
        self.assertEqual(r["totals"]["ok"], 2)
        self.assertEqual(r["totals"]["pending"], 1)
        self.assertEqual(r["stopped"], "daily_research_slice_exhausted")
        import time as _t
        r2 = self.run_batch(doc, ok_evaluator(calls), daily_slice=2,
                            clock=lambda: _t.time() + 86400)
        self.assertEqual(r2["totals"]["ok"], 3)
        self.assertEqual(len(calls), 3)

    def test_transient_status_pending_not_cached(self):
        def flaky(item):
            return {"status": "rate_limited"}
        doc = req([{"item_id": "a", "text": "x"}, {"item_id": "b", "text": "y"}])
        r = self.run_batch(doc, flaky)
        self.assertEqual(r["totals"]["pending"], 2)
        calls = []
        r2 = self.run_batch(doc, ok_evaluator(calls))
        self.assertEqual(r2["totals"]["ok"], 2)

    def test_invalid_rate_stop(self):
        def invalid(item):
            return {"status": "invalid_response"}
        doc = req([{"item_id": f"i{n}", "text": "x"} for n in range(15)])
        r = self.run_batch(doc, invalid, daily_slice=50)
        self.assertEqual(r["stopped"], "invalid_rate_over_10pct")
        self.assertEqual(r["totals"]["called_this_run"], 10)
        self.assertEqual(r["totals"]["pending"], 5)

    def test_pacing_sleeps_between_calls(self):
        sleeps = []
        doc = req([{"item_id": "a", "text": "x"}, {"item_id": "b", "text": "y"}])
        jb.process(doc, state=self.state, evaluate=ok_evaluator([]),
                   pace_seconds=6.5, sleep=sleeps.append)
        self.assertEqual(len(sleeps), 1)
        self.assertAlmostEqual(sleeps[0], 6.5, delta=0.5)
        # pacing persists across invocations: immediate next batch also waits
        sleeps.clear()
        jb.process(req([{"item_id": "c", "text": "z"}], batch_id="b2"),
                   state=self.state, evaluate=ok_evaluator([]),
                   pace_seconds=6.5, sleep=sleeps.append)
        self.assertEqual(len(sleeps), 1)

    def test_error_field_429_is_pending_not_cached(self):
        def limited(item):
            return {"error": "rate_limited", "code": 429}
        doc = req([{"item_id": "a", "text": "x"}])
        r = self.run_batch(doc, limited)
        self.assertEqual(r["items"][0]["status"], "pending")
        calls = []
        r2 = self.run_batch(doc, ok_evaluator(calls))
        self.assertEqual(r2["totals"]["ok"], 1)

    def test_service_side_statuses_pending_not_finalised(self):
        # dry_run / missing_key / config / auth / upstream 5xx are not a verdict
        # on the item: the batch must stay resumable, not be cached as final.
        for status, code in [("dry_run", None), ("missing_key", None),
                             ("transport_config_error", None),
                             ("unauthorized", 401), ("http_error", 503),
                             ("http_error", 429), ("http_error", None),
                             ("something_new", None)]:
            with self.subTest(status=status, code=code):
                state = jb.State(Path(self.tmp.name) / f"s-{status}-{code}")
                doc = req([{"item_id": "a", "text": "x"},
                           {"item_id": "b", "text": "y"}])
                seen = []

                def down(item):
                    seen.append(item["item_id"])
                    return {"status": status, "code": code} if code else {"status": status}
                r = jb.process(doc, state=state, evaluate=down, pace_seconds=0)
                self.assertEqual(seen, ["a"])  # stops after the first one
                self.assertEqual(r["totals"]["pending"], 2)
                self.assertEqual(r["stopped"], status)
                calls = []
                r2 = jb.process(doc, state=state, evaluate=ok_evaluator(calls),
                                pace_seconds=0)
                self.assertEqual(calls, ["a", "b"])
                self.assertEqual(r2["totals"]["ok"], 2)

    def test_upstream_4xx_and_blocked_are_final(self):
        for resp in [{"status": "http_error", "code": 400},
                     {"status": "blocked"}, {"status": "invalid_request"}]:
            with self.subTest(resp=resp):
                state = jb.State(Path(self.tmp.name) / f"f-{resp['status']}-{resp.get('code')}")
                doc = req([{"item_id": "a", "text": "x"}])
                r = jb.process(doc, state=state, evaluate=lambda i, r=resp: dict(r),
                               pace_seconds=0)
                self.assertEqual(r["items"][0]["status"], resp["status"])
                self.assertEqual(r["totals"]["pending"], 0)
                calls = []
                jb.process(doc, state=state, evaluate=ok_evaluator(calls),
                           pace_seconds=0)
                self.assertEqual(calls, [])  # cached, never re-charged

    def test_timeout_ambiguous_never_replays(self):
        def timeout(item):
            return {"status": "timeout"}
        doc = req([{"item_id": "a", "text": "x"}])
        r = self.run_batch(doc, timeout)
        self.assertEqual(r["items"][0]["error"], "ambiguous_inflight")
        calls = []
        r2 = self.run_batch(doc, ok_evaluator(calls))
        self.assertEqual(calls, [])
        self.assertEqual(r2["items"][0]["error"], "ambiguous_inflight")

    def test_corrupt_state_fails_closed(self):
        (Path(self.tmp.name) / "state" / "daily.json").write_text("{broken")
        calls = []
        r = self.run_batch(req([{"item_id": "a", "text": "x"}]),
                           ok_evaluator(calls))
        self.assertEqual(calls, [])
        self.assertEqual(r["error"], "state_corrupt_fail_closed")

    def test_tripwire_ref_and_api_key(self):
        calls = []
        r = self.run_batch(req([
            {"item_id": "a", "text": "通常", "ref": "api_key=abcdefgh1234"},
            {"item_id": "b", "text": "api_key = abcdefgh1234"},
        ]), ok_evaluator(calls))
        self.assertEqual(calls, [])
        self.assertEqual(r["totals"]["rejected"], 2)

    def test_bad_schema(self):
        r = self.run_batch({"schema": "nope"}, ok_evaluator([]))
        self.assertEqual(r["error"], "bad_schema")


if __name__ == "__main__":
    unittest.main()
