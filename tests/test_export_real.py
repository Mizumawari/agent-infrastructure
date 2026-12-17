import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import export_real as er  # noqa: E402

CATALOG = {
    "schema_version": 1, "generated_at": "2026-12-12T00:00:00Z",
    "boundary": "aggregates only", "summary": {"datasets": 1},
    "datasets": [{"id": "overseas/binance/trades/BTCUSDT", "location_class": "vm",
                  "venue": "binance", "kind": "trades", "symbol": "BTCUSDT",
                  "granularity": "tick", "format": "jsonl", "access": {"vm": "raw"},
                  "coverage": {"first_date": "2026-12-05", "last_date": "2026-12-11",
                               "missing_dates": [], "files": 7, "bytes": 123,
                               "records": {"value": 999}}}],
}
ROWS = [
    {"day": "2026-12-10", "lane": "H11", "strategy": "S-H11", "versionKey": "S-H11@v1",
     "trades": 29, "signals": 40, "episodes": 20, "status": "ok", "partialDay": False,
     "generatedAt": "2026-12-11T00:00:00Z", "netPnl": "-4.5", "winRate": 0.4},
    {"day": "2026-12-11", "lane": "H11", "strategy": "S-H11", "versionKey": "S-H11@v1",
     "trades": 19, "signals": 25, "episodes": 12, "status": "ok", "partialDay": True,
     "generatedAt": "2026-12-11T16:00:00Z", "netPnl": "-3.1", "winRate": 0.3},
]
BOTS = {"updated_at": "2026-12-11T09:42:00+09:00", "bots": [
    {"id": "muse", "name": "Muse", "role": "coord", "group": "coordination",
     "state": "working", "last_event": "2026-12-11T09:42:00+09:00",
     "current_task": "internal detail", "note": "internal"}]}
FACT = ("| binance Spot | BTCUSDT | 48859/86400 | 0.00/0.00/0.00 | "
        "845/473772/728281 | 36865/676 | 0/2 | no |\n")


class ExportRealTest(unittest.TestCase):
    def test_experiments_counts_only_no_pnl(self):
        data, t = er.build_experiments(ROWS)
        self.assertEqual(data["total_trades"], 48)
        self.assertNotIn("netPnl", str(data))
        self.assertNotIn("winRate", str(data))
        self.assertTrue(data["lanes"][0]["partial_last"])
        self.assertIsNotNone(t)

    def test_bots_allowlist(self):
        data, _ = er.build_bots(BOTS, ROWS)
        self.assertNotIn("current_task", str(data))
        self.assertNotIn("internal detail", str(data))
        self.assertEqual(data["paper_lanes"][0]["trades_last_day"], 19)

    def test_manifest_derived(self):
        data, _ = er.build_manifest(CATALOG)
        d = data["datasets"][0]
        self.assertEqual(d["files"], 7)
        self.assertEqual(d["last_date"], "2026-12-11")

    def test_features_parse(self):
        data, t = er.build_features(FACT, "2026-12-10")
        self.assertEqual(len(data["series"]), 1)
        self.assertEqual(data["series"][0]["valid_quotes"], 48859)
        self.assertEqual(data["series"][0]["shocks_up_down"], [0, 2])
        self.assertIsNotNone(t)

    def test_features_same_day_jst_evening_not_in_future(self):
        # 2026-12-13 22:00 JST == 2026-12-13T13:00:00Z (< 21:00:00Z).
        jst_evening = er._ts("2026-12-13T13:00:00Z")
        _, t = er.build_features(FACT, "2026-12-13", now=jst_evening)
        self.assertEqual(t, jst_evening)
        # Future fact_day still returns future timestamp so publish_bundle rejects it.
        _, future_t = er.build_features(FACT, "2026-12-14", now=jst_evening)
        self.assertGreater(future_t, jst_evening + 3600)
        # Even seconds before the FACT day starts (09:00 JST = 00:00Z), the
        # stamp must stay well in the future, not slip inside the validator's
        # clock-skew tolerance.
        just_before = er._ts("2026-12-13T23:59:58Z")
        _, t2 = er.build_features(FACT, "2026-12-14", now=just_before)
        self.assertGreater(t2, just_before + 3600)

    def test_catalog_preserves_int_kinds_archived_from_data_catalog(self):
        cat = dict(CATALOG)
        cat["datasets"] = [
            dict(CATALOG["datasets"][0], id="drive-archive/overseas",
                 location_class="drive", kind="archive",
                 kinds_archived=36, kinds_without_local_dataset=2)
        ]
        data, _ = er.build_catalog(cat)
        self.assertEqual(data["datasets"][0]["kinds_archived"], 36)
        self.assertEqual(data["datasets"][0]["kinds_without_local_dataset"], 2)

    def test_bundle_max_age_covers_cadence(self):
        import tempfile, os
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "x.md"), "w") as f:
            f.write("x")
        bundle = er.build_bundle(CATALOG, ROWS, BOTS, FACT, "2026-12-10",
                                 [("docs", d)])
        self.assertEqual(set(bundle), {"catalog", "manifest", "experiments",
                                       "bots", "features", "artifacts"})
        for name, entry in bundle.items():
            self.assertGreaterEqual(entry["max_age_s"], 86400, name)


if __name__ == "__main__":
    unittest.main()


class PublishBundleValidateTest(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        import publish_bundle as pb
        self.pb = pb

    def test_string_payload_rejected(self):
        with self.assertRaises(ValueError):
            self.pb.validate({"catalog": {"data": "/etc/passwd", "data_time": 1}})

    def test_missing_data_time_rejected(self):
        with self.assertRaises(ValueError):
            self.pb.validate({"catalog": {"data": {}, "data_time": None}})

    def test_unknown_export_rejected(self):
        with self.assertRaises(ValueError):
            self.pb.validate({"nope": {"data": {}, "data_time": 1}})

    def test_catalog_allowlist_strips_nested(self):
        dirty = dict(CATALOG)
        dirty["datasets"] = [dict(CATALOG["datasets"][0], note="secret-note",
                                  coverage=dict(CATALOG["datasets"][0]["coverage"],
                                                pnl=123))]
        data, _ = er.build_catalog(dirty)
        self.assertNotIn("secret-note", str(data))
        self.assertNotIn("pnl", str(data))

    def test_validate_accepts_int_kinds_archived(self):
        import time
        cat = dict(CATALOG)
        cat["datasets"] = [dict(CATALOG["datasets"][0],
                                kinds_archived=36,
                                kinds_without_local_dataset=2)]
        data, _ = er.build_catalog(cat)
        self.pb.validate({"catalog": {"data": data, "max_age_s": 86400, "data_time": time.time()}})
        bad = json.loads(json.dumps(data)) if "json" in dir() else copy_data(data)
        # null is the exporter's "absent/invalid" marker and must validate.
        null_data = copy_data(data)
        null_data["datasets"][0]["kinds_archived"] = None
        self.pb.validate({"catalog": {"data": null_data, "max_age_s": 86400, "data_time": time.time()}})
        bad["datasets"][0]["kinds_archived"] = {"smuggled": 1}
        with self.assertRaises(ValueError):
            self.pb.validate({"catalog": {"data": bad, "max_age_s": 86400, "data_time": time.time()}})


def copy_data(d):
    import json
    return json.loads(json.dumps(d))
