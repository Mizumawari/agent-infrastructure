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

    def test_bundle_max_age_covers_cadence(self):
        import tempfile, os
        d = tempfile.mkdtemp()
        open(os.path.join(d, "x.md"), "w").write("x")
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
