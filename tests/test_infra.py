import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from infra import Store,Conflict
class TestStore(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"db"
        self.s=Store(self.path)
    def test_heartbeat(self):
        with patch("infra.time.time",return_value=100):
            self.s.heartbeat({"id":"s","host":"h","kind":"collector","ttl":10})
            self.assertTrue(self.s.status()["services"][0]["fresh"])
        with patch("infra.time.time",return_value=111):
            self.assertFalse(self.s.status()["services"][0]["fresh"])
    def test_job(self):
        b={"id":"j","kind":"research","ref":"issue:1"}
        self.s.submit(b)
        self.s.submit(b)
        with self.assertRaises(Conflict):self.s.submit(dict(b,ref="issue:2"))
        job=self.s.claim({"worker":"w","kind":"research"})["job"]
        self.assertIsNone(self.s.claim({"worker":"x","kind":"research"})["job"])
        self.s=Store(self.path)
        with self.assertRaises(Conflict):self.s.finish({"id":"j","worker":"x","lease":job["lease"],"status":"done","result":"ref:2"})
        self.s.finish({"id":"j","worker":"w","lease":job["lease"],"status":"done","result":"ref:2"})
        self.assertEqual(self.s.job("j")["status"],"done")
    def test_expiry(self):
        with patch("infra.time.time",return_value=100):
            self.s.submit({"id":"j","kind":"r","ref":"x","max_attempts":2})
            first=self.s.claim({"worker":"a","kind":"r","seconds":10})["job"]
        with patch("infra.time.time",return_value=111):
            second=self.s.claim({"worker":"b","kind":"r","seconds":10})["job"]
            self.assertNotEqual(first["lease"],second["lease"])
            with self.assertRaises(Conflict):self.s.finish({"id":"j","worker":"a","lease":first["lease"],"status":"done","result":"x"})
        with patch("infra.time.time",return_value=122):
            self.assertEqual(self.s.status()["jobs"]["failed"],1)
