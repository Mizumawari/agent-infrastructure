import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path
from agentinfra.gateway import authenticate,read_export,MAX_BYTES

class TestGateway(unittest.TestCase):
    def test_auth(self):
        token="x"*40
        clients={"dot":{"sha256":hashlib.sha256(token.encode()).hexdigest(),"exports":["status"]}}
        self.assertEqual(authenticate(clients,"Bearer "+token),"dot")
        self.assertIsNone(authenticate(clients,"Bearer "+"y"*40))
    def test_exports(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            path=root/"status.json"
            now=time.time()
            data={"schema":1,"sensitivity":"external-approved","generated_at":now,"data":{"ok":True}}
            path.write_text(json.dumps(data))
            self.assertEqual(read_export(root,"status",60,now),data)
            with self.assertRaises(ValueError):read_export(root,"status",60,now+61)
            with self.assertRaises(ValueError):read_export(root,"../status",60,now)
            path.write_text(json.dumps(dict(data,sensitivity="internal")))
            with self.assertRaises(ValueError):read_export(root,"status",60,now)
            path.write_bytes(b"x"*(MAX_BYTES+1))
            with self.assertRaises(ValueError):read_export(root,"status",60,now)
            path.unlink()
            (root/"secret").write_text(json.dumps(data))
            path.symlink_to(root/"secret")
            with self.assertRaises(OSError):read_export(root,"status",60,now)
