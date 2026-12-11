"""Explicitly publish a reviewed JSON data export. Not an automatic sanitizer."""
import argparse
import json
import os
import tempfile
import time
from pathlib import Path

NAMES=("status","catalog","features","experiments","bots","manifest","artifacts")
def publish(root,name,source):
    if name not in NAMES:
        raise ValueError("unknown export")
    with open(source,"rb") as f:
        raw=f.read(2*1024*1024+1)
    if len(raw)>2*1024*1024:
        raise ValueError("input too large")
    data=json.loads(raw)
    raw=json.dumps({"schema":1,"sensitivity":"external-approved","generated_at":time.time(),"data":data},allow_nan=False).encode()
    if len(raw)>2*1024*1024:
        raise ValueError("export too large")
    fd,tmp=tempfile.mkstemp(dir=root,prefix=".export-")
    try:
        with os.fdopen(fd,"wb") as f:
            os.fchmod(f.fileno(),0o640)
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp,Path(root)/(name+".json"))
        d=os.open(root,os.O_DIRECTORY)
        try:os.fsync(d)
        finally:os.close(d)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--root",required=True)
    p.add_argument("--name",choices=NAMES,required=True)
    p.add_argument("--input",required=True)
    p.add_argument("--reviewed",action="store_true",required=True,help="operator confirms input is approved for external access")
    a=p.parse_args()
    publish(a.root,a.name,a.input)
