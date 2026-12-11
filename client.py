import argparse
import json
import os
import socket
import urllib.request
import shutil
import time

def call(path,body=None):
    url=os.environ.get("INFRA_URL","http://127.0.0.1:8765")
    if not (url.startswith("https://") or url.startswith("http://127.0.0.1:")):
        raise ValueError("use HTTPS or localhost tunnel")
    token=os.environ["INFRA_TOKEN"]
    req=urllib.request.Request(url.rstrip("/")+path,headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"},data=None if body is None else json.dumps(body).encode())
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):return None
    with urllib.request.build_opener(NoRedirect()).open(req,timeout=10) as response:
        return json.load(response)

def metrics():
    out={}
    try:
        out["load1"]=os.getloadavg()[0]
        with open("/proc/meminfo") as f:
            for line in f:
                k,v=line.split(":",1)
                if k in ("MemTotal","MemAvailable"):out[k+"_kib"]=int(v.split()[0])
    except OSError:pass
    out["disk_free_bytes"]=shutil.disk_usage("/").free
    return out

def main():
    p=argparse.ArgumentParser()
    p.add_argument("action",choices=["heartbeat","status"])
    p.add_argument("--id",default=socket.gethostname())
    p.add_argument("--loop",action="store_true")
    a=p.parse_args()
    while True:
        try:
            data=call("/v1/status") if a.action=="status" else call("/v1/heartbeat",{"id":a.id,"host":socket.gethostname(),"kind":"host","ttl":180,"metrics":metrics()})
            print(json.dumps(data),flush=True)
        except Exception as e:
            if not a.loop:raise
            print(type(e).__name__,flush=True)
        if not a.loop:return
        time.sleep(60)
if __name__=="__main__":main()
