import argparse
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS services(
 id TEXT PRIMARY KEY, host TEXT NOT NULL, kind TEXT NOT NULL,
 ttl INTEGER NOT NULL, seen REAL NOT NULL, metrics TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS jobs(
 id TEXT PRIMARY KEY, kind TEXT NOT NULL, ref TEXT NOT NULL,
 priority INTEGER NOT NULL, status TEXT NOT NULL, attempts INTEGER DEFAULT 0,
 max_attempts INTEGER NOT NULL, created REAL NOT NULL, updated REAL NOT NULL,
 worker TEXT, lease TEXT, expires REAL, result TEXT);
CREATE INDEX IF NOT EXISTS jobs_ready ON jobs(status,kind,priority,created);
"""
class Conflict(Exception): pass
def ident(value):
    if not isinstance(value,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,100}",value):
        raise ValueError("invalid identifier")
    return value
def bounded(value, lo, hi):
    if type(value) is not int or not lo <= value <= hi:
        raise ValueError("invalid integer")
    return value
def ref(value):
    if not isinstance(value,str) or not 1<=len(value)<=2000:
        raise ValueError("invalid reference")
    return value
def obj(value):
    if not isinstance(value,dict):
        raise ValueError("expected object")
    return value
class Store:
    def __init__(self,path):
        self.path=path
        Path(path).parent.mkdir(parents=True,exist_ok=True)
        with self.tx() as db:
            db.executescript(SCHEMA)
    @contextmanager
    def tx(self):
        db=sqlite3.connect(self.path,timeout=5,isolation_level=None)
        db.row_factory=sqlite3.Row
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()
    def expire(self,db,now):
        db.execute("""UPDATE jobs SET status=CASE WHEN attempts>=max_attempts THEN 'failed' ELSE 'queued' END,
          worker=NULL,lease=NULL,expires=NULL,updated=? WHERE status='leased' AND expires<=?""",(now,now))
    def heartbeat(self,b):
        key=ident(b["id"]); host=ident(b["host"]); kind=ident(b["kind"])
        ttl=bounded(b.get("ttl",180),10,86400)
        metrics=json.dumps(obj(b.get("metrics",{})),allow_nan=False)
        if len(metrics)>8192:raise ValueError("metrics too large")
        now=time.time()
        with self.tx() as db:
            old=db.execute("SELECT host,kind FROM services WHERE id=?",(key,)).fetchone()
            if old and (old["host"],old["kind"])!=(host,kind):raise Conflict("service identity mismatch")
            if not old and db.execute("SELECT COUNT(*) FROM services").fetchone()[0]>=10000:raise Conflict("registry full")
            db.execute("""INSERT INTO services VALUES(?,?,?,?,?,?)
             ON CONFLICT(id) DO UPDATE SET ttl=excluded.ttl,seen=excluded.seen,metrics=excluded.metrics""",(key,host,kind,ttl,now,metrics))
        return {"id":key,"seen":now}
    def submit(self,b):
        key=ident(b["id"]); kind=ident(b["kind"]); target=ref(b["ref"])
        pri=bounded(b.get("priority",0),-100,100); limit=bounded(b.get("max_attempts",3),1,10)
        now=time.time()
        with self.tx() as db:
            old=db.execute("SELECT * FROM jobs WHERE id=?",(key,)).fetchone()
            if old:
                if tuple(old[k] for k in ("kind","ref","priority","max_attempts"))!=(kind,target,pri,limit):
                    raise Conflict("idempotency conflict")
                return {"id":key,"status":old["status"]}
            if db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]>=100000:raise Conflict("queue storage full")
            db.execute("INSERT INTO jobs(id,kind,ref,priority,status,max_attempts,created,updated) VALUES(?,?,?,?,'queued',?,?,?)",(key,kind,target,pri,limit,now,now))
        return {"id":key,"status":"queued"}
    def claim(self,b):
        worker=ident(b["worker"]); kind=ident(b["kind"]); duration=bounded(b.get("seconds",300),10,3600)
        now=time.time()
        with self.tx() as db:
            self.expire(db,now)
            row=db.execute("SELECT * FROM jobs WHERE status='queued' AND kind=? ORDER BY priority DESC,created,id LIMIT 1",(kind,)).fetchone()
            if not row:return {"job":None}
            token=secrets.token_urlsafe(24)
            db.execute("UPDATE jobs SET status='leased',worker=?,lease=?,expires=?,attempts=attempts+1,updated=? WHERE id=?",(worker,token,now+duration,now,row["id"]))
            return {"job":{"id":row["id"],"kind":kind,"ref":row["ref"],"lease":token,"expires":now+duration,"attempt":row["attempts"]+1}}
    def finish(self,b):
        key=ident(b["id"]); worker=ident(b["worker"]); token=ref(b["lease"])
        status=b["status"]
        if status not in ("done","retry","failed"):raise ValueError("invalid outcome")
        result=ref(b["result"])
        now=time.time()
        with self.tx() as db:
            row=db.execute("SELECT * FROM jobs WHERE id=?",(key,)).fetchone()
            if not row or row["status"]!="leased" or row["worker"]!=worker or row["lease"]!=token or row["expires"]<=now:
                raise Conflict("lease expired or invalid")
            if status=="retry":status="queued" if row["attempts"]<row["max_attempts"] else "failed"
            db.execute("UPDATE jobs SET status=?,result=?,worker=NULL,lease=NULL,expires=NULL,updated=? WHERE id=?",(status,result,now,key))
        return {"id":key,"status":status}
    def status(self):
        now=time.time()
        with self.tx() as db:
            self.expire(db,now)
            services=[]
            for row in db.execute("SELECT * FROM services ORDER BY id LIMIT 1000"):
                d=dict(row);d["metrics"]=json.loads(d["metrics"]);d["fresh"]=now-d["seen"]<=d["ttl"];services.append(d)
            counts={r[0]:r[1] for r in db.execute("SELECT status,COUNT(*) FROM jobs GROUP BY status")}
            return {"server_time":now,"services":services,"service_count":db.execute("SELECT COUNT(*) FROM services").fetchone()[0],"jobs":counts}
    def job(self,key):
        with self.tx() as db:
            self.expire(db,time.time())
            row=db.execute("SELECT id,kind,ref,status,attempts,max_attempts,created,updated,result FROM jobs WHERE id=?",(ident(key),)).fetchone()
            return dict(row) if row else None

class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)
    def log_message(self,fmt,*args):
        # Avoid logging request paths or credentials.
        pass
    def reply(self,status,data):
        raw=json.dumps(data,allow_nan=False).encode()
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def handle_api(self,method):
        if not hmac.compare_digest(self.headers.get("Authorization","").encode(),("Bearer "+self.server.token).encode()):
            return self.reply(401,{"error":"unauthorized"})
        try:
            store=self.server.store
            if method=="GET":
                if self.path=="/v1/status":return self.reply(200,store.status())
                if self.path.startswith("/v1/jobs/"):
                    job=store.job(self.path.removeprefix("/v1/jobs/"))
                    return self.reply(200 if job else 404,job or {"error":"not found"})
                if self.path=="/health":return self.reply(200,{"ok":True})
            if method=="POST":
                routes={"/v1/heartbeat":store.heartbeat,"/v1/jobs":store.submit,"/v1/claim":store.claim,"/v1/finish":store.finish}
                if self.path in routes:
                    if self.headers.get("Transfer-Encoding"):raise ValueError("unsupported transfer")
                    size=bounded(int(self.headers.get("Content-Length","0")),1,32768)
                    body=obj(json.loads(self.rfile.read(size),parse_constant=lambda x: (_ for _ in ()).throw(ValueError("invalid number"))))
                    return self.reply(200,routes[self.path](body))
            return self.reply(404,{"error":"not found"})
        except Conflict as e:return self.reply(409,{"error":str(e)})
        except (ValueError,KeyError,TypeError,OverflowError):return self.reply(400,{"error":"invalid request"})
        except sqlite3.Error:return self.reply(503,{"error":"database unavailable"})
    def do_GET(self):self.handle_api("GET")
    def do_POST(self):self.handle_api("POST")

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--db",default="state/infra.db")
    p.add_argument("--port",type=int,default=8765)
    a=p.parse_args()
    token=os.environ.get("INFRA_TOKEN","")
    if len(token)<32:raise SystemExit("INFRA_TOKEN must be at least 32 characters")
    server=HTTPServer(("127.0.0.1",a.port),Handler)
    server.token=token
    server.store=Store(a.db)
    server.serve_forever()
if __name__=="__main__":main()
