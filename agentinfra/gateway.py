"""Read-only export gateway. Separate from the internal control plane."""
import argparse
import hashlib
import hmac
import json
import os
import re
import stat
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

MAX_BYTES = 2 * 1024 * 1024
NAME = re.compile(r"[a-z][a-z0-9-]{0,63}")
# No generic file access, upstream proxy, SQL or execution.
EXPORTS = ("status", "catalog", "features", "experiments", "bots", "manifest", "artifacts")

def load_clients(path):
    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict) or not 1 <= len(data) <= 64:
        raise ValueError("invalid clients")
    seen = set()
    for name, cfg in data.items():
        digest = cfg["sha256"]
        allowed = cfg["exports"]
        if not NAME.fullmatch(name) or not re.fullmatch("[0-9a-f]{64}", digest) or digest in seen:
            raise ValueError("invalid or duplicate client")
        if not isinstance(allowed, list) or not set(allowed) <= set(EXPORTS):
            raise ValueError("invalid export permissions")
        seen.add(digest)
    return data

def authenticate(clients, header):
    if not header.startswith("Bearer ") or not 32 <= len(header[7:]) <= 256:
        return None
    digest = hashlib.sha256(header[7:].encode()).hexdigest()
    result = None
    for name, cfg in clients.items():
        if hmac.compare_digest(digest, cfg["sha256"]):
            result = name
    return result

def read_export(root, name, max_age, now=None):
    if name not in EXPORTS:
        raise ValueError("unknown export")
    now = time.time() if now is None else now
    # Open the configured directory and fixed filename without following symlinks.
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        item = os.open(name + ".json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(item, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
                raise ValueError("invalid export file")
            raw = f.read(MAX_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_BYTES:
        raise ValueError("export too large")
    data = json.loads(raw, parse_constant=lambda x: (_ for _ in ()).throw(ValueError("nonfinite")))
    if not isinstance(data, dict) or data.get("schema") != 1 or data.get("sensitivity") != "external-approved":
        raise ValueError("export not approved")
    stamp = data.get("generated_at")
    if type(stamp) not in (int, float) or not 0 <= now-stamp <= max_age:
        raise ValueError("stale or future export")
    if "data" not in data:
        raise ValueError("missing data")
    return data

class Gateway(HTTPServer):
    def __init__(self, address, root, clients, max_age=900, rpm=30):
        super().__init__(address, Handler)
        self.root, self.clients, self.max_age, self.rpm = root, clients, max_age, rpm
        self.rates = {}
    def permit(self, name):
        minute = int(time.monotonic() // 60)
        old, count = self.rates.get(name, (-1, 0))
        count = count+1 if old == minute else 1
        self.rates[name] = (minute, count)
        return count <= self.rpm

class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)
    def log_message(self, *args):
        pass
    def respond(self, code, payload, client="-", export="-"):
        # Fixed identifiers only; never log URLs, credentials, payloads or headers.
        print(json.dumps({"at":time.time(),"client":client,"export":export,"code":code}),flush=True)
        raw = json.dumps(payload, allow_nan=False, separators=(",",":")).encode()
        self.send_response(code)
        self.send_header("Content-Type","application/json")
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Content-Length",str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def do_GET(self):
        name = authenticate(self.server.clients,self.headers.get("Authorization",""))
        if not name:
            return self.respond(401,{"error":"unauthorized"})
        if not self.server.permit(name):
            return self.respond(429,{"error":"rate_limited"},name)
        if self.path == "/health":
            return self.respond(200,{"ok":True},name)
        if self.path == "/v1/exports":
            return self.respond(200,{"exports":self.server.clients[name]["exports"]},name)
        prefix="/v1/exports/"
        export=self.path[len(prefix):] if self.path.startswith(prefix) else ""
        if export not in EXPORTS:
            return self.respond(404,{"error":"not_found"},name)
        if export not in self.server.clients[name]["exports"]:
            return self.respond(403,{"error":"forbidden"},name,export)
        try:
            data=read_export(self.server.root,export,self.server.max_age)
            # Reject nonfinite values including overflowed exponents.
            json.dumps(data,allow_nan=False)
        except (OSError,ValueError,TypeError,OverflowError):
            return self.respond(503,{"error":"export_unavailable"},name,export)
        return self.respond(200,data,name,export)
    def do_POST(self):
        return self.respond(405,{"error":"read_only"})
    do_PUT=do_PATCH=do_DELETE=do_POST

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--root",required=True)
    p.add_argument("--clients",required=True)
    p.add_argument("--port",type=int,default=8766)
    p.add_argument("--max-age",type=int,default=900)
    p.add_argument("--rpm",type=int,default=30)
    a=p.parse_args()
    if not 1<=a.max_age<=86400 or not 1<=a.rpm<=120:
        p.error("invalid limits")
    Gateway(("127.0.0.1",a.port),a.root,load_clients(a.clients),a.max_age,a.rpm).serve_forever()
if __name__=="__main__":
    main()
