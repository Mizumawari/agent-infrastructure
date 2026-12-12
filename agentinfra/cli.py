"""infra.py entry point: serve (default), token, backup, prune, sweep."""
import argparse
import json
import os
import sys

from .server import serve
from .store import SCOPES, Store

COMMANDS = ("serve", "token", "desired", "backup", "prune", "sweep")


def admin_token_from_env(env):
    """The server's admin token. INFRA_ADMIN_TOKEN is preferred; INFRA_TOKEN is
    the legacy name, still read when INFRA_ADMIN_TOKEN is unset. Clients also
    read INFRA_TOKEN, so an agent started from the server's environment would
    silently act as admin; a distinct server-side name avoids that."""
    name = "INFRA_ADMIN_TOKEN" if env.get("INFRA_ADMIN_TOKEN") else "INFRA_TOKEN"
    token = env.get(name, "")
    if len(token) < 32:
        raise SystemExit(f"{name} must be at least 32 characters")
    if name == "INFRA_TOKEN":
        print("warning: reading the admin token from INFRA_TOKEN (legacy); "
              "rename it to INFRA_ADMIN_TOKEN in the server environment", file=sys.stderr)
    return token


def _db(p):
    p.add_argument("--db", default="state/infra.db")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in COMMANDS:
        argv.insert(0, "serve")  # backward compatible: `infra.py --db X`
    ap = argparse.ArgumentParser(prog="infra.py")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the HTTP API")
    _db(s)
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--allow-non-loopback", action="store_true",
                   help="bind a private-network address (plain HTTP; never public)")
    s.add_argument("--max-concurrency", type=int, default=16)
    s.add_argument("--sweep-seconds", type=float, default=15)
    s.add_argument("--retention-days", type=float, default=0,
                   help="hourly prune of terminal jobs/events older than N days (0 = off)")

    t = sub.add_parser("token", help="manage per-agent tokens")
    tsub = t.add_subparsers(dest="tcmd", required=True)
    c = tsub.add_parser("create")
    c.add_argument("name")
    c.add_argument("--scopes", required=True, help=f"comma list from {','.join(SCOPES)}")
    c.add_argument("--kinds", help="comma list of job kinds this token may submit/claim")
    r = tsub.add_parser("revoke")
    r.add_argument("name")
    ls = tsub.add_parser("list")
    for x in (c, r, ls):
        _db(x)

    d = sub.add_parser("desired", help="declare expected / paused / retired services")
    dsub = d.add_subparsers(dest="dcmd", required=True)
    ds = dsub.add_parser("set")
    ds.add_argument("id")
    ds.add_argument("--state", choices=["active", "paused", "retired"], default="active")
    ds.add_argument("--max-silence", type=int, default=300, help="seconds a never-seen active service may stay silent")
    ds.add_argument("--host")
    ds.add_argument("--kind")
    ds.add_argument("--note")
    dl = dsub.add_parser("list")
    for x in (ds, dl):
        _db(x)

    b = sub.add_parser("backup", help="online consistent backup (SQLite backup API)")
    _db(b)
    b.add_argument("--out", required=True)

    pr = sub.add_parser("prune", help="delete terminal jobs, events, long-stale services")
    _db(pr)
    pr.add_argument("--days", type=float, required=True)

    sw = sub.add_parser("sweep", help="mark stale services and expire leases once")
    _db(sw)

    a = ap.parse_args(argv)
    if a.cmd == "serve":
        token = admin_token_from_env(os.environ)
        return serve(a.db, a.host, a.port, token, a.allow_non_loopback, a.max_concurrency,
                     a.sweep_seconds, a.retention_days)
    store = Store(a.db)
    if a.cmd == "token":
        if a.tcmd == "create":
            kinds = a.kinds.split(",") if a.kinds else None
            token = store.create_token(a.name, a.scopes.split(","), kinds)
            print(token)
            print("# shown once; store it in the agent's secret config", file=sys.stderr)
        elif a.tcmd == "revoke":
            store.revoke_token(a.name)
            print(json.dumps({"revoked": a.name}))
        else:
            print(json.dumps(store.list_tokens(), indent=1))
    elif a.cmd == "desired":
        if a.dcmd == "set":
            print(json.dumps(store.set_desired({"id": a.id, "state": a.state, "max_silence": a.max_silence,
                                                "host": a.host, "kind": a.kind, "note": a.note})))
        else:
            print(json.dumps(store.desired(), indent=1))
    elif a.cmd == "backup":
        print(json.dumps(store.backup(a.out)))
    elif a.cmd == "prune":
        print(json.dumps(store.prune(a.days)))
    elif a.cmd == "sweep":
        print(json.dumps(store.sweep()))
