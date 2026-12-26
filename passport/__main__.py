"""Operator commands: python -m passport add-server|delete-user|rotate-key"""
import argparse, json
from pathlib import Path
from .core import Core

p = argparse.ArgumentParser(prog="passport")
sub = p.add_subparsers(dest="cmd", required=True)
a = sub.add_parser("add-server")
a.add_argument("id"); a.add_argument("name"); a.add_argument("public_key_pem")
a.add_argument("--redirect", action="append", default=[])
sub.add_parser("delete-user").add_argument("handle")
sub.add_parser("rotate-key")
args = p.parse_args()
core = Core()
if args.cmd == "rotate-key":
    core.new_key()
else:
    with core.db() as db:
        if args.cmd == "add-server":
            db.execute("INSERT INTO servers VALUES(?,?,?,?)", (args.id, args.name, json.dumps(args.redirect),
                       Path(args.public_key_pem).read_text()))
        elif not db.execute("DELETE FROM users WHERE handle=?", (args.handle,)).rowcount:
            raise SystemExit("no such user")
print("ok")
