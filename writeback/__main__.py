"""Offline JSON command interface. Reads use a single read-only snapshot."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

from . import store
from .service import HANDLERS

SCHEMA = Path(__file__).with_name("schema.sql")
FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "demo.json"


def dump(data):
    print(json.dumps(data, ensure_ascii=True, sort_keys=True, indent=2))


def normalize_request(raw):
    return raw["request_id"], raw["op"], raw["args"]


def run(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    request = commands.add_parser("command")
    request.add_argument("request_id")
    request.add_argument("op", choices=sorted(HANDLERS))
    request.add_argument("args", help="JSON object")
    snapshot = commands.add_parser("snapshot")
    snapshot.add_argument("table", nargs="?")
    commands.add_parser("audit")
    commands.add_parser("export")
    commands.add_parser("demo")
    replay = commands.add_parser("replay")
    replay.add_argument("path", help="JSON request array or - for stdin")
    options = parser.parse_args(argv)
    try:
        if options.command in {"snapshot", "audit", "export"}:
            with closing(store.connect(options.db, readonly=True)) as db:
                db.execute("BEGIN")
                if options.command == "audit":
                    report = store.audit(db, SCHEMA, HANDLERS)
                    dump(report)
                    return 0 if report["verified"] else 1
                if options.command == "export":
                    dump(store.export(db))
                else:
                    tables = [options.table] if options.table else store.tables(db)
                    dump({table: store.projection(db, table) for table in tables})
        else:
            with closing(store.connect(options.db)) as db:
                store.initialize(db, SCHEMA)
                if options.command == "command":
                    dump(store.update(db, HANDLERS, options.request_id, options.op,
                                      json.loads(options.args)))
                else:
                    if options.command == "demo":
                        payload = FIXTURE.read_text(encoding="utf-8")
                    else:
                        payload = (sys.stdin.read() if options.path == "-" else
                                   Path(options.path).read_text(encoding="utf-8"))
                    records = []
                    for raw in json.loads(payload):
                        result = store.update(db, HANDLERS, *normalize_request(raw))
                        records.append({"request_id": raw["request_id"], **result})
                    dump(records)
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error, store.Reject) as err:
        failed_audit = options.command == "audit"
        dump({"verified": False, "differences": [{"read_error": str(err)}]}
             if failed_audit else {"error": getattr(err, "result", str(err))})
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
