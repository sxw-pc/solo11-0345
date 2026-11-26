"""SQLite transactions, idempotent commands, and canonical evidence."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3


class Reject(Exception):
    def __init__(self, code, **details):
        self.result = {"status": code, **details}


def require(condition, code, **details):
    if not condition:
        raise Reject(code, **details)


def integer(value, low=0, high=2**53 - 1):
    require(type(value) is int and low <= value <= high, "invalid_integer",
            minimum=low, maximum=high)
    return value


def label(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", value),
            "invalid_identifier")
    return value


def binary(value, maximum):
    require(isinstance(value, str) and len(value) <= maximum * 2
            and re.fullmatch(r"(?:[0-9a-fA-F]{2})*", value), "invalid_hex")
    return bytes.fromhex(value)


def encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":"))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def connect(path, *, readonly=False):
    target = Path(path).resolve().as_uri() + "?mode=ro" if readonly else path
    db = sqlite3.connect(target, uri=readonly, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def initialize(db, schema_file):
    db.executescript(Path(schema_file).read_text(encoding="utf-8"))


def get(db, query, *params):
    return db.execute(query, params).fetchone()


def rows(db, query, *params):
    return list(db.execute(query, params))


def tables(db):
    return [row[0] for row in db.execute(
        "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    )]


def image(value):
    return {"hex": value.hex()} if isinstance(value, bytes) else value


def projection(db, table):
    if table not in tables(db):
        raise ValueError(f"unknown table {table!r}")
    quoted = '"' + table.replace('"', '""') + '"'
    return sorted((dict((key, image(value)) for key, value in dict(row).items())
                   for row in db.execute(f"SELECT * FROM {quoted}")), key=encode)


def update(db, handlers, request_id, op, args):
    label(request_id)
    label(op)
    if not isinstance(args, dict):
        raise ValueError("arguments must be a JSON object")
    original = encode({"op": op, "args": args})
    db.execute("BEGIN IMMEDIATE")
    try:
        old = get(db, "SELECT original, result FROM command_journal WHERE request_id=?", request_id)
        if old:
            result = (json.loads(old["result"]) if old["original"] == original else
                      {"status": "request_id_conflict", "request_id": request_id})
        else:
            seq = get(db, "SELECT last_seq+1 FROM journal_head WHERE id=1")[0]
            db.execute("SAVEPOINT business")
            try:
                require(op in handlers, "unknown_operation", operation=op)
                result = handlers[op](db, args)
            except (Reject, KeyError) as err:
                db.execute("ROLLBACK TO business")
                result = err.result if isinstance(err, Reject) else {
                    "status": "missing_argument", "field": err.args[0]}
            db.execute("RELEASE business")
            db.execute("INSERT INTO command_journal VALUES (?,?,?,?)",
                       (seq, request_id, original, encode(result)))
            db.execute("UPDATE journal_head SET last_seq=? WHERE id=1", (seq,))
        db.execute("COMMIT")
        return result
    except BaseException:
        db.execute("ROLLBACK")
        raise


def export(db):
    return [{"request_id": row["request_id"], **json.loads(row["original"])}
            for row in db.execute("SELECT * FROM command_journal ORDER BY seq")]


def audit(source, schema_file, handlers):
    differences = []
    count = 0
    with closing(connect(":memory:")) as fresh:
        initialize(fresh, schema_file)
        journal = rows(source, "SELECT * FROM command_journal ORDER BY seq")
        for index, saved in enumerate(journal, 1):
            count += 1
            if saved["seq"] != index:
                differences.append({"journal_gap": index, "found": saved["seq"]})
            try:
                raw = json.loads(saved["original"])
                result = update(fresh, handlers, saved["request_id"], raw["op"], raw["args"])
                if encode(result) != saved["result"]:
                    differences.append({"archived_result": saved["request_id"],
                                        "replayed": result})
            except (ValueError, Reject, KeyError, TypeError, sqlite3.Error) as err:
                differences.append({"invalid_original": saved["request_id"],
                                    "error": str(err)})
        if not journal:
            differences.append({"journal": "empty original input"})
        expected_tables = set(tables(fresh))
        observed_tables = set(tables(source))
        for table in sorted(expected_tables ^ observed_tables):
            differences.append({"table_presence": table})
        for table in sorted(expected_tables & observed_tables):
            observed, expected = projection(source, table), projection(fresh, table)
            if observed != expected:
                differences.append({"table": table, "archived_rows": len(observed),
                                    "replayed_rows": len(expected)})
    return {"verified": not differences, "replayed_requests": count,
            "differences": differences}
