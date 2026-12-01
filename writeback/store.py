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
    # The erase id is the request id itself; drop the self-reference so identical retries
    # normalize to the same archived original.
    journal_args = {key: value for key, value in args.items()
                    if not (op == "erase" and key == "erase")}
    original = encode({"op": op, "args": journal_args})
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
    """Export surviving verifiable inputs with explicit post-erasure boundaries."""
    exported = []
    for row in db.execute("SELECT * FROM command_journal ORDER BY seq"):
        original = json.loads(row["original"])
        if isinstance(original, dict) and "hole" in original:
            spec = original["hole"]
            exported.append({"request_id": row["request_id"], "redacted": True,
                             "hole_kind": spec["kind"],
                             "erased_by": spec.get("erased_by", []),
                             "span": spec.get("span") or [
                                 spec.get("block", 0), spec.get("block", 0)],
                             "segments": spec.get("segments"),
                             "note": "original reversible payload removed; not recomputable"})
        else:
            exported.append({"request_id": row["request_id"], **original})
    return exported


def audit(source, schema_file, handlers):
    from . import erasure
    differences = []
    count = 0
    with closing(connect(":memory:")) as fresh:
        initialize(fresh, schema_file)
        journal = rows(source, "SELECT * FROM command_journal ORDER BY seq")
        erasure.REPLAYING = True
        try:
            for index, saved in enumerate(journal, 1):
                count += 1
                if saved["seq"] != index:
                    differences.append({"journal_gap": index, "found": saved["seq"]})
                try:
                    original_doc = json.loads(saved["original"])
                    result_doc = json.loads(saved["result"])
                    original_hole = isinstance(original_doc, dict) and "hole" in original_doc
                    result_hole = isinstance(result_doc, dict) and "hole" in result_doc
                    if original_doc.get("op") == "erase":
                        erasure.ARCHIVED_RESULT[saved["request_id"]] = result_doc
                    if original_hole:
                        # The original secret is gone: rebuild only the structural business
                        # state from the surviving, bounded evidence hole.
                        erasure.replay_command_hole(fresh, source, original_doc["hole"], saved)
                    elif result_hole:
                        update(fresh, handlers, saved["request_id"],
                               original_doc["op"], original_doc["args"])
                        erasure.replay_result_hole(fresh, source, result_doc["hole"], saved)
                    else:
                        raw = original_doc
                        replay_args = dict(raw["args"])
                        if raw["op"] == "erase":
                            replay_args["erase"] = saved["request_id"]
                        if raw["op"] == "dispatch" and get(
                                source, "SELECT 1 FROM evidence_holes WHERE request_id=? "
                                "AND kind='dispatch'", saved["request_id"]):
                            # The open dispatch was deleted by a later erase; replaying its
                            # original command must not resurrect the ticket. Its archived
                            # (redacted) result stays as the only surviving evidence.
                            fresh.execute(
                                "INSERT OR REPLACE INTO command_journal VALUES (?,?,?,?)",
                                (saved["seq"], saved["request_id"],
                                 saved["original"], saved["result"]))
                            fresh.execute(
                                "UPDATE journal_head SET last_seq=? WHERE id=1",
                                (saved["seq"],))
                            continue
                        result = update(fresh, handlers, saved["request_id"],
                                        raw["op"], replay_args)
                        if encode(result) != saved["result"]:
                            if raw["op"] == "settle" and erasure.replay_settle_override(
                                    fresh, source, saved, raw["args"]["barrier"]):
                                continue
                            differences.append({"archived_result": saved["request_id"],
                                                "replayed": result})
                except (ValueError, Reject, KeyError, TypeError, sqlite3.Error) as err:
                    differences.append({"invalid_original": saved["request_id"],
                                        "error": str(err)})
        finally:
            erasure.REPLAYING = False
            erasure.ARCHIVED_RESULT.clear()
        if not journal:
            differences.append({"journal": "empty original input"})
        differences.extend(erasure.verify_envelopes(source))
        # Evidence-hole and erase ledgers are audit artifacts copied from the surviving
        # store rather than derived from replaying a (possibly redacted) command. A broken
        # reference here is itself tampering evidence, not a replay crash.
        try:
            fresh.executemany(
                "INSERT INTO evidence_holes VALUES (?,?,?,?,?,?)",
                [tuple(row) for row in source.execute(
                    "SELECT * FROM evidence_holes ORDER BY request_id, kind, erased_by")])
            fresh.executemany(
                "INSERT INTO erasures VALUES (?,?,?,?,?,?)",
                [tuple(row) for row in source.execute(
                    "SELECT * FROM erasures ORDER BY request_id")])
        except sqlite3.Error as err:
            differences.append({"audit_ledger_integrity": str(err)})
        # One-way obligation checksums of barriers that ended in an erase terminal state
        # are surviving commitments, not recomputable facts: restore them verbatim.
        try:
            for barrier in [row[0] for row in source.execute(
                    "SELECT barrier FROM barriers WHERE state IN ('terminated','erased')")]:
                fresh.execute("DELETE FROM obligations WHERE barrier=?", (barrier,))
                fresh.executemany(
                    "INSERT INTO obligations VALUES (?,?,?,?)",
                    [tuple(row) for row in source.execute(
                        "SELECT * FROM obligations WHERE barrier=?", (barrier,))])
        except sqlite3.Error as err:
            differences.append({"audit_obligation_integrity": str(err)})
        expected_tables = set(tables(fresh))
        observed_tables = set(tables(source))
        for table in sorted(expected_tables ^ observed_tables):
            differences.append({"table_presence": table})
        for table in sorted(expected_tables & observed_tables):
            observed, expected = projection(source, table), projection(fresh, table)
            if observed != expected:
                differences.append({"table": table, "archived_rows": len(observed),
                                    "replayed_rows": len(expected)})
        holes = erasure.hole_boundaries(source)
    return {"verified": not differences, "replayed_requests": count,
            "redaction_boundaries": holes,
            "redacted_requests": len({item["request_id"] for item in holes}),
            "differences": differences}
