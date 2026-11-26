"""Exact range barriers and independently issued range read authority."""
from .layout import configured, durable, head, interval, parts, read_range
from .store import encode, get, label, require, rows, sha

ISSUERS = {"operations": "working", "publication": "durable"}


def retained(db, block, generation):
    return get(db, "SELECT 1 FROM obligations o JOIN barriers b USING (barrier) "
               "WHERE o.block=? AND o.generation=? AND b.state='pending' LIMIT 1", block, generation)


def capture(db, args):
    volume = configured(db)
    barrier = label(args["barrier"])
    start, end = interval(volume, args["start"], args["end"])
    require(not get(db, "SELECT 1 FROM barriers WHERE barrier=?", barrier), "barrier_exists")
    db.execute("INSERT INTO barriers VALUES (?,?,?,?,'pending',NULL)",
               (barrier, start, end, volume["generation"]))
    for block, lo, hi in parts(start, end, volume["block_size"]):
        gen, data = head(db, block, volume["block_size"])
        db.execute("INSERT INTO obligations VALUES (?,?,?,?)", (barrier, block, gen, sha(data[lo:hi])))
    return {"status": "barrier_captured", "barrier": barrier, "generation": volume["generation"]}


def settle(db, args):
    volume = configured(db)
    barrier = label(args["barrier"])
    record = get(db, "SELECT * FROM barriers WHERE barrier=?", barrier)
    require(record is not None, "barrier_unknown")
    if record["state"] == "complete":
        return {"status": "barrier_recovered", "barrier": barrier, "data_hex": record["data"].hex()}
    expected = {row["block"]: row for row in rows(db, "SELECT * FROM obligations WHERE barrier=?", barrier)}
    blocked = []
    result = bytearray()
    size = volume["block_size"]
    for block, lo, hi in parts(record["start"], record["end"], size):
        obligation = expected[block]
        gen = obligation["generation"]
        saved = get(db, "SELECT data FROM durable_versions WHERE block=? AND generation=?", block, gen)
        if gen != 0 and saved is None:
            blocked.append([block, gen])
            continue
        data = (bytes(size) if gen == 0 else saved["data"])[lo:hi]
        require(sha(data) == obligation["checksum"], "barrier_bytes_mismatch", block=block, generation=gen)
        result.extend(data)
    if blocked:
        return {"status": "barrier_waiting", "barrier": barrier, "missing": blocked}
    db.execute("UPDATE barriers SET state='complete', data=? WHERE barrier=?", (bytes(result), barrier))
    return {"status": "barrier_complete", "barrier": barrier, "data_hex": result.hex()}


def grant(db, args):
    volume = configured(db)
    grant_id, issuer, view = map(label, (args["grant"], args["issuer"], args["view"]))
    require(ISSUERS.get(issuer) == view, "issuer_scope_mismatch")
    start, end = interval(volume, args["start"], args["end"])
    require(not get(db, "SELECT 1 FROM read_grants WHERE grant_id=?", grant_id), "grant_exists")
    db.execute("INSERT INTO read_grants VALUES (?,?,?,?,?,1)", (grant_id, issuer, view, start, end))
    return {"status": "range_granted", "view": view, "grant": grant_id}


def revoke(db, args):
    grant_id, issuer = map(label, (args["grant"], args["issuer"]))
    record = get(db, "SELECT * FROM read_grants WHERE grant_id=?", grant_id)
    require(record and record["issuer"] == issuer, "issuer_scope_mismatch")
    db.execute("UPDATE read_grants SET active=0 WHERE grant_id=?", (grant_id,))
    return {"status": "grant_revoked", "grant": grant_id}


def inspect_range(db, args):
    volume = configured(db)
    start, end = interval(volume, args["start"], args["end"])
    grant_id, read_id = map(label, (args["grant"], args["read_id"]))
    record = get(db, "SELECT * FROM read_grants WHERE grant_id=?", grant_id)
    require(record and record["active"] and record["start"] <= start < end <= record["end"],
            "range_unauthorized")
    require(not get(db, "SELECT 1 FROM range_views WHERE read_id=?", read_id), "read_exists")
    view = record["view"]
    data, versions = read_range(db, volume, start, end, head if view == "working" else durable)
    db.execute("INSERT INTO range_views VALUES (?,?,?,?,?,?)",
               (read_id, grant_id, start, end, encode(versions), data))
    return {"status": "range_read", "view": view, "data_hex": data.hex(), "versions": versions}
