"""Atomic range writes and bounded ownership of dirty blocks."""
from .layout import configured, head, interval, parts
from .proof import retained
from .store import binary, get, integer, require


def configure(db, args):
    blocks = integer(args["blocks"], 1, 256)
    size = integer(args["block_size"], 1, 4096)
    capacity = integer(args["capacity"], 1, 1024)
    require(not get(db, "SELECT 1 FROM volume"), "already_configured")
    db.execute("INSERT INTO volume VALUES (1,?,?,?,0,1)", (blocks, size, capacity))
    return {"status": "configured", "bytes": blocks * size, "slots": capacity, "fence": 1}


def open_ticket(db, block, generation):
    return get(db, "SELECT ticket FROM dispatches WHERE block=? AND generation=? AND state='open'",
               block, generation)


def disposable(db, block, generation):
    return not open_ticket(db, block, generation) and not retained(db, block, generation)


def plan(db, size, start, end, body):
    cursor = 0
    changes = []
    for block, lo, hi in parts(start, end, size):
        previous, old = head(db, block, size)
        merged = old[:lo] + body[cursor:cursor + hi - lo] + old[hi:]
        cursor += hi - lo
        if merged == old:
            continue
        queued = get(db, "SELECT 1 FROM dirty_slots WHERE block=? AND generation=?", block, previous)
        replace = queued and disposable(db, block, previous)
        changes.append((block, previous if replace else None, merged))
    return changes


def write(db, args):
    volume = configured(db)
    if "expect_generation" in args:
        expected = integer(args["expect_generation"])
        require(expected == volume["generation"], "generation_conflict", current=volume["generation"])
    size = volume["block_size"]
    start = integer(args["offset"], 0, volume["blocks"] * size - 1)
    body = binary(args["data_hex"], volume["blocks"] * size - start)
    start, end = interval(volume, start, start + len(body))
    changes = plan(db, size, start, end, body)
    if not changes:
        return {"status": "unchanged", "generation": volume["generation"]}
    occupied = get(db, "SELECT count(*) FROM dirty_slots")[0]
    needed = occupied + sum(old is None for _, old, _ in changes)
    require(needed <= volume["capacity"], "dirty_capacity", occupied=occupied, needed=needed,
            capacity=volume["capacity"])
    generation = volume["generation"] + 1
    replaced = []
    for block, replace, data in changes:
        if replace is not None:
            db.execute("DELETE FROM dirty_slots WHERE block=? AND generation=?", (block, replace))
            replaced.append([block, replace])
        db.execute("INSERT INTO dirty_slots VALUES (?,?,?)", (block, generation, data))
        db.execute("INSERT INTO heads VALUES (?,?,?) ON CONFLICT(block) DO UPDATE SET "
                   "generation=excluded.generation,data=excluded.data", (block, generation, data))
    db.execute("UPDATE volume SET generation=? WHERE id=1", (generation,))
    return {"status": "write_admitted", "generation": generation, "occupied": needed,
            "blocks": [block for block, _, _ in changes], "replaced": sorted(replaced)}
