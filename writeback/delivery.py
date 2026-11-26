"""Fenced block dispatches and independently persisted write receipts."""
from .admission import open_ticket
from .layout import configured, durable, head
from .proof import retained
from .store import binary, get, integer, label, require, rows, sha


def issue(db, args):
    volume = configured(db)
    ticket = label(args["ticket"])
    block = integer(args["block"], 0, volume["blocks"] - 1)
    gen = integer(args["generation"], 1, volume["generation"] or 1)
    fence = integer(args["fence"], 1)
    require(fence == volume["fence"], "stale_fence", current=volume["fence"])
    require(not get(db, "SELECT 1 FROM dispatches WHERE ticket=?", ticket), "ticket_exists")
    slot = get(db, "SELECT data FROM dirty_slots WHERE block=? AND generation=?", block, gen)
    require(slot is not None, "dirty_generation_missing")
    require(not open_ticket(db, block, gen), "already_dispatched")
    db.execute("INSERT INTO dispatches VALUES (?,?,?,?,'open')", (ticket, block, gen, fence))
    return {"status": "dispatched", "ticket": ticket, "data_hex": slot["data"].hex(),
            "checksum": sha(slot["data"]), "fence": fence}


def needed(db, block, generation, size):
    return head(db, block, size)[0] == generation or retained(db, block, generation)


def rotate(db, args):
    volume = configured(db)
    old = integer(args["fence"], 1)
    require(old == volume["fence"], "stale_fence", current=volume["fence"])
    fence = old + 1
    fenced = db.execute("UPDATE dispatches SET state='fenced' WHERE state='open'").rowcount
    discarded = 0
    for slot in rows(db, "SELECT block,generation FROM dirty_slots"):
        block, gen = tuple(slot)
        if not needed(db, block, gen, volume["block_size"]):
            db.execute("DELETE FROM dirty_slots WHERE block=? AND generation=?", (block, gen))
            discarded += 1
    db.execute("UPDATE volume SET fence=? WHERE id=1", (fence,))
    return {"status": "fence_advanced", "fence": fence, "invalidated": fenced,
            "discarded": discarded}


def receipt(db, args):
    volume = configured(db)
    ticket = label(args["ticket"])
    fence = integer(args["fence"], 1)
    row = get(db, "SELECT * FROM dispatches WHERE ticket=?", ticket)
    require(row is not None, "ticket_unknown")
    require(fence == row["fence"] == volume["fence"], "stale_receipt", current=volume["fence"])
    block, gen = row["block"], row["generation"]
    disposition = args["disposition"]
    require(disposition in ("persisted", "failed"), "invalid_receipt")
    data = binary(args["data_hex"], volume["block_size"]) if disposition == "persisted" else None
    if row["state"] != "open":
        saved = get(db, "SELECT disposition,data FROM receipts WHERE ticket=?", ticket)
        require(saved is not None and tuple(saved) == (disposition, data), "receipt_conflict")
        return {"status": "receipt_recovered", "ticket": ticket}
    if disposition == "persisted":
        slot = get(db, "SELECT data FROM dirty_slots WHERE block=? AND generation=?", block, gen)
        require(slot is not None and data == slot["data"], "receipt_bytes_mismatch")
        prior, _ = durable(db, block, volume["block_size"])
        db.execute("INSERT INTO durable_versions VALUES (?,?,?)", (block, gen, data))
        status = "receipt_advanced" if gen > prior else "receipt_historical"
    else:
        status = "retry_queued" if needed(db, block, gen, volume["block_size"]) else "obsolete_discarded"
    db.execute("UPDATE dispatches SET state=? WHERE ticket=?", (disposition, ticket))
    db.execute("INSERT INTO receipts VALUES (?,?,?)", (ticket, disposition, data))
    if status != "retry_queued":
        db.execute("DELETE FROM dirty_slots WHERE block=? AND generation=?", (block, gen))
    return {"status": status, "ticket": ticket, "block": block, "generation": gen}
