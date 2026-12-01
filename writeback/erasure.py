"""Replayable range erasure.

Commit protocol: single-store transactional history rewrite. An erase runs inside the
same ``BEGIN IMMEDIATE`` transaction as the command journal. Reversible bytes are removed
from every live table (heads, dirty slots, durable versions, receipts, settled barriers,
read receipts) and the journal rows that carried the original input or result are
rewritten in place into bounded, irreversible evidence holes. If the process dies before
that transaction commits, SQLite rolls the whole erase back: the bytes are still present
and no erase is reported as complete. A committed erase is itself ordinary journal
history and therefore replays deterministically during read-only audit.

This models local storage semantics only. The per-byte zeroing is not a cryptographic
construction; no production key-management claim is made.
"""
import json

from .layout import configured, interval
from .store import encode, get, integer, label, require, rows

ERASE_ISSUER = "erase-control"

# Test hook: when set, it is invoked after every erase-side effect but before the
# surrounding store transaction commits. Raising here models process termination, and
# store.update rolls the transaction back exactly as a real crash would.
CRASH_HOOK = None

# Set while audit rebuilds a fresh volume from surviving inputs. In this mode an erase
# still performs its table-level transformations, but it must not rewrite the journal or
# insert evidence holes: those artifacts already exist in the archived journal and are
# copied verbatim so the replay converges on the same projection.
REPLAYING = False

# Populated by the audit loop with each archived erase result, keyed by erase request id,
# so the replayed handler can reproduce its deterministic redaction manifest.
ARCHIVED_RESULT = {}


def overlaps(start, end, lo, hi):
    return start < hi and lo < end


def blank(data, lo, hi):
    blob = bytearray(data)
    blob[lo:hi] = b"\x00" * (hi - lo)
    return bytes(blob)


def issue_erase_grant(db, args):
    volume = configured(db)
    grant_id = label(args["grant"])
    start, end = interval(volume, args["start"], args["end"])
    cutoff = integer(args["cutoff_generation"], 0, volume["generation"])
    require(not get(db, "SELECT 1 FROM erase_grants WHERE grant_id=?", grant_id),
            "erase_grant_exists")
    db.execute("INSERT INTO erase_grants VALUES (?,?,?,?,?, 'active')",
               (grant_id, ERASE_ISSUER, start, end, cutoff))
    return {"status": "erase_granted", "grant": grant_id, "issuer": ERASE_ISSUER,
            "start": start, "end": end, "cutoff_generation": cutoff,
            "volume_generation": volume["generation"]}


def _merge_intervals(intervals):
    merged = []
    for lo, hi in sorted(intervals):
        if merged and lo <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])
    return [(lo, hi) for lo, hi in merged]


def _segments_from_body(span, body, redactions):
    """Split a payload into kept (with bytes) and redacted (no bytes) segments."""
    start, end = span
    reds = _merge_intervals([(max(start, lo), min(end, hi)) for lo, hi in redactions
                             if overlaps(start, end, lo, hi)])
    segments, cursor = [], start
    for lo, hi in reds:
        if cursor < lo:
            segments.append({"start": cursor, "end": lo,
                             "hex": body[cursor - start:lo - start].hex()})
        segments.append({"start": lo, "end": hi, "redacted": True})
        cursor = hi
    if cursor < end:
        segments.append({"start": cursor, "end": end,
                         "hex": body[cursor - start:end - start].hex()})
    return segments


def _rehole_segments(old_segments, redaction):
    """Split previously kept segments when a later erase covers more of the same span."""
    lo, hi = redaction
    rebuilt = []
    for segment in old_segments:
        s, e = segment["start"], segment["end"]
        if "hex" in segment and overlaps(s, e, lo, hi):
            cut_lo, cut_hi = max(s, lo), min(e, hi)
            if s < cut_lo:
                rebuilt.append({"start": s, "end": cut_lo,
                                "hex": bytes.fromhex(segment["hex"])[:cut_lo - s].hex()})
            rebuilt.append({"start": cut_lo, "end": cut_hi, "redacted": True})
            if cut_hi < e:
                rebuilt.append({"start": cut_hi, "end": e,
                                "hex": bytes.fromhex(segment["hex"])[cut_lo - s:].hex()})
        else:
            rebuilt.append(dict(segment))
    # Coalesce adjacent segments of the same kind.
    merged = []
    for segment in rebuilt:
        if merged and merged[-1]["end"] == segment["start"] and \
                ("redacted" in merged[-1]) == ("redacted" in segment):
            merged[-1]["end"] = segment["end"]
            if "hex" in segment:
                merged[-1]["hex"] = merged[-1].get("hex", "") + segment["hex"]
        else:
            merged.append(dict(segment))
    return merged


def _body_from_segments(span, segments):
    """Rebuild a payload on the volume-absolute coordinates used by every segment."""
    body = bytearray(span[1] - span[0])
    for segment in segments:
        if "hex" in segment:
            offset = segment["start"] - span[0]
            body[offset:offset + segment["end"] - segment["start"]] = \
                bytes.fromhex(segment["hex"])
    return bytes(body)


def _add_hole(db, request_id, kind, erase_id, start, end, detail):
    db.execute("INSERT OR IGNORE INTO evidence_holes VALUES (?,?,?,?,?,?)",
               (request_id, kind, erase_id, start, end, encode(detail)))


def _scrub_block_table(db, table, start, end, cutoff, size):
    changed = []
    if table == "heads":
        # heads has one live row per block. A head already past the cutoff must keep its
        # new-generation bytes; the erased cutoff view is recorded as its own generation
        # instead of overwriting the current working head.
        for row in rows(db, "SELECT block, generation, data FROM heads"):
            block, generation, data = tuple(row)
            base = block * size
            lo, hi = max(start - base, 0), min(end - base, size)
            if lo >= hi or generation > cutoff:
                continue
            db.execute("UPDATE heads SET data=? WHERE block=?",
                       (blank(data, lo, hi), block))
            changed.append([block, generation])
        return sorted(changed)
    for row in rows(db, f"SELECT block, generation, data FROM {table}"):
        block, generation, data = tuple(row)
        if generation > cutoff:
            continue
        base = block * size
        lo, hi = max(start - base, 0), min(end - base, size)
        if lo >= hi:
            continue
        db.execute(f"UPDATE {table} SET data=? WHERE block=? AND generation=?",
                   (blank(data, lo, hi), block, generation))
        changed.append([block, generation])
    return sorted(changed)


def erase(db, args):
    volume = configured(db)
    erase_id = label(args["erase"])
    grant_id = label(args["grant"])
    start, end = interval(volume, args["start"], args["end"])
    cutoff = integer(args["cutoff_generation"], 0, volume["generation"])
    grant = get(db, "SELECT * FROM erase_grants WHERE grant_id=?", grant_id)
    require(grant is not None, "erase_grant_unknown")
    require(grant["issuer"] == ERASE_ISSUER, "erase_issuer_mismatch")
    require((grant["start"], grant["end"]) == (start, end), "erase_range_mismatch",
            grant_start=grant["start"], grant_end=grant["end"])
    require(grant["cutoff_generation"] == cutoff, "erase_cutoff_mismatch",
            grant_cutoff=grant["cutoff_generation"])
    require(grant["state"] == "active", "erase_grant_consumed")
    require(not get(db, "SELECT 1 FROM erasures WHERE request_id=?", erase_id),
            "erase_request_exists")
    size = volume["block_size"]
    seq = get(db, "SELECT last_seq+1 FROM journal_head WHERE id=1")[0]
    if not REPLAYING:
        db.execute("INSERT INTO erasures VALUES (?,?,?,?,?,?)",
                   (erase_id, grant_id, start, end, cutoff, seq))
    db.execute("UPDATE erase_grants SET state='consumed' WHERE grant_id=?", (grant_id,))

    redacted = {}
    redacted["heads"] = _scrub_block_table(db, "heads", start, end, cutoff, size)
    redacted["dirty_slots"] = _scrub_block_table(db, "dirty_slots", start, end, cutoff, size)
    redacted["durable_versions"] = _scrub_block_table(
        db, "durable_versions", start, end, cutoff, size)

    tickets, failed_dispatches = [], []
    for row in rows(db, "SELECT r.ticket, r.data, d.block, d.generation "
                        "FROM receipts r JOIN dispatches d USING (ticket) "
                        "WHERE r.disposition='persisted'"):
        ticket, data, block, generation = tuple(row)
        if generation > cutoff:
            continue
        base = block * size
        lo, hi = max(start - base, 0), min(end - base, size)
        if lo >= hi:
            continue
        db.execute("UPDATE receipts SET data=? WHERE ticket=?", (blank(data, lo, hi), ticket))
        tickets.append(ticket)
    redacted["receipts"] = sorted(tickets)

    # Open tickets that still owed the erased bytes can never honestly deliver them:
    # remove the open slot outright rather than letting a later receipt certify zeroed
    # placeholders. Deleting (not marking) also frees the unique partial index so the same
    # block/generation can be dispatched again afterwards; the failure stays evidenced
    # through the dispatch command's redacted journal result.
    for row in rows(db, "SELECT ticket, block, generation FROM dispatches WHERE state='open'"):
        ticket, block, generation = tuple(row)
        if generation > cutoff:
            continue
        base = block * size
        if not overlaps(start, end, base, base + size):
            continue
        db.execute("DELETE FROM dispatches WHERE ticket=?", (ticket,))
        failed_dispatches.append(ticket)
    redacted["dispatches_failed"] = sorted(failed_dispatches)

    terminated, erased_barriers = [], []
    for record in rows(db, "SELECT * FROM barriers"):
        if record["captured_generation"] > cutoff or \
                not overlaps(start, end, record["start"], record["end"]):
            continue
        if record["state"] == "pending":
            db.execute("UPDATE barriers SET state='terminated', redaction=? WHERE barrier=?",
                       (erase_id, record["barrier"]))
            terminated.append(record["barrier"])
        elif record["state"] == "complete":
            db.execute("UPDATE barriers SET state='erased', data=NULL, redaction=? "
                       "WHERE barrier=?", (erase_id, record["barrier"]))
            erased_barriers.append(record["barrier"])
    redacted["barriers_terminated"] = sorted(terminated)
    redacted["barriers_erased"] = sorted(erased_barriers)

    redacted_reads, revoked_grants = [], []
    for view in rows(db, "SELECT * FROM range_views"):
        versions = json.loads(view["versions"])
        in_scope = any(generation <= cutoff and
                       overlaps(start, end, block * size, (block + 1) * size)
                       for block, generation in versions)
        if in_scope:
            db.execute("UPDATE range_views SET data=?, redaction=? WHERE read_id=?",
                       (b"", erase_id, view["read_id"]))
            redacted_reads.append(view["read_id"])
    redacted["reads_redacted"] = sorted(redacted_reads)

    for grant_row in rows(db, "SELECT * FROM read_grants"):
        if overlaps(start, end, grant_row["start"], grant_row["end"]):
            db.execute("UPDATE read_grants SET active=0, "
                       "redaction=COALESCE(redaction,?) WHERE grant_id=?",
                       (erase_id, grant_row["grant_id"]))
            revoked_grants.append(grant_row["grant_id"])
    redacted["grants_revoked"] = sorted(revoked_grants)

    if not REPLAYING:
        redacted["journal_requests"] = _rewrite_journal(db, start, end, cutoff, erase_id)
    else:
        # The deterministic redaction manifest was part of the archived result; the audit
        # loop supplies it through ARCHIVED_RESULT so replay reproduces the archived answer
        # byte-for-byte instead of re-deriving a subset after journal redaction.
        archived = ARCHIVED_RESULT.get(erase_id)
        if archived is not None:
            redacted.clear()
            redacted.update(archived["redacted"])

    if CRASH_HOOK is not None:
        CRASH_HOOK(db)
        raise RuntimeError("simulated termination before erase commit")

    return {"status": "erased", "erase": erase_id, "grant": grant_id,
            "start": start, "end": end, "cutoff_generation": cutoff,
            "redacted": redacted}


def _rewrite_journal(db, start, end, cutoff, erase_id):
    """Rewrite journal originals/results that still expose reversible bytes."""
    ticket_owner, read_owner, capture_owner, grant_owner = {}, {}, {}, {}
    parsed = []
    for row in rows(db, "SELECT * FROM command_journal ORDER BY seq"):
        original = json.loads(row["original"])
        result = json.loads(row["result"])
        parsed.append((row, original, result))
        if isinstance(original, dict) and "hole" not in original:
            op, args, rid = original["op"], original["args"], row["request_id"]
            if op == "dispatch":
                ticket_owner[args["ticket"]] = rid
            elif op == "read":
                read_owner[args["read_id"]] = rid
            elif op == "capture":
                capture_owner[args["barrier"]] = rid
            elif op == "grant":
                grant_owner[args["grant"]] = rid

    touched = []

    def save(row, new_original=None, new_result=None):
        db.execute("UPDATE command_journal SET original=?, result=? WHERE seq=?",
                   (new_original if new_original is not None else row["original"],
                    new_result if new_result is not None else row["result"],
                    row["seq"]))
        touched.append(row["request_id"])

    for row, original, result in parsed:
        rid = row["request_id"]
        if isinstance(original, dict) and "hole" in original:
            if _rehole_existing(db, row, original["hole"], start, end, cutoff, erase_id):
                touched.append(rid)
            continue
        op, args = original["op"], original["args"]

        if op == "write" and result.get("generation", 2**63) <= cutoff:
            body = bytes.fromhex(args["data_hex"])
            span = (args["offset"], args["offset"] + len(body))
            if overlaps(start, end, *span):
                # The coalescing decision was archived on the write result at admission
                # time (see admission.write); replay reuses it instead of re-inferring.
                spec = {"kind": "write", "request_id": rid,
                        "span": list(span), "generation": result["generation"],
                        "archived_status": result["status"],
                        "blocks": result.get("blocks", []),
                        "replaced": result.get("replaced", []),
                        "preserved_args": {key: value for key, value in args.items()
                                           if key != "data_hex"},
                        "segments": _segments_from_body(span, body, [(start, end)]),
                        "erased_by": [erase_id]}
                save(row, new_original=encode({"hole": spec}))
                _add_hole(db, rid, "write", erase_id, start, end,
                          {"span": list(span), "generation": result["generation"]})

        elif op == "dispatch" and result.get("status") == "dispatched":
            block, generation = args["block"], args["generation"]
            base = block * size_of(db)
            if generation <= cutoff and overlaps(start, end, base, base + size_of(db)):
                spec = {"kind": "dispatch", "request_id": rid, "ticket": args["ticket"],
                        "archived_status": result["status"], "erased_by": [erase_id]}
                save(row, new_result=encode({"hole": spec}))
                _add_hole(db, rid, "dispatch", erase_id, start, end,
                          {"ticket": args["ticket"], "block": block, "generation": generation})

        elif op == "receipt" and args.get("disposition") == "persisted":
            dispatch = get(db, "SELECT block, generation FROM dispatches WHERE ticket=?",
                           args["ticket"])
            if dispatch is None:
                continue
            block, generation = tuple(dispatch)
            base = block * size_of(db)
            if generation <= cutoff and overlaps(start, end, base, base + size_of(db)):
                body = bytes.fromhex(args["data_hex"])
                span = (base, base + len(body))
                spec = {"kind": "receipt", "request_id": rid, "ticket": args["ticket"],
                        "block": block, "generation": generation,
                        "archived_status": result["status"],
                        "segments": _segments_from_body(span, body, [(start, end)]),
                        "erased_by": [erase_id]}
                save(row, new_original=encode({"hole": spec}))
                _add_hole(db, rid, "receipt", erase_id, start, end,
                          {"ticket": args["ticket"], "block": block,
                           "generation": generation})

        elif op == "read" and result.get("status") == "range_read":
            view = get(db, "SELECT versions FROM range_views WHERE read_id=?",
                       args["read_id"])
            if view is None:
                continue
            in_scope = any(generation <= cutoff and
                           overlaps(start, end, block * size_of(db),
                                    (block + 1) * size_of(db))
                           for block, generation in json.loads(view["versions"]))
            if in_scope:
                spec = {"kind": "read", "request_id": rid, "read_id": args["read_id"],
                        "archived_status": result["status"], "erased_by": [erase_id]}
                save(row, new_result=encode({"hole": spec}))
                _add_hole(db, rid, "read", erase_id, start, end,
                          {"read_id": args["read_id"]})

        elif op == "settle" and "data_hex" in result:
            barrier = get(db, "SELECT * FROM barriers WHERE barrier=?", args["barrier"])
            if barrier is not None and barrier["captured_generation"] <= cutoff and \
                    overlaps(start, end, barrier["start"], barrier["end"]):
                spec = {"kind": "settle", "request_id": rid,
                        "barrier": args["barrier"],
                        "archived_status": result["status"], "erased_by": [erase_id]}
                save(row, new_result=encode({"hole": spec}))
                _add_hole(db, rid, "settle", erase_id, start, end,
                          {"barrier": args["barrier"]})

    # Structural objects without their own secret-bearing journal payload.
    for view_id in rows(db, "SELECT read_id FROM range_views WHERE redaction=?", erase_id):
        owner = read_owner.get(view_id[0], view_id[0])
        _add_hole(db, owner, "read-view", erase_id, start, end, {"read_id": view_id[0]})
    for grant_row in rows(db, "SELECT grant_id FROM read_grants WHERE redaction=?", erase_id):
        owner = grant_owner.get(grant_row[0], grant_row[0])
        _add_hole(db, owner, "grant", erase_id, start, end, {"grant": grant_row[0]})
    for barrier_name in rows(db, "SELECT barrier FROM barriers WHERE redaction=?", erase_id):
        owner = capture_owner.get(barrier_name[0], barrier_name[0])
        _add_hole(db, owner, "barrier", erase_id, start, end,
                  {"barrier": barrier_name[0]})
    return sorted(set(touched))


def size_of(db):
    return get(db, "SELECT block_size FROM volume WHERE id=1")[0]


def _rehole_existing(db, row, spec, start, end, cutoff, erase_id):
    """Extend an existing evidence hole when a later erase covers more bytes."""
    if spec.get("generation", 2**63) > cutoff:
        return False
    if spec["kind"] in ("write", "receipt"):
        span = (spec["span"][0], spec["span"][1]) if spec["kind"] == "write" else \
            (spec["block"] * size_of(db), (spec["block"] + 1) * size_of(db))
        if not overlaps(start, end, *span):
            return False
        spec["segments"] = _rehole_segments(spec["segments"], (start, end))
        spec.setdefault("erased_by", [])
        if erase_id not in spec["erased_by"]:
            spec["erased_by"].append(erase_id)
        db.execute("UPDATE command_journal SET original=? WHERE seq=?",
                   (encode({"hole": spec}), row["seq"]))
        _add_hole(db, spec["request_id"], spec["kind"], erase_id, start, end,
                  {"span": list(span), "generation": spec["generation"]})
        return True
    return False


# ---------------------------------------------------------------------------
# Audit support: reconstruct business state from surviving, verifiable inputs.
# ---------------------------------------------------------------------------

def verify_envelopes(source):
    """Check every journal hole against the committed erase ledger."""
    problems = []
    ledger = {row["request_id"]: row for row in rows(source, "SELECT * FROM erasures")}
    holes = {(row["request_id"], row["kind"]) for row in
             rows(source, "SELECT request_id, kind FROM evidence_holes")}
    for row in rows(source, "SELECT * FROM command_journal ORDER BY seq"):
        for text in (row["original"], row["result"]):
            doc = json.loads(text)
            if not (isinstance(doc, dict) and "hole" in doc):
                continue
            spec = doc["hole"]
            if (spec["request_id"], spec["kind"]) not in holes:
                problems.append({"hole_without_evidence": spec["request_id"],
                                 "kind": spec["kind"]})
                continue
            erase_refs = spec.get("erased_by", [])
            # Every referenced erase must exist and respect the cutoff.
            ranges = []
            for erase_id in erase_refs:
                entry = ledger.get(erase_id)
                if entry is None:
                    problems.append({"hole_references_unknown_erase": erase_id,
                                     "request_id": spec["request_id"]})
                    continue
                if spec.get("generation", 0) > entry["cutoff_generation"]:
                    problems.append({"hole_above_cutoff": spec["request_id"],
                                     "erase": erase_id})
                ranges.append((entry["start"], entry["end"]))
            # A redacted segment may belong to any one of the erases that touched this hole;
            # it only has to sit inside the union of those grants' ranges.
            if "segments" in spec:
                for segment in spec["segments"]:
                    if "redacted" not in segment:
                        continue
                    covered = any(overlaps(lo, hi, segment["start"], segment["end"])
                                  and lo <= segment["start"] and segment["end"] <= hi
                                  for lo, hi in ranges)
                    if not covered:
                        problems.append({"hole_outside_grant_range": spec["request_id"],
                                         "segment": [segment["start"], segment["end"]]})
    return problems


def replay_command_hole(fresh, source, spec, saved):
    """Structural replay of a command whose original input was redacted."""
    from .layout import head as head_of
    size = size_of(fresh)
    if spec["kind"] == "write":
        if spec["archived_status"] == "write_admitted":
            span = tuple(spec["span"])
            # Reuse the coalescing decision archived at admission time instead of
            # re-running the state-dependent plan against replay-time state.
            replacements = {block: generation for block, generation in
                            spec.get("replaced", [])}
            changes = []
            for block in spec["blocks"]:
                base = block * size
                lo, hi = max(span[0] - base, 0), min(span[1] - base, size)
                previous, old = head_of(fresh, block, size)
                # Rebuild this block's window from the volume-absolute segment stream:
                # surviving bytes are taken per coordinate, redacted windows stay zero.
                window = bytearray(hi - lo)
                for segment in spec["segments"]:
                    s, e = segment["start"], segment["end"]
                    if e <= base + lo or s >= base + hi or "hex" not in segment:
                        continue
                    clip_lo, clip_hi = max(s, base + lo), min(e, base + hi)
                    window[clip_lo - base - lo:clip_hi - base - lo] = \
                        bytes.fromhex(segment["hex"])[
                            clip_lo - s:clip_hi - s]
                merged = old[:lo] + bytes(window) + old[hi:]
                changes.append((block, replacements.get(block), merged))
            for block, replace, merged in changes:
                if replace is not None:
                    fresh.execute("DELETE FROM dirty_slots WHERE block=? AND generation=?",
                                  (block, replace))
                fresh.execute("INSERT INTO dirty_slots VALUES (?,?,?)",
                              (block, spec["generation"], merged))
                fresh.execute(
                    "INSERT INTO heads VALUES (?,?,?) ON CONFLICT(block) DO UPDATE SET "
                    "generation=excluded.generation, data=excluded.data",
                    (block, spec["generation"], merged))
            fresh.execute("UPDATE volume SET generation=? WHERE id=1",
                          (spec["generation"],))
    elif spec["kind"] == "receipt":
        block, generation = spec["block"], spec["generation"]
        base = block * size
        # Receipt segments use block-local coordinates; honor the final redacted shape,
        # including windows opened by later erases that re-holed this same receipt.
        body = bytearray(size)
        for segment in spec["segments"]:
            if "hex" in segment:
                body[segment["start"]:segment["end"]] = bytes.fromhex(segment["hex"])
        body = bytes(body)
        dispatch = get(fresh, "SELECT ticket FROM dispatches WHERE ticket=?",
                       spec["ticket"])
        if dispatch is not None:
            fresh.execute("INSERT OR IGNORE INTO durable_versions VALUES (?,?,?)",
                          (block, generation, body))
            fresh.execute("UPDATE dispatches SET state='persisted' WHERE ticket=?",
                          (spec["ticket"],))
            fresh.execute("INSERT OR REPLACE INTO receipts VALUES (?,?,?)",
                          (spec["ticket"], "persisted", body))
            fresh.execute("DELETE FROM dirty_slots WHERE block=? AND generation=?",
                          (block, generation))
    fresh.execute("INSERT OR REPLACE INTO command_journal VALUES (?,?,?,?)",
                  (saved["seq"], saved["request_id"], saved["original"], saved["result"]))
    fresh.execute("UPDATE journal_head SET last_seq=? WHERE id=1", (saved["seq"],))


def replay_result_hole(fresh, source, spec, saved):
    """Mirror the structural side effect that redaction had on this command result."""
    original = json.loads(saved["original"])
    args = original["args"]
    if spec["kind"] == "read":
        source_row = get(source, "SELECT redaction FROM range_views WHERE read_id=?",
                         args["read_id"])
        fresh.execute("UPDATE range_views SET data=?, redaction=? WHERE read_id=?",
                      (b"", source_row["redaction"], args["read_id"]))
    elif spec["kind"] == "settle":
        source_row = get(source, "SELECT state, redaction FROM barriers WHERE barrier=?",
                         args["barrier"])
        fresh.execute("UPDATE barriers SET state=?, data=NULL, redaction=? WHERE barrier=?",
                      (source_row["state"], source_row["redaction"], args["barrier"]))
    elif spec["kind"] == "dispatch":
        # The open dispatch was deleted by the erase; nothing structural remains to mirror.
        pass
    fresh.execute("UPDATE command_journal SET original=?, result=? WHERE request_id=?",
                  (saved["original"], saved["result"], saved["request_id"]))


def replay_settle_override(fresh, source, saved, barrier):
    """A settle whose captured bytes were later erased cannot be re-verified.

    On replay the settle still runs (against zeroed placeholders), but its archived
    answer is stale and its one-way obligation checksums are irreversibly committed
    evidence rather than recomputable facts. Adopt the source barrier's terminal state,
    restore the surviving obligation rows, and keep the archived journal text.
    """
    source_row = get(source, "SELECT state, redaction, data FROM barriers WHERE barrier=?",
                     barrier)
    if source_row is None or source_row["state"] in ("pending", "complete"):
        return False
    fresh.execute("UPDATE barriers SET state=?, data=?, redaction=? WHERE barrier=?",
                  (source_row["state"], source_row["data"], source_row["redaction"],
                   barrier))
    # Obligation checksums are one-way commitments captured before the erase: the erased
    # bytes can never be recomputed, so replay must preserve the surviving checksums for
    # every barrier that ended in an erase terminal state, not just the settled one.
    fresh.execute("DELETE FROM obligations WHERE barrier=?", (barrier,))
    fresh.executemany(
        "INSERT INTO obligations VALUES (?,?,?,?)",
        [tuple(row) for row in source.execute(
            "SELECT * FROM obligations WHERE barrier=?", (barrier,))])
    fresh.execute("UPDATE command_journal SET original=?, result=? WHERE request_id=?",
                  (saved["original"], saved["result"], saved["request_id"]))
    return True


def hole_boundaries(source):
    return [{"request_id": row["request_id"], "kind": row["kind"],
             "erased_by": row["erased_by"], "start": row["start"], "end": row["end"]}
            for row in rows(source,
                            "SELECT * FROM evidence_holes ORDER BY request_id, kind, erased_by")]
