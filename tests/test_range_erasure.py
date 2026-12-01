"""Replayable range erasure: real byte removal, survival rules, replay boundaries."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3

from writeback import erasure, store
from writeback.__main__ import SCHEMA
from writeback.service import HANDLERS
from .support import Scenario

SECRET = "4243"          # bytes B,C that the fixed case erases at [1,3)
SURVIVORS = ("41", "44")  # bytes A,D stay readable


class ErasureScenario(Scenario):
    def call(self, request_id, op, expected=None, **args):
        answer = store.update(self.db, HANDLERS, request_id, op, args)
        if expected is not None:
            self.assertEqual(answer["status"], expected, answer)
        return answer

    def audit_report(self):
        with closing(store.connect(self.db_path, readonly=True)) as source:
            source.execute("BEGIN")
            return store.audit(source, SCHEMA, HANDLERS)

    def export_json(self):
        with closing(store.connect(self.db_path, readonly=True)) as source:
            source.execute("BEGIN")
            return store.export(source)

    def table(self, name):
        return [dict(row) for row in self.db.execute(f"SELECT * FROM {name}")]

    def no_reversible_secret(self):
        """No live table, journal text or export artifact still carries B,C bytes."""
        for table in ("heads", "dirty_slots", "durable_versions", "receipts",
                      "barriers", "range_views", "command_journal",
                      "erasures", "erase_grants", "evidence_holes"):
            for row in self.table(table):
                blob = json.dumps(
                    {key: (value.hex() if isinstance(value, bytes) else value)
                     for key, value in row.items()}, sort_keys=True)
                self.assertNotIn(SECRET, blob, (table, row))
        for record in self.export_json():
            self.assertNotIn(SECRET, json.dumps(record), record)

    def build_fixed_case(self):
        """Deliver ABCD, certify [0,4), read it under G0 and [0,1) under G1."""
        self.call("cfg", "configure", blocks=1, block_size=4, capacity=4)
        self.call("w1", "write", offset=0, data_hex="41424344")
        self.call("d1", "dispatch", ticket="t1", block=0, generation=1, fence=1)
        self.call("r1", "receipt", ticket="t1", fence=1, disposition="persisted",
                  data_hex="41424344")
        self.call("cap4", "capture", barrier="B4", start=0, end=4)
        self.call("set4", "settle", barrier="B4")
        self.call("cap1", "capture", barrier="B1", start=0, end=1)
        self.call("set1", "settle", barrier="B1")
        self.call("g0", "grant", grant="G0", issuer="publication", view="durable",
                  start=0, end=4)
        self.call("g1", "grant", grant="G1", issuer="publication", view="durable",
                  start=0, end=1)
        first = self.call("read-R", "read", grant="G0", read_id="view-R",
                          start=0, end=4)
        self.assertEqual(first["data_hex"], "41424344")
        self.call("read-RA", "read", grant="G0", read_id="view-RA",
                  start=0, end=1)
        self.call("read-G1", "read", grant="G1", read_id="view-G1",
                  start=0, end=1)
        # An unfinished barrier deliberately straddling the range to be erased, plus an
        # in-flight ticket still pinned at the cutoff generation that owed those bytes.
        self.call("cap-pending", "capture", barrier="BP", start=0, end=4)
        self.call("d-open", "dispatch", ticket="t-open", block=0,
                  generation=1, fence=1)

    def issue_erase(self, request_id="erase-bc", grant="EG", cutoff=1,
                    start=1, end=3):
        self.call("eg", "erase-grant", grant=grant, start=start, end=end,
                  cutoff_generation=cutoff)
        return self.call(request_id, "erase", erase=request_id, grant=grant,
                         start=start, end=end, cutoff_generation=cutoff)


class RealErasureTest(ErasureScenario):
    def test_delivered_result_is_removed_from_every_reversible_copy(self):
        self.build_fixed_case()
        result = self.issue_erase()
        self.assertEqual(result["status"], "erased", result)

        # Working head keeps A,D; the erased window is zeroed, never masked at read time.
        head = self.db.execute("SELECT data FROM heads WHERE block=0").fetchone()[0]
        self.assertEqual(head, bytes.fromhex("41000044"))
        durable = self.db.execute(
            "SELECT data FROM durable_versions WHERE block=0 AND generation=1").fetchone()[0]
        self.assertEqual(durable, bytes.fromhex("41000044"))
        receipt = self.db.execute("SELECT data FROM receipts WHERE ticket='t1'").fetchone()[0]
        self.assertEqual(receipt, bytes.fromhex("41000044"))

        # Settled barrier over the full range keeps one-way obligations but loses bytes.
        erased_barrier = self.db.execute(
            "SELECT state, data, redaction FROM barriers WHERE barrier='B4'").fetchone()
        self.assertEqual(tuple(erased_barrier), ("erased", None, "erase-bc"))
        obligations = {row["block"]: row["checksum"] for row in
                       self.db.execute("SELECT * FROM obligations WHERE barrier='B4'")}
        self.assertTrue(obligations)  # irreversible commitments survive
        answer = self.call("set4-again", "settle", barrier="B4")
        self.assertEqual(answer["status"], "barrier_evidence_erased")
        self.assertNotIn("data_hex", answer)

        # Pending barrier crossing the range is terminated as unfulfillable, no zero fake.
        terminated = self.db.execute(
            "SELECT state FROM barriers WHERE barrier='BP'").fetchone()[0]
        self.assertEqual(terminated, "terminated")
        answer = self.call("set-pending", "settle", barrier="BP")
        self.assertEqual(answer["status"], "barrier_terminated")
        self.assertNotIn("data_hex", answer)

        # Read receipts that exposed the bytes are emptied and their grants revoked whole.
        view = self.db.execute(
            "SELECT data, redaction FROM range_views WHERE read_id='view-R'").fetchone()
        self.assertEqual(tuple(view), (b"", "erase-bc"))
        grants = {row["grant_id"]: row for row in self.table("read_grants")}
        self.assertEqual((grants["G0"]["active"], grants["G0"]["redaction"]),
                         (0, "erase-bc"))
        self.assertEqual(grants["G1"]["active"], 1)  # disjoint grant survives

        # The exact [0,1) barrier never crossed the erased window: still certifies A.
        kept = self.call("set1-again", "settle", barrier="B1")
        self.assertEqual(kept["status"], "barrier_recovered")
        self.assertEqual(kept["data_hex"], "41")

        # Authority checks: ordinary grants cannot erase; erase-control cannot issue reads;
        # an issued erase grant cannot be widened or replayed at a higher cutoff.
        self.call("forged", "grant", "issuer_scope_mismatch", grant="X",
                  issuer="operations", view="durable", start=0, end=4)
        self.call("reserved", "grant", "erase_issuer_reserved", grant="X",
                  issuer="erase-control", view="durable", start=0, end=4)
        self.call("bad-erase", "erase", "erase_grant_unknown", erase="bad-erase",
                  grant="G0", start=1, end=3, cutoff_generation=1)
        self.call("wide-erase", "erase", "erase_range_mismatch", erase="wide-erase",
                  grant="EG", start=0, end=3, cutoff_generation=1)
        self.call("high-erase", "erase", "invalid_integer", erase="high-erase",
                  grant="EG", start=1, end=3, cutoff_generation=2)

        self.no_reversible_secret()
        report = self.audit_report()
        self.assertTrue(report["verified"], report)
        self.assertGreater(report["redacted_requests"], 0)
        self.assertTrue(all(item["end"] <= 3 for item in report["redaction_boundaries"]))


class SurvivalTest(ErasureScenario):
    def test_outside_bytes_survive_rewritten_generations_escape_the_old_erase(self):
        self.build_fixed_case()
        self.issue_erase()

        # Replaying the same full-range read request id returns the archived evidence
        # hole: no data field, no reversible bytes.
        again = self.call("read-R", "read", grant="G0", read_id="view-R",
                          start=0, end=4)
        self.assertIn("hole", again)
        self.assertNotIn("data_hex", again)
        # Even though R_A only ever read surviving byte A, the whole grant is revoked,
        # and its archived replay is the same hole rather than the surviving byte.
        ra = self.call("read-RA", "read", grant="G0", read_id="view-RA",
                       start=0, end=1)
        self.assertIn("hole", ra)
        self.assertNotIn("data_hex", ra)
        # A genuinely new request under the revoked grant is refused outright.
        self.call("read-fresh-rejected", "read", "grant_revoked_by_erasure",
                  grant="G0", read_id="fresh-rejected", start=0, end=1)
        # The independent, disjoint grant G1 still reads A.
        g1 = self.call("read-G1-new", "read", grant="G1", read_id="view-G1-2",
                       start=0, end=1)
        self.assertEqual(g1["data_hex"], "41")

        # Rewrite the erased window in a new generation; the old erase must not follow it.
        write = self.call("w2", "write", offset=1, data_hex="7879")
        new_generation = write["generation"]
        self.assertGreater(new_generation, 1)
        self.call("g2", "grant", grant="G2", issuer="publication", view="durable",
                  start=0, end=4)
        # Durable view before receipt still shows zeros inside the erased window.
        before = self.call("read-new-durable", "read", grant="G2",
                           read_id="view-before", start=0, end=4)
        self.assertEqual(before["data_hex"], "41000044")
        self.call("d2", "dispatch", ticket="t2", block=0, generation=new_generation,
                  fence=1)
        self.call("r2", "receipt", ticket="t2", fence=1, disposition="persisted",
                  data_hex="41787944")
        current = self.call("read-new", "read", grant="G2", read_id="view-new",
                            start=0, end=4)
        self.assertEqual(current["data_hex"], "41787944")

        # A new authorization may even capture bytes equal to the historical secret;
        # byte values alone never block a legitimate new generation.
        self.call("w3", "write", offset=1, data_hex="4243")
        gen3 = self.db.execute("SELECT generation FROM volume").fetchone()[0]
        self.call("d3", "dispatch", ticket="t3", block=0, generation=gen3, fence=1)
        self.call("r3", "receipt", ticket="t3", fence=1, disposition="persisted",
                  data_hex="41424344")
        self.call("g3", "grant", grant="G3", issuer="publication", view="durable",
                  start=0, end=4)
        revived_value = self.call("read-equal-value", "read", grant="G3",
                                  read_id="view-eq", start=0, end=4)
        self.assertEqual(revived_value["data_hex"], "41424344")

        # Re-sending the erase with the same request id and identical input replays the
        # archived result through journal idempotency; it cannot delete the new
        # generations nor terminate barriers again.
        repeat = self.call("erase-bc", "erase", grant="EG", start=1, end=3,
                           cutoff_generation=1)
        self.assertEqual(repeat["status"], "erased")
        head = self.db.execute("SELECT data FROM heads WHERE block=0").fetchone()[0]
        self.assertEqual(head, bytes.fromhex("41424344"))
        # A genuinely new erase attempt cannot reuse the consumed grant to catch the
        # generations that grew after the original cutoff.
        self.call("erase-again", "erase", "erase_grant_consumed",
                  erase="erase-again", grant="EG", start=1, end=3,
                  cutoff_generation=1)

        # The original historical B,C remain unavailable even though equal-valued new
        # bytes exist: the historical barrier and old read stay erased.
        old = self.call("set4-late", "settle", barrier="B4")
        self.assertEqual(old["status"], "barrier_evidence_erased")
        self.assertTrue(self.audit_report()["verified"])


class ReplayBoundaryTest(ErasureScenario):
    def test_old_requests_and_late_receipts_cannot_resurrect_the_secret(self):
        self.build_fixed_case()
        # Fail the open dispatch path mid-flight to prove late receipts are refused.
        self.issue_erase()
        self.restart()
        self.no_reversible_secret()

        # The in-flight ticket was structurally removed; a late persisted receipt cannot
        # land or reintroduce the secret, and the slot is free for an honest redispatch.
        self.assertIsNone(self.db.execute(
            "SELECT 1 FROM dispatches WHERE ticket='t-open'").fetchone())
        retry = self.call("r-open-late", "receipt", "ticket_unknown",
                          ticket="t-open", fence=1, disposition="persisted",
                          data_hex="41424344")

        # Re-sending the original write/dispatch/receipt command ids returns the archived,
        # redacted artifacts instead of re-introducing plaintext.
        for request_id in ("w1", "d1", "r1", "read-R", "read-RA", "set4"):
            row = self.db.execute(
                "SELECT original, result FROM command_journal WHERE request_id=?",
                (request_id,)).fetchone()
            self.assertIsNotNone(row)
            self.assertNotIn(SECRET, row["original"] + row["result"])

        # An unanswered erase must keep its grant's cutoff: a retry with the same request
        # id follows the original half-open range rather than recapturing new generations.
        self.call("w4", "write", offset=2, data_hex="99")
        grown = self.db.execute("SELECT generation FROM volume").fetchone()[0]
        self.assertGreater(grown, 1)
        replayed = self.call("erase-bc", "erase", grant="EG", start=1, end=3,
                             cutoff_generation=1)
        self.assertEqual(replayed["cutoff_generation"], 1)
        head = self.db.execute("SELECT data FROM heads WHERE block=0").fetchone()[0]
        # Generation-3 byte at offset 2 survives; only the generation-1 window was erased.
        self.assertEqual(head[2], 0x99)

        # Crash before commit: the single-store protocol rolls back and reports nothing.
        def crash(_db):
            raise RuntimeError("process terminated")

        erasure.CRASH_HOOK = crash
        try:
            self.call("eg2", "erase-grant", grant="EG2", start=1, end=2,
                      cutoff_generation=grown)
            with self.assertRaises(RuntimeError):
                self.call("erase-crash", "erase", erase="erase-crash",
                          grant="EG2", start=1, end=2, cutoff_generation=grown)
        finally:
            erasure.CRASH_HOOK = None
        # Rollback removed the erase ledger row and every byte-level effect; the grant
        # itself committed in an earlier transaction and remains available for retry.
        self.assertIsNone(self.db.execute(
            "SELECT 1 FROM erasures WHERE request_id='erase-crash'").fetchone())
        self.assertEqual(self.db.execute(
            "SELECT state FROM erase_grants WHERE grant_id='EG2'").fetchone()[0],
            "active")
        self.assertEqual(
            self.db.execute("SELECT data FROM heads WHERE block=0").fetchone()[0][1],
            head[1])
        # Re-issuing after the rolled-back attempt succeeds against the same cutoff.
        committed = self.call("erase-crash", "erase", erase="erase-crash",
                              grant="EG2", start=1, end=2, cutoff_generation=grown)
        self.assertEqual(committed["status"], "erased")
        self.restart()
        self.assertTrue(self.audit_report()["verified"])


class ReadonlyAuditTest(ErasureScenario):
    def test_export_carries_holes_and_audit_detects_tampering_outside_them(self):
        self.build_fixed_case()
        self.issue_erase()
        exported = self.export_json()
        redacted = [row for row in exported if row.get("redacted")]
        self.assertTrue(redacted)
        for row in redacted:
            self.assertIn("erased_by", row)
            self.assertIn("hole_kind", row)
            self.assertNotIn(SECRET, json.dumps(row))
        # Non-redacted originals still appear verbatim and remain replayable.
        self.assertTrue(any(row["request_id"] == "cfg" for row in exported))

        # Tampering with surviving, verifiable bytes must fail the read-only audit even
        # though part of the history is an evidence hole.
        def mutated(change):
            copy_path = Path(str(self.db_path) + ".mut")
            copy_path.unlink(missing_ok=True)
            with closing(sqlite3.connect(self.db_path)) as source:
                source.execute("VACUUM INTO ?", (str(copy_path),))
            with closing(sqlite3.connect(copy_path)) as db:
                db.execute(change)
                db.commit()
            with closing(store.connect(copy_path, readonly=True)) as ro:
                ro.execute("BEGIN")
                return store.audit(ro, SCHEMA, HANDLERS)

        head_tamper = mutated("UPDATE heads SET data=x'42000044' WHERE block=0")
        self.assertFalse(head_tamper["verified"])
        self.assertTrue(any("heads" in str(item) for item in head_tamper["differences"]))

        grant_tamper = mutated("UPDATE read_grants SET active=1 WHERE grant_id='G0'")
        self.assertFalse(grant_tamper["verified"])

        # Forging a hole without matching evidence is rejected explicitly.
        forged = mutated(
            "UPDATE command_journal SET original="
            "'{\"hole\":{\"request_id\":\"w1\",\"kind\":\"write\",\"erased_by\":[\"ghost\"]}}' "
            "WHERE request_id='w1'")
        self.assertFalse(forged["verified"])
        self.assertTrue(any("hole" in str(item) for item in forged["differences"]))

        # Deleting a journal row breaks sequence continuity instead of being skipped.
        deleted = mutated("DELETE FROM command_journal WHERE request_id='cfg'")
        self.assertFalse(deleted["verified"])

        # The untouched database still verifies and documents its deletion boundary.
        clean = self.audit_report()
        self.assertTrue(clean["verified"], clean)
        self.assertEqual(clean["replayed_requests"],
                         self.db.execute("SELECT count(*) FROM command_journal").fetchone()[0])
