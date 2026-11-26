"""Compare randomized overlapping writes with a bytearray and persisted receipts."""
import random

from writeback import store
from writeback.service import HANDLERS
from .support import Scenario


class ByteModelTest(Scenario):
    def test_120_random_overlaps_and_barriers_match_independent_byte_oracle(self):
        self.issue("configure", "configured", blocks=7, block_size=5, capacity=20)
        oracle = bytearray(35)
        rng = random.Random(1311)
        self.issue("grant", "range_granted", grant="all", issuer="operations",
                   view="working", start=0, end=35)
        for step in range(120):
            start = rng.randrange(35)
            size = rng.randrange(1, min(35 - start, 12) + 1)
            body = rng.randbytes(size)
            old = oracle[start:start + size]
            self.issue("write", "unchanged" if old == body else "write_admitted",
                       offset=start, data_hex=body.hex())
            oracle[start:start + size] = body
            lo = rng.randrange(35)
            hi = rng.randrange(lo + 1, 36)
            result = self.issue("read", "range_read", grant="all", read_id=f"r{step}", start=lo, end=hi)
            self.assertEqual(result["data_hex"], oracle[lo:hi].hex())
            if step % 8 != 0:
                continue
            self.issue("capture", "barrier_captured", barrier=f"a{step}", start=lo, end=hi)
            slots = list(self.db.execute("SELECT block,generation,data FROM dirty_slots"))
            rng.shuffle(slots)
            for block, generation, data in slots:
                ticket = f"{step}:{block}:{generation}"
                self.issue("dispatch", "dispatched", ticket=ticket, block=block, generation=generation, fence=1)
                self.issue("receipt", "receipt_advanced", ticket=ticket, fence=1,
                           disposition="persisted", data_hex=data.hex())
            result = self.issue("settle", "barrier_complete", barrier=f"a{step}")
            self.assertEqual(result["data_hex"], oracle[lo:hi].hex())
        self.verified()

    def test_request_id_conflict_preserves_original_and_business_state(self):
        self.issue("configure", "configured", blocks=2, block_size=3, capacity=2)
        request = {"offset": 0, "data_hex": "01"}
        first = store.update(self.db, HANDLERS, "same", "write", request)
        self.index += 1
        self.assertEqual(first, store.update(self.db, HANDLERS, "same", "write", request))
        conflict = store.update(self.db, HANDLERS, "same", "write", {**request, "data_hex": "02"})
        self.assertEqual(conflict["status"], "request_id_conflict")
        self.assertEqual(tuple(self.db.execute("SELECT generation,data FROM heads").fetchone()), (1, b"\1\0\0"))
        self.verified()
