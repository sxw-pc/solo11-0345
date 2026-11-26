from .support import Scenario


class WritebackScenarios(Scenario):
    def setup_volume(self, capacity=4):
        self.issue("configure", "configured", blocks=3, block_size=4, capacity=capacity)

    def write(self, offset, text, expected="write_admitted", **extra):
        return self.issue("write", expected, offset=offset, data_hex=text.hex(), **extra)

    def dispatch(self, ticket, block, generation, fence=1, expected="dispatched"):
        return self.issue("dispatch", expected, ticket=ticket, block=block,
                          generation=generation, fence=fence)

    def receipt(self, ticket, data, expected="receipt_advanced", fence=1):
        args = {"disposition": "failed"} if data is None else {
            "disposition": "persisted", "data_hex": data.hex()}
        return self.issue("receipt", expected, ticket=ticket, fence=fence, **args)

    def grant(self, name, issuer, view):
        self.issue("grant", "range_granted", grant=name, issuer=issuer, view=view, start=1, end=9)

    def read(self, name, grant, start, end, expected="range_read"):
        return self.issue("read", expected, read_id=name, grant=grant, start=start, end=end)

    def test_out_of_order_receipts_complete_exact_old_range(self):
        self.setup_volume()
        self.write(1, b"ABCDE")
        self.issue("capture", "barrier_captured", barrier="release", start=1, end=6)
        self.assertEqual(self.dispatch("old", 0, 1)["data_hex"], b"\0ABC".hex())
        self.write(2, b"XY")
        self.dispatch("new", 0, 2)
        self.receipt("new", b"\0AXY")
        self.assertEqual(self.issue("settle", "barrier_waiting", barrier="release")["missing"],
                         [[0, 1], [1, 1]])
        self.receipt("old", b"\0ABC", "receipt_historical")
        self.dispatch("tail", 1, 1)
        self.restart()
        self.receipt("tail", b"DE\0\0")
        proof = self.issue("settle", "barrier_complete", barrier="release")
        self.assertEqual(proof["data_hex"], b"ABCDE".hex())
        self.grant("shipping", "publication", "durable")
        result = self.read("forward", "shipping", 1, 6)
        self.assertEqual((result["data_hex"], result["versions"]), (b"AXYDE".hex(), [[0, 2], [1, 1]]))
        self.assertEqual(self.issue("settle", "barrier_recovered", barrier="release")["data_hex"],
                         b"ABCDE".hex())
        self.verified()

    def test_capacity_failure_fence_recovery_and_exact_redispatch(self):
        self.setup_volume(capacity=2)
        self.write(2, b"ABCD")
        self.issue("capture", "barrier_captured", barrier="batch", start=2, end=6)
        self.dispatch("old", 0, 1)
        self.write(3, b"XYZ", "dirty_capacity", expect_generation=1)
        self.issue("rotate", "fence_advanced", fence=1)
        self.restart()
        self.receipt("old", b"\0\0AB", "stale_receipt")
        self.dispatch("stale", 1, 1, expected="stale_fence")
        self.assertEqual(self.dispatch("new", 0, 1, 2)["data_hex"], b"\0\0AB".hex())
        self.receipt("new", b"\0\0BB", "receipt_bytes_mismatch", fence=2)
        self.receipt("new", None, "retry_queued", fence=2)
        self.dispatch("retry", 0, 1, 2)
        self.receipt("retry", b"\0\0AB", fence=2)
        self.dispatch("second", 1, 1, 2)
        self.receipt("second", b"CD\0\0", fence=2)
        self.assertEqual(self.issue("settle", "barrier_complete", barrier="batch")["data_hex"], b"ABCD".hex())
        self.write(3, b"XYZ", expect_generation=1)
        self.write(1, b"m", "generation_conflict", expect_generation=1)
        self.verified()

    def test_independent_issuers_select_different_bytes_for_same_range(self):
        self.setup_volume()
        self.write(1, b"abc")
        self.issue("grant", "issuer_scope_mismatch", grant="forged", issuer="operations",
                   view="durable", start=1, end=4)
        self.grant("ops", "operations", "working")
        self.grant("pub", "publication", "durable")
        working = self.read("same-range-a", "ops", 1, 4)
        durable = self.read("same-range-b", "pub", 1, 4)
        self.assertEqual(working["data_hex"], b"abc".hex())
        self.assertEqual(durable["data_hex"], "000000")
        self.read("out-of-scope", "ops", 0, 3, "range_unauthorized")
        self.dispatch("working", 0, 1)
        self.receipt("working", b"\0abc")
        self.assertEqual(self.read("pub-after", "pub", 1, 4)["data_hex"], working["data_hex"])
        self.issue("revoke", "issuer_scope_mismatch", grant="ops", issuer="publication")
        self.issue("revoke", "grant_revoked", grant="ops", issuer="operations")
        self.read("revoked", "ops", 1, 4, "range_unauthorized")
        self.verified()

    def test_coalesce_only_unpinned_undispatched_bytes(self):
        self.setup_volume(capacity=1)
        self.write(0, b"A")
        self.write(1, b"B")
        self.dispatch("lost", 0, 1, expected="dirty_generation_missing")
        self.issue("capture", "barrier_captured", barrier="pinned", start=0, end=2)
        self.write(1, b"C", "dirty_capacity")
        self.dispatch("pinned-ticket", 0, 2)
        self.receipt("pinned-ticket", b"AB\0\0")
        self.write(1, b"C")
        self.assertEqual(self.issue("settle", "barrier_complete", barrier="pinned")["data_hex"], b"AB".hex())
        self.verified()

    def test_failed_obsolete_ticket_frees_slot_and_closed_receipt_is_immutable(self):
        self.setup_volume(capacity=2)
        self.write(0, b"A")
        self.dispatch("old", 0, 1)
        self.write(0, b"B")
        self.receipt("old", None, "obsolete_discarded")
        self.receipt("old", None, "receipt_recovered")
        self.receipt("old", b"A\0\0\0", "receipt_conflict")
        self.write(4, b"C")
        self.write(8, b"D", "dirty_capacity")
        self.verified()

    def test_fence_keeps_superseded_generation_pinned_by_pending_barrier(self):
        self.setup_volume(capacity=2)
        self.write(0, b"A")
        self.issue("capture", "barrier_captured", barrier="pinned", start=0, end=1)
        self.dispatch("old", 0, 1)
        self.write(0, b"B")
        advanced = self.issue("rotate", "fence_advanced", fence=1)
        self.assertEqual(advanced["discarded"], 0)
        self.dispatch("old-again", 0, 1, 2)
        self.receipt("old-again", b"A\0\0\0", fence=2)
        self.assertEqual(self.issue("settle", "barrier_complete", barrier="pinned")["data_hex"], "41")
        self.verified()

    def test_zero_range_and_unchanged_writes_need_no_slots(self):
        self.setup_volume(capacity=1)
        self.write(0, bytes(12), "unchanged")
        self.issue("capture", "barrier_captured", barrier="zero", start=3, end=11)
        result = self.issue("settle", "barrier_complete", barrier="zero")
        self.assertEqual(result["data_hex"], bytes(8).hex())
        self.write(12, b"A", "invalid_integer")
        self.verified()
