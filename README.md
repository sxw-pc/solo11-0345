# Cache Write-back Barrier

An offline fixed-size write-back volume. Commands carry caller identifiers and explicit fence tokens. The durable backend is modeled by immutable persisted receipt versions in SQLite. Dispatch returns the exact block bytes that a real backend would receive.

| Subsystem | Operations | Business data |
| --- | --- | --- |
| Admission | configure, write | Volume geometry, latest block heads, dirty versions |
| Dispatch and receipts | dispatch, receipt, rotate | Per-version dispatch tickets, backend receipts, durable versions |
| Exact range proofs | capture, settle, grant, revoke, read | Barrier obligations and results, independent range grants and read receipts |

```text
python -B -m writeback --db demo.sqlite demo
python -B -m writeback --db demo.sqlite snapshot barriers
python -B -m writeback --db demo.sqlite audit
python -B -m writeback --db demo.sqlite command custom-read read "JSON object with read_id, grant, start, end"
python -B -m unittest discover -s tests -t . -v
```

A write uses a zero-based byte offset and hexadecimal bytes. Range reads and barriers use half-open bounds. The cache counts full dirty versions, including outstanding versions of the same block. Writes coalesce an undispatched and unpinned previous version. An oversized write leaves every block and generation unchanged. Reads under an operations grant inspect current cached bytes. Reads under a publication grant inspect the highest durable revision of each block, including zero-filled unwritten blocks. A publication range view can combine block revisions. The barrier operation supplies coherent historical range proof when the application needs an exact captured view.

A ticket pins its block generation as an in-flight slot. A matching persisted receipt closes it and retains the certified bytes. An older receipt arriving later is historical evidence and leaves the newest durable block visible. A failed or fenced ticket releases obsolete bytes and preserves current heads or bytes owed to existing barriers. Ticket issuance and acknowledgement require the current fence. A capture records the versions and slice checksums visible when it runs. Settle waits for every required version and certifies the resulting bytes, even if newer generations are already durable.

The demo first commits a newer block version, waits on its older range barrier, receives historical bytes, rotates the fence and reissues a delayed tail block. Its barrier recovers the original bytes while publication reads the newer working bytes once their receipt is durable.

Use separate IDs for separate attempts after a state change. The same request ID with identical input returns its archived result. A different command with a reused ID is rejected. Commands, business data and command decisions commit atomically. Snapshot, export and audit read a consistent SQLite transaction. Audit executes original commands in memory and compares every table and each archived result. A mismatch exits with status 1.

The demo and tests need Python 3.11+ and SQLite from the standard library. The simulator uses a fixed volume, one logical writer generation and trusted local roles. It does not contact a block device. Rotation addresses lost process ownership, while proof retention is intentionally unbounded for the history kept by this model.
