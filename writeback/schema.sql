BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS command_journal (
    seq INTEGER PRIMARY KEY CHECK(seq > 0),
    request_id TEXT NOT NULL UNIQUE,
    original TEXT NOT NULL,
    result TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS journal_head (id INTEGER PRIMARY KEY CHECK(id=1), last_seq INTEGER NOT NULL);
INSERT OR IGNORE INTO journal_head VALUES (1,0);

CREATE TABLE IF NOT EXISTS volume (
    id INTEGER PRIMARY KEY CHECK (id=1), blocks INTEGER NOT NULL, block_size INTEGER NOT NULL,
    capacity INTEGER NOT NULL, generation INTEGER NOT NULL, fence INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS heads (
    block INTEGER PRIMARY KEY, generation INTEGER NOT NULL, data BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS dirty_slots (
    block INTEGER NOT NULL, generation INTEGER NOT NULL, data BLOB NOT NULL,
    PRIMARY KEY (block, generation)
);
CREATE TABLE IF NOT EXISTS dispatches (
    ticket TEXT PRIMARY KEY, block INTEGER NOT NULL, generation INTEGER NOT NULL,
    fence INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('open','persisted','failed','fenced'))
);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_per_slot ON dispatches (block,generation) WHERE state='open';
CREATE TABLE IF NOT EXISTS receipts (
    ticket TEXT PRIMARY KEY REFERENCES dispatches, disposition TEXT NOT NULL, data BLOB
);
CREATE TABLE IF NOT EXISTS durable_versions (
    block INTEGER NOT NULL, generation INTEGER NOT NULL, data BLOB NOT NULL,
    PRIMARY KEY (block,generation)
);
-- Barrier lifecycle gains two terminal erase states:
--   terminated: a pending capture crossed an erased range and can never be certified;
--   erased:     a completed capture had its reversible bytes removed while the one-way
--               obligations (slice checksums) remain as irreversible commitments.
CREATE TABLE IF NOT EXISTS barriers (
    barrier TEXT PRIMARY KEY, start INTEGER NOT NULL, end INTEGER NOT NULL,
    captured_generation INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending','complete','terminated','erased')),
    data BLOB, redaction TEXT
);
CREATE TABLE IF NOT EXISTS obligations (
    barrier TEXT NOT NULL REFERENCES barriers, block INTEGER NOT NULL, generation INTEGER NOT NULL,
    checksum TEXT NOT NULL, PRIMARY KEY (barrier,block)
);
CREATE INDEX IF NOT EXISTS retained_version ON obligations (block,generation);
CREATE TABLE IF NOT EXISTS read_grants (
    grant_id TEXT PRIMARY KEY, issuer TEXT NOT NULL, view TEXT NOT NULL, start INTEGER NOT NULL,
    end INTEGER NOT NULL, active INTEGER NOT NULL, redaction TEXT
);
CREATE TABLE IF NOT EXISTS range_views (
    read_id TEXT PRIMARY KEY, grant_id TEXT NOT NULL REFERENCES read_grants,
    start INTEGER NOT NULL, end INTEGER NOT NULL, versions TEXT NOT NULL, data BLOB NOT NULL,
    redaction TEXT
);

-- Dedicated erase authority. The issuer label is fixed to erase-control and the half-open
-- range plus the volume generation at issuance are immutable: a grant can never be widened
-- and its cutoff can never be raised. Normal read grants live in a different table and
-- cannot be presented here.
CREATE TABLE IF NOT EXISTS erase_grants (
    grant_id TEXT PRIMARY KEY,
    issuer TEXT NOT NULL CHECK(issuer='erase-control'),
    start INTEGER NOT NULL, end INTEGER NOT NULL,
    cutoff_generation INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('active','consumed'))
);
-- One row per committed erase command. Replaying the same request id is journal idempotency;
-- reusing a consumed grant is rejected so a new generation can never be caught by an old grant.
CREATE TABLE IF NOT EXISTS erasures (
    request_id TEXT PRIMARY KEY, grant_id TEXT NOT NULL REFERENCES erase_grants,
    start INTEGER NOT NULL, end INTEGER NOT NULL, cutoff_generation INTEGER NOT NULL,
    seq INTEGER NOT NULL
);
-- Bounded, irreversible evidence holes. Every object whose reversible payload was removed
-- keeps a row describing what was redacted, by which erase, and at which byte boundary.
CREATE TABLE IF NOT EXISTS evidence_holes (
    request_id TEXT NOT NULL, kind TEXT NOT NULL, erased_by TEXT NOT NULL,
    start INTEGER NOT NULL, end INTEGER NOT NULL, detail TEXT NOT NULL,
    PRIMARY KEY (request_id, kind, erased_by)
);
COMMIT;
