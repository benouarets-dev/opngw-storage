-- Replication within a region (opngw ADR-0139).

-- The revision of every key: the bucket's primary assigns one from the bucket's counter whenever
-- the key's object or versions change; replicas keep the primary's. A key without object and
-- versions is a tombstone (deleted = 1) until it is pruned.
CREATE TABLE revs (
    bucket TEXT NOT NULL REFERENCES buckets (name) ON DELETE CASCADE,
    name TEXT NOT NULL,
    rev INTEGER NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0,
    -- When this node recorded the revision (Unix milliseconds).
    changed INTEGER NOT NULL,
    PRIMARY KEY (bucket, name)
) STRICT, WITHOUT ROWID;

-- Per bucket: the highest epoch this node promised (pushes of older epochs are refused), the
-- epoch it finished recovery for as primary, the revision counter and the settings' revision.
CREATE TABLE replica_state (
    bucket TEXT PRIMARY KEY REFERENCES buckets (name) ON DELETE CASCADE,
    promised INTEGER NOT NULL DEFAULT 0,
    recovered INTEGER NOT NULL DEFAULT 0,
    seq INTEGER NOT NULL DEFAULT 0,
    settings_rev INTEGER NOT NULL DEFAULT 0
) STRICT;

INSERT INTO replica_state (bucket, seq) SELECT name, 1 FROM buckets;
INSERT INTO revs (bucket, name, rev, deleted, changed)
    SELECT bucket, name, 1, 0, 0 FROM objects
    UNION SELECT bucket, name, 1, 0, 0 FROM versions;
UPDATE replica_state SET settings_rev = 1
    WHERE bucket IN (SELECT bucket FROM bucket_settings);
