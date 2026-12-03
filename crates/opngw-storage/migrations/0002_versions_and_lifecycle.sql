-- Versioning and lifecycle rules per bucket, set through the S3 API (PutBucketVersioning,
-- PutBucketLifecycleConfiguration).
CREATE TABLE bucket_settings (
    bucket TEXT PRIMARY KEY REFERENCES buckets (name) ON DELETE CASCADE,
    -- '' (never enabled), 'Enabled' or 'Suspended'.
    versioning TEXT NOT NULL DEFAULT '',
    -- Lifecycle rules as JSON (an array); '[]': none.
    lifecycle TEXT NOT NULL DEFAULT '[]'
) STRICT;

-- The version id of the current object; 'null' for objects written without versioning.
ALTER TABLE objects ADD COLUMN version TEXT NOT NULL DEFAULT 'null';

-- Noncurrent versions and delete markers. A key without a current object whose newest version
-- is a delete marker counts as deleted.
CREATE TABLE versions (
    bucket TEXT NOT NULL REFERENCES buckets (name) ON DELETE CASCADE,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    size INTEGER NOT NULL,
    etag TEXT NOT NULL,
    headers TEXT NOT NULL,
    blobs TEXT NOT NULL,
    modified INTEGER NOT NULL,
    -- When it stopped being the current version (Unix milliseconds).
    replaced INTEGER NOT NULL,
    delete_marker INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, name, version)
) STRICT, WITHOUT ROWID;

CREATE INDEX versions_by_age ON versions (bucket, replaced);
