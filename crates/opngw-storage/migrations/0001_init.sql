-- Buckets come from the control plane; objects, multipart uploads and parts belong to them.
CREATE TABLE buckets (
    name TEXT PRIMARY KEY,
    -- Id from the control plane: a bucket removed and created again gets a new one.
    id TEXT NOT NULL,
    created INTEGER NOT NULL
) STRICT;

CREATE TABLE objects (
    bucket TEXT NOT NULL REFERENCES buckets (name) ON DELETE CASCADE,
    name TEXT NOT NULL,
    size INTEGER NOT NULL,
    etag TEXT NOT NULL,
    -- Stored response headers and user metadata (JSON object).
    headers TEXT NOT NULL,
    -- Blob ids and sizes, in order (JSON array of [id, size]).
    blobs TEXT NOT NULL,
    -- Unix milliseconds.
    modified INTEGER NOT NULL,
    PRIMARY KEY (bucket, name)
) STRICT, WITHOUT ROWID;

CREATE TABLE uploads (
    id TEXT PRIMARY KEY,
    bucket TEXT NOT NULL REFERENCES buckets (name) ON DELETE CASCADE,
    name TEXT NOT NULL,
    headers TEXT NOT NULL,
    created INTEGER NOT NULL
) STRICT;

CREATE INDEX uploads_by_bucket ON uploads (bucket, name);

CREATE TABLE parts (
    upload TEXT NOT NULL REFERENCES uploads (id) ON DELETE CASCADE,
    number INTEGER NOT NULL,
    size INTEGER NOT NULL,
    -- MD5 hex of the part.
    etag TEXT NOT NULL,
    blob TEXT NOT NULL,
    modified INTEGER NOT NULL,
    PRIMARY KEY (upload, number)
) STRICT;
