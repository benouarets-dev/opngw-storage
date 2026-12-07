-- Content-addressed chunks within a bucket (opngw ADR-0161 §2). An object, a version or a part
-- refers to its data either as blobs (as before) or with a chunk manifest, stored in the same
-- column: `objects.blobs` and `versions.blobs` hold a JSON array of [blob id, size] for blobs or
-- a JSON object {"chunks": [[chunk id, size], ...]} for chunks; `parts.blob` holds a blob id or
-- such an object. Rows written before keep reading as blobs.

-- Each chunk of the bucket with its plaintext size and how many manifest entries refer to it.
-- `zero_since` is when the count dropped to 0 (Unix milliseconds), NULL while it is above.
-- The triggers below keep the counts in the transaction that changes the referring rows.
CREATE TABLE chunks (
    id TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    refs INTEGER NOT NULL,
    zero_since INTEGER
) STRICT, WITHOUT ROWID;

CREATE INDEX chunks_unused ON chunks (zero_since) WHERE refs <= 0;

-- Whether the parts of a multipart upload are written as chunks (decided when it starts).
ALTER TABLE uploads ADD COLUMN chunks INTEGER NOT NULL DEFAULT 0;

CREATE TRIGGER objects_chunks_insert AFTER INSERT ON objects
WHEN NEW.blobs LIKE '{%' BEGIN
    INSERT INTO chunks (id, size, refs)
        SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]'), 1
        FROM json_each(NEW.blobs, '$.chunks') WHERE true
    ON CONFLICT (id) DO UPDATE SET refs = refs + 1, zero_since = NULL;
END;

CREATE TRIGGER objects_chunks_update_new AFTER UPDATE OF blobs ON objects
WHEN NEW.blobs LIKE '{%' BEGIN
    INSERT INTO chunks (id, size, refs)
        SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]'), 1
        FROM json_each(NEW.blobs, '$.chunks') WHERE true
    ON CONFLICT (id) DO UPDATE SET refs = refs + 1, zero_since = NULL;
END;

CREATE TRIGGER objects_chunks_update_old AFTER UPDATE OF blobs ON objects
WHEN OLD.blobs LIKE '{%' BEGIN
    UPDATE chunks SET refs = refs - d.n
        FROM (SELECT json_extract(value, '$[0]') AS id, count(*) AS n
              FROM json_each(OLD.blobs, '$.chunks') GROUP BY 1) AS d
        WHERE chunks.id = d.id;
    UPDATE chunks SET zero_since = CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
        WHERE refs <= 0 AND zero_since IS NULL
          AND id IN (SELECT json_extract(value, '$[0]') FROM json_each(OLD.blobs, '$.chunks'));
END;

CREATE TRIGGER objects_chunks_delete AFTER DELETE ON objects
WHEN OLD.blobs LIKE '{%' BEGIN
    UPDATE chunks SET refs = refs - d.n
        FROM (SELECT json_extract(value, '$[0]') AS id, count(*) AS n
              FROM json_each(OLD.blobs, '$.chunks') GROUP BY 1) AS d
        WHERE chunks.id = d.id;
    UPDATE chunks SET zero_since = CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
        WHERE refs <= 0 AND zero_since IS NULL
          AND id IN (SELECT json_extract(value, '$[0]') FROM json_each(OLD.blobs, '$.chunks'));
END;

CREATE TRIGGER versions_chunks_insert AFTER INSERT ON versions
WHEN NEW.blobs LIKE '{%' BEGIN
    INSERT INTO chunks (id, size, refs)
        SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]'), 1
        FROM json_each(NEW.blobs, '$.chunks') WHERE true
    ON CONFLICT (id) DO UPDATE SET refs = refs + 1, zero_since = NULL;
END;

CREATE TRIGGER versions_chunks_update_new AFTER UPDATE OF blobs ON versions
WHEN NEW.blobs LIKE '{%' BEGIN
    INSERT INTO chunks (id, size, refs)
        SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]'), 1
        FROM json_each(NEW.blobs, '$.chunks') WHERE true
    ON CONFLICT (id) DO UPDATE SET refs = refs + 1, zero_since = NULL;
END;

CREATE TRIGGER versions_chunks_update_old AFTER UPDATE OF blobs ON versions
WHEN OLD.blobs LIKE '{%' BEGIN
    UPDATE chunks SET refs = refs - d.n
        FROM (SELECT json_extract(value, '$[0]') AS id, count(*) AS n
              FROM json_each(OLD.blobs, '$.chunks') GROUP BY 1) AS d
        WHERE chunks.id = d.id;
    UPDATE chunks SET zero_since = CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
        WHERE refs <= 0 AND zero_since IS NULL
          AND id IN (SELECT json_extract(value, '$[0]') FROM json_each(OLD.blobs, '$.chunks'));
END;

CREATE TRIGGER versions_chunks_delete AFTER DELETE ON versions
WHEN OLD.blobs LIKE '{%' BEGIN
    UPDATE chunks SET refs = refs - d.n
        FROM (SELECT json_extract(value, '$[0]') AS id, count(*) AS n
              FROM json_each(OLD.blobs, '$.chunks') GROUP BY 1) AS d
        WHERE chunks.id = d.id;
    UPDATE chunks SET zero_since = CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
        WHERE refs <= 0 AND zero_since IS NULL
          AND id IN (SELECT json_extract(value, '$[0]') FROM json_each(OLD.blobs, '$.chunks'));
END;

CREATE TRIGGER parts_chunks_insert AFTER INSERT ON parts
WHEN NEW.blob LIKE '{%' BEGIN
    INSERT INTO chunks (id, size, refs)
        SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]'), 1
        FROM json_each(NEW.blob, '$.chunks') WHERE true
    ON CONFLICT (id) DO UPDATE SET refs = refs + 1, zero_since = NULL;
END;

CREATE TRIGGER parts_chunks_update_new AFTER UPDATE OF blob ON parts
WHEN NEW.blob LIKE '{%' BEGIN
    INSERT INTO chunks (id, size, refs)
        SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]'), 1
        FROM json_each(NEW.blob, '$.chunks') WHERE true
    ON CONFLICT (id) DO UPDATE SET refs = refs + 1, zero_since = NULL;
END;

CREATE TRIGGER parts_chunks_update_old AFTER UPDATE OF blob ON parts
WHEN OLD.blob LIKE '{%' BEGIN
    UPDATE chunks SET refs = refs - d.n
        FROM (SELECT json_extract(value, '$[0]') AS id, count(*) AS n
              FROM json_each(OLD.blob, '$.chunks') GROUP BY 1) AS d
        WHERE chunks.id = d.id;
    UPDATE chunks SET zero_since = CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
        WHERE refs <= 0 AND zero_since IS NULL
          AND id IN (SELECT json_extract(value, '$[0]') FROM json_each(OLD.blob, '$.chunks'));
END;

-- Also for parts removed with their upload (ON DELETE CASCADE fires it).
CREATE TRIGGER parts_chunks_delete AFTER DELETE ON parts
WHEN OLD.blob LIKE '{%' BEGIN
    UPDATE chunks SET refs = refs - d.n
        FROM (SELECT json_extract(value, '$[0]') AS id, count(*) AS n
              FROM json_each(OLD.blob, '$.chunks') GROUP BY 1) AS d
        WHERE chunks.id = d.id;
    UPDATE chunks SET zero_since = CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
        WHERE refs <= 0 AND zero_since IS NULL
          AND id IN (SELECT json_extract(value, '$[0]') FROM json_each(OLD.blob, '$.chunks'));
END;
