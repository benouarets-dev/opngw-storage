-- A metadata shard per bucket (opngw ADR-0161 §1): `<data dir>/buckets/<bucket id>/meta.db`
-- holds the bucket's rows (with the same schema). A bucket is marked once its rows have moved
-- out of the node database; unmarked buckets keep theirs here until they are split.
ALTER TABLE buckets ADD COLUMN sharded INTEGER NOT NULL DEFAULT 0;
