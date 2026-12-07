//! The chunk table of each shard (opngw ADR-0161 §2, §3): every chunk of the bucket with its
//! size and reference count. Triggers (migration 0005) change the counts in the transaction that
//! writes the rows referring to the chunks; collection removes what nothing refers to.

use std::collections::HashSet;

use uuid::Uuid;

use super::{Meta, MetaResult, uint};
use crate::chunk::ChunkId;

impl Meta {
    /// Opens `bucket`'s shard (splitting it from the node database first), so its directory is
    /// in place before chunk files are written into it.
    pub(crate) async fn prepare(&self, bucket: &str) -> MetaResult<()> {
        self.pool(bucket).await.map(drop)
    }

    /// Buckets whose rows are in shards (only they can have chunks).
    pub(crate) async fn sharded_buckets(&self) -> MetaResult<Vec<String>> {
        self.sharded().await
    }

    /// How many manifest entries refer to a chunk of `bucket`; `None` without a row for it.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn chunk_refs(&self, bucket: &str, id: &ChunkId) -> MetaResult<Option<u64>> {
        let pool = self.pool(bucket).await?;
        let refs: Option<i64> = sqlx::query_scalar("SELECT refs FROM chunks WHERE id = ?")
            .bind(id.to_string())
            .fetch_optional(&pool)
            .await?;
        Ok(refs.map(uint))
    }

    /// A page of `bucket`'s chunks in use (count above 0), by id, after `after`: ids and
    /// plaintext sizes, for the scrub (opngw ADR-0161 §3).
    ///
    /// # Errors
    ///
    /// Returns database errors, and [`super::MetaError::Corrupt`] for a malformed id.
    pub(crate) async fn chunks_in_use(
        &self,
        bucket: &str,
        after: Option<&ChunkId>,
        limit: u32,
    ) -> MetaResult<Vec<(ChunkId, u64)>> {
        let pool = self.pool(bucket).await?;
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT id, size FROM chunks WHERE refs > 0 AND id > ? ORDER BY id LIMIT ?",
        )
        .bind(after.map_or_else(String::new, ToString::to_string))
        .bind(i64::from(limit))
        .fetch_all(&pool)
        .await?;
        rows.into_iter()
            .map(|(id, size)| {
                id.parse()
                    .map(|id| (id, uint(size)))
                    .map_err(|_| super::MetaError::Corrupt("chunk id"))
            })
            .collect()
    }

    /// How many of `bucket`'s chunks are in use.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub(crate) async fn chunks_in_use_count(&self, bucket: &str) -> MetaResult<u64> {
        let pool = self.pool(bucket).await?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM chunks WHERE refs > 0")
            .fetch_one(&pool)
            .await?;
        Ok(uint(count))
    }

    /// Collects `bucket`'s chunks under its shard's write lock, so no write commits a reference
    /// meanwhile: rows whose count has been 0 since before `unused_before` (Unix milliseconds),
    /// and the `orphans` (old files) without a row. `remove` removes a chunk's file and says
    /// whether it is gone (it leaves chunks held by writes in flight); the rows of removed
    /// chunks go. Returns how many chunks were removed.
    pub(crate) async fn collect_chunks(
        &self,
        bucket: &str,
        unused_before: i64,
        orphans: &[ChunkId],
        mut remove: impl FnMut(&ChunkId) -> bool,
    ) -> MetaResult<usize> {
        let mut tx = self.write(bucket).await?;
        let unused: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM chunks WHERE refs <= 0 AND zero_since <= ? ORDER BY zero_since",
        )
        .bind(unused_before)
        .fetch_all(&mut *tx)
        .await?;
        let mut removed = HashSet::new();
        for text in unused {
            let id = text.parse::<ChunkId>().ok();
            if id.as_ref().is_none_or(&mut remove) {
                sqlx::query("DELETE FROM chunks WHERE id = ? AND refs <= 0")
                    .bind(&text)
                    .execute(&mut *tx)
                    .await?;
                removed.extend(id);
            }
        }
        let mut swept = 0;
        for id in orphans.iter().filter(|id| !removed.contains(*id)) {
            let row: Option<i64> = sqlx::query_scalar("SELECT 1 FROM chunks WHERE id = ?")
                .bind(id.to_string())
                .fetch_optional(&mut *tx)
                .await?;
            if row.is_none() && remove(id) {
                swept += 1;
            }
        }
        tx.commit().await?;
        Ok(removed.len() + swept)
    }

    /// The blobs `bucket`'s objects, versions and parts refer to.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub(crate) async fn bucket_blobs(&self, bucket: &str) -> MetaResult<HashSet<Uuid>> {
        let pool = self.pool(bucket).await?;
        let mut ids = HashSet::new();
        Self::referenced_in(&pool, &mut ids).await?;
        Ok(ids)
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use crate::chunk::ChunkId;
    use crate::meta::{Condition, Meta, Object};

    fn object(key: &str, chunks: &[(ChunkId, u64)]) -> Object {
        Object {
            key: key.to_owned(),
            size: chunks.iter().map(|(_, s)| s).sum(),
            etag: "e".to_owned(),
            headers: crate::meta::Headers::new(),
            blobs: Vec::new(),
            chunks: Some(chunks.to_vec()),
            modified: 1,
        }
    }

    #[tokio::test]
    async fn counts_follow_objects_and_versions() {
        let dir = std::env::temp_dir().join(format!("opngw-chunks-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let meta = Meta::open(&dir.join("meta.db")).await.unwrap();
        meta.set_buckets(&[("b".to_owned(), Uuid::new_v4())], 0)
            .await
            .unwrap();
        let (x, y, z) = (ChunkId([1; 32]), ChunkId([2; 32]), ChunkId([3; 32]));
        let refs = async |id: &ChunkId| meta.chunk_refs("b", id).await.unwrap();
        let put = async |o: &Object| {
            meta.put_object("b", o, &Condition::default())
                .await
                .unwrap();
        };
        // A chunk twice in one manifest counts twice.
        put(&object("k", &[(x, 5), (y, 6), (x, 5)])).await;
        assert_eq!((refs(&x).await, refs(&y).await), (Some(2), Some(1)));
        assert_eq!(
            meta.object("b", "k").await.unwrap().unwrap().chunks,
            Some(vec![(x, 5), (y, 6), (x, 5)])
        );
        // An overwrite moves the counts in the same transaction.
        put(&object("k", &[(y, 6), (z, 7)])).await;
        assert_eq!(
            (refs(&x).await, refs(&y).await, refs(&z).await),
            (Some(0), Some(1), Some(1))
        );
        // With versioning the old object keeps its chunks as a noncurrent version.
        meta.set_versioning("b", true).await.unwrap();
        put(&object("k", &[(x, 5)])).await;
        assert_eq!(
            (refs(&x).await, refs(&y).await, refs(&z).await),
            (Some(1), Some(1), Some(1))
        );
        meta.delete_object("b", "k").await.unwrap();
        assert_eq!(refs(&x).await, Some(1));
        // A key's state carries its manifests, each chunk once.
        let state = meta.key_state("b", "k").await.unwrap();
        assert_eq!(state.blobs().unwrap(), Vec::new());
        let mut chunks = state.chunks().unwrap();
        chunks.sort();
        assert_eq!(chunks, vec![(x, 5), (y, 6), (z, 7)]);
        for version in meta
            .list_versions("b", "", "", 100)
            .await
            .unwrap()
            .0
            .into_iter()
            .map(|v| v.version)
        {
            meta.delete_version("b", "k", &version).await.unwrap();
        }
        assert_eq!(
            (refs(&x).await, refs(&y).await, refs(&z).await),
            (Some(0), Some(0), Some(0))
        );
        // Collection removes them once they have been unused long enough.
        let count = meta
            .collect_chunks("b", i64::MAX, &[], |_| true)
            .await
            .unwrap();
        assert_eq!(count, 3);
        assert_eq!(refs(&x).await, None);
        let _ = std::fs::remove_dir_all(dir);
    }
}
