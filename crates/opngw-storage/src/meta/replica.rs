//! Metadata of replication (opngw ADR-0139): revisions of keys and settings, the state of a key
//! as it travels between replicas, digests and key lists for repair, epochs for fencing.

use std::collections::HashSet;

use ring::digest;
use serde::{Deserialize, Serialize};
use tokio_stream::StreamExt as _;
use uuid::Uuid;

use super::{Meta, MetaError, MetaResult, decode_blobs, decode_data};
use crate::chunk::ChunkId;

/// Tombstones of deleted keys are kept this long (milliseconds).
pub const TOMBSTONE_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// One stored row of a key: the current object or a noncurrent version or delete marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    /// Version id (`null` without versioning).
    pub version: String,
    /// Size in bytes.
    pub size: i64,
    /// `ETag` without quotes.
    pub etag: String,
    /// Stored headers (JSON object).
    pub headers: String,
    /// Blob ids and sizes (JSON array of `[id, size]`).
    pub blobs: String,
    /// Last modification, Unix milliseconds.
    pub modified: i64,
    /// When a noncurrent version stopped being current (0 for the current object).
    #[serde(default)]
    pub replaced: i64,
    /// Whether it is a delete marker.
    #[serde(default)]
    pub delete_marker: bool,
}

impl Row {
    /// The blobs it refers to, with their sizes (none for a row stored as chunks).
    ///
    /// # Errors
    ///
    /// Returns [`MetaError::Corrupt`] for a malformed blob list.
    pub fn blobs(&self) -> MetaResult<Vec<(Uuid, u64)>> {
        decode_blobs(&self.blobs)
    }

    /// The chunks it refers to, with their sizes, in manifest order (none for a row stored as
    /// blobs).
    ///
    /// # Errors
    ///
    /// Returns [`MetaError::Corrupt`] for a malformed manifest or blob list.
    pub fn chunks(&self) -> MetaResult<Vec<(ChunkId, u64)>> {
        Ok(decode_data(&self.blobs)?.1.unwrap_or_default())
    }
}

/// Everything stored for one key, with its revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyState {
    /// Key.
    pub name: String,
    /// Revision (0: never written).
    pub rev: i64,
    /// The current object.
    pub current: Option<Row>,
    /// Noncurrent versions and delete markers.
    #[serde(default)]
    pub versions: Vec<Row>,
}

impl KeyState {
    /// Every blob the key refers to, with its size.
    ///
    /// # Errors
    ///
    /// Returns [`MetaError::Corrupt`] for a malformed blob list.
    pub fn blobs(&self) -> MetaResult<Vec<(Uuid, u64)>> {
        let mut all = Vec::new();
        for row in self.current.iter().chain(&self.versions) {
            all.extend(row.blobs()?);
        }
        Ok(all)
    }

    /// Every chunk the key refers to with its size, each once (opngw ADR-0161 §4).
    ///
    /// # Errors
    ///
    /// Returns [`MetaError::Corrupt`] for a malformed manifest or blob list.
    pub fn chunks(&self) -> MetaResult<Vec<(ChunkId, u64)>> {
        let mut seen = HashSet::new();
        let mut all = Vec::new();
        for row in self.current.iter().chain(&self.versions) {
            all.extend(row.chunks()?.into_iter().filter(|(id, _)| seen.insert(*id)));
        }
        Ok(all)
    }

    /// Whether nothing is stored (a deleted key).
    #[must_use]
    pub const fn is_deleted(&self) -> bool {
        self.current.is_none() && self.versions.is_empty()
    }
}

/// A bucket's settings with their revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsState {
    /// Revision (0: never set).
    pub rev: i64,
    /// `''`, `Enabled` or `Suspended`.
    pub versioning: String,
    /// Lifecycle rules (JSON array).
    pub lifecycle: String,
}

/// A key's revision in a key list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevEntry {
    /// Key.
    pub name: String,
    /// Revision.
    pub rev: i64,
    /// Whether it is a tombstone.
    #[serde(default)]
    pub deleted: bool,
}

/// When a replicated state replaces the local one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyRule {
    /// Only when it is newer (pushes and recovery).
    Newer,
    /// When it differs and is newer, or the local state is not newer than the primary's counter
    /// at the start of a repair pass (the primary's state is authoritative).
    Authoritative {
        /// The primary's counter when the pass started.
        snapshot: i64,
    },
}

impl ApplyRule {
    /// Whether a state of revision `incoming` replaces the local one of revision `local`.
    #[must_use]
    pub const fn applies(self, local: i64, incoming: i64) -> bool {
        match self {
            Self::Newer => incoming > local,
            Self::Authoritative { snapshot } => {
                incoming != local && (incoming > local || local <= snapshot)
            }
        }
    }
}

/// Replication counters of a bucket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplicaCounters {
    /// Highest epoch promised.
    pub promised: i64,
    /// Epoch this node finished recovery for as primary.
    pub recovered: i64,
    /// Revision counter.
    pub seq: i64,
    /// Revision of the settings.
    pub settings_rev: i64,
}

/// A bucket's digest: live keys with their revisions and the settings' revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Digest {
    /// Live keys.
    pub keys: u64,
    /// SHA-256 (hex) over the names and revisions in key order and the settings' revision.
    pub hash: String,
}

fn rows_of(rows: &[sqlx::sqlite::SqliteRow], versions: bool) -> MetaResult<Vec<Row>> {
    use sqlx::Row as _;
    rows.iter()
        .map(|r| {
            Ok(Row {
                version: r.try_get("version")?,
                size: r.try_get("size")?,
                etag: r.try_get("etag")?,
                headers: r.try_get("headers")?,
                blobs: r.try_get("blobs")?,
                modified: r.try_get("modified")?,
                replaced: if versions { r.try_get("replaced")? } else { 0 },
                delete_marker: versions && r.try_get::<i64, _>("delete_marker")? == 1,
            })
        })
        .collect()
}

fn ids(rows: &[String]) -> MetaResult<HashSet<Uuid>> {
    let mut all = HashSet::new();
    for blobs in rows {
        all.extend(decode_blobs(blobs)?.into_iter().map(|(id, _)| id));
    }
    Ok(all)
}

impl Meta {
    /// The next revision of `bucket` (inside a write transaction).
    async fn next_rev(tx: &mut sqlx::SqliteConnection, bucket: &str) -> MetaResult<i64> {
        sqlx::query(
            "INSERT INTO replica_state (bucket) VALUES (?) ON CONFLICT (bucket) DO NOTHING",
        )
        .bind(bucket)
        .execute(&mut *tx)
        .await?;
        Ok(sqlx::query_scalar(
            "UPDATE replica_state SET seq = seq + 1 WHERE bucket = ? RETURNING seq",
        )
        .bind(bucket)
        .fetch_one(&mut *tx)
        .await?)
    }

    /// Gives `key` a new revision after a change (inside the change's transaction).
    pub(super) async fn touch(
        tx: &mut sqlx::SqliteConnection,
        bucket: &str,
        key: &str,
    ) -> MetaResult<()> {
        let rev = Self::next_rev(tx, bucket).await?;
        let live: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM objects WHERE bucket = ?1 AND name = ?2 \
             UNION ALL SELECT 1 FROM versions WHERE bucket = ?1 AND name = ?2 LIMIT 1",
        )
        .bind(bucket)
        .bind(key)
        .fetch_optional(&mut *tx)
        .await?;
        Self::set_rev(tx, bucket, key, rev, live.is_none()).await
    }

    async fn set_rev(
        tx: &mut sqlx::SqliteConnection,
        bucket: &str,
        key: &str,
        rev: i64,
        deleted: bool,
    ) -> MetaResult<()> {
        sqlx::query(
            "INSERT INTO revs (bucket, name, rev, deleted, changed) VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT (bucket, name) DO UPDATE SET rev = excluded.rev, \
             deleted = excluded.deleted, changed = excluded.changed",
        )
        .bind(bucket)
        .bind(key)
        .bind(rev)
        .bind(i64::from(deleted))
        .bind(crate::store::now_millis())
        .execute(&mut *tx)
        .await?;
        Ok(())
    }

    /// Gives the bucket's settings a new revision (inside the change's transaction).
    pub(super) async fn touch_settings(
        tx: &mut sqlx::SqliteConnection,
        bucket: &str,
    ) -> MetaResult<()> {
        let rev = Self::next_rev(tx, bucket).await?;
        sqlx::query("UPDATE replica_state SET settings_rev = ? WHERE bucket = ?")
            .bind(rev)
            .bind(bucket)
            .execute(&mut *tx)
            .await?;
        Ok(())
    }

    /// Raises the counter to at least `rev` (a replica that becomes primary continues above every
    /// revision it has seen).
    async fn raise_seq(tx: &mut sqlx::SqliteConnection, bucket: &str, rev: i64) -> MetaResult<()> {
        sqlx::query(
            "INSERT INTO replica_state (bucket) VALUES (?) ON CONFLICT (bucket) DO NOTHING",
        )
        .bind(bucket)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE replica_state SET seq = ? WHERE bucket = ? AND seq < ?")
            .bind(rev)
            .bind(bucket)
            .bind(rev)
            .execute(&mut *tx)
            .await?;
        Ok(())
    }

    /// Everything stored for `key`.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn key_state(&self, bucket: &str, key: &str) -> MetaResult<KeyState> {
        let pool = self.pool(bucket).await?;
        // One read transaction: a consistent snapshot of the key.
        let mut tx = pool.begin().await?;
        let rev: Option<i64> =
            sqlx::query_scalar("SELECT rev FROM revs WHERE bucket = ? AND name = ?")
                .bind(bucket)
                .bind(key)
                .fetch_optional(&mut *tx)
                .await?;
        let current = sqlx::query(
            "SELECT version, size, etag, headers, blobs, modified FROM objects \
             WHERE bucket = ? AND name = ?",
        )
        .bind(bucket)
        .bind(key)
        .fetch_all(&mut *tx)
        .await?;
        let versions = sqlx::query(
            "SELECT version, size, etag, headers, blobs, modified, replaced, delete_marker \
             FROM versions WHERE bucket = ? AND name = ? ORDER BY version",
        )
        .bind(bucket)
        .bind(key)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(KeyState {
            name: key.to_owned(),
            rev: rev.unwrap_or(0),
            current: rows_of(&current, false)?.into_iter().next(),
            versions: rows_of(&versions, true)?,
        })
    }

    /// A key's revision (0: none).
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn rev(&self, bucket: &str, key: &str) -> MetaResult<i64> {
        let pool = self.pool(bucket).await?;
        Ok(
            sqlx::query_scalar("SELECT rev FROM revs WHERE bucket = ? AND name = ?")
                .bind(bucket)
                .bind(key)
                .fetch_optional(&pool)
                .await?
                .unwrap_or(0),
        )
    }

    /// Replaces what is stored for a key with `state` if `rule` allows it; returns the blobs no
    /// longer referenced, or `None` when the local state was kept. The chunk counts follow the
    /// manifests in the same transaction; the caller has the chunks' files in place and holds
    /// them until this returns.
    ///
    /// # Errors
    ///
    /// Returns [`MetaError::Corrupt`] for a malformed manifest or blob list, or database errors.
    pub async fn apply_key(
        &self,
        bucket: &str,
        state: &KeyState,
        rule: ApplyRule,
    ) -> MetaResult<Option<Vec<Uuid>>> {
        // Refuses malformed blob lists and manifests before anything is written.
        state.blobs()?;
        state.chunks()?;
        let mut tx = self.write(bucket).await?;
        let local: i64 = sqlx::query_scalar("SELECT rev FROM revs WHERE bucket = ? AND name = ?")
            .bind(bucket)
            .bind(&state.name)
            .fetch_optional(&mut *tx)
            .await?
            .unwrap_or(0);
        if !rule.applies(local, state.rev) {
            return Ok(None);
        }
        let mut old: Vec<String> =
            sqlx::query_scalar("DELETE FROM objects WHERE bucket = ? AND name = ? RETURNING blobs")
                .bind(bucket)
                .bind(&state.name)
                .fetch_all(&mut *tx)
                .await?;
        old.extend(
            sqlx::query_scalar::<_, String>(
                "DELETE FROM versions WHERE bucket = ? AND name = ? RETURNING blobs",
            )
            .bind(bucket)
            .bind(&state.name)
            .fetch_all(&mut *tx)
            .await?,
        );
        if let Some(row) = &state.current {
            sqlx::query(
                "INSERT INTO objects (bucket, name, size, etag, headers, blobs, modified, version) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(bucket)
            .bind(&state.name)
            .bind(row.size)
            .bind(&row.etag)
            .bind(&row.headers)
            .bind(&row.blobs)
            .bind(row.modified)
            .bind(&row.version)
            .execute(&mut *tx)
            .await?;
        }
        for row in &state.versions {
            sqlx::query(
                "INSERT INTO versions (bucket, name, version, size, etag, headers, blobs, \
                 modified, replaced, delete_marker) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(bucket)
            .bind(&state.name)
            .bind(&row.version)
            .bind(row.size)
            .bind(&row.etag)
            .bind(&row.headers)
            .bind(&row.blobs)
            .bind(row.modified)
            .bind(row.replaced)
            .bind(i64::from(row.delete_marker))
            .execute(&mut *tx)
            .await?;
        }
        Self::set_rev(&mut tx, bucket, &state.name, state.rev, state.is_deleted()).await?;
        Self::raise_seq(&mut tx, bucket, state.rev).await?;
        self.commit(bucket, tx).await?;
        let kept: HashSet<Uuid> = state.blobs()?.into_iter().map(|(id, _)| id).collect();
        Ok(Some(
            ids(&old)?
                .into_iter()
                .filter(|id| !kept.contains(id))
                .collect(),
        ))
    }

    /// Removes a key the primary does not have, if its revision is not newer than `snapshot`;
    /// returns its blobs (empty when it was kept).
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn drop_key(&self, bucket: &str, key: &str, snapshot: i64) -> MetaResult<Vec<Uuid>> {
        let mut tx = self.write(bucket).await?;
        let local: i64 = sqlx::query_scalar("SELECT rev FROM revs WHERE bucket = ? AND name = ?")
            .bind(bucket)
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?
            .unwrap_or(0);
        if local > snapshot {
            return Ok(Vec::new());
        }
        let mut old: Vec<String> =
            sqlx::query_scalar("DELETE FROM objects WHERE bucket = ? AND name = ? RETURNING blobs")
                .bind(bucket)
                .bind(key)
                .fetch_all(&mut *tx)
                .await?;
        old.extend(
            sqlx::query_scalar::<_, String>(
                "DELETE FROM versions WHERE bucket = ? AND name = ? RETURNING blobs",
            )
            .bind(bucket)
            .bind(key)
            .fetch_all(&mut *tx)
            .await?,
        );
        Self::set_rev(&mut tx, bucket, key, local, true).await?;
        self.commit(bucket, tx).await?;
        Ok(ids(&old)?.into_iter().collect())
    }

    /// A bucket's settings with their revision.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn settings_state(&self, bucket: &str) -> MetaResult<SettingsState> {
        let pool = self.pool(bucket).await?;
        let mut tx = pool.begin().await?;
        let rev: Option<i64> =
            sqlx::query_scalar("SELECT settings_rev FROM replica_state WHERE bucket = ?")
                .bind(bucket)
                .fetch_optional(&mut *tx)
                .await?;
        let row: Option<(String, String)> =
            sqlx::query_as("SELECT versioning, lifecycle FROM bucket_settings WHERE bucket = ?")
                .bind(bucket)
                .fetch_optional(&mut *tx)
                .await?;
        tx.commit().await?;
        let (versioning, lifecycle) = row.unwrap_or_else(|| (String::new(), "[]".to_owned()));
        Ok(SettingsState {
            rev: rev.unwrap_or(0),
            versioning,
            lifecycle,
        })
    }

    /// Replaces the bucket's settings with `state` if `rule` allows it; returns whether it did.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn apply_settings(
        &self,
        bucket: &str,
        state: &SettingsState,
        rule: ApplyRule,
    ) -> MetaResult<bool> {
        let mut tx = self.write(bucket).await?;
        sqlx::query(
            "INSERT INTO replica_state (bucket) VALUES (?) ON CONFLICT (bucket) DO NOTHING",
        )
        .bind(bucket)
        .execute(&mut *tx)
        .await?;
        let local: i64 =
            sqlx::query_scalar("SELECT settings_rev FROM replica_state WHERE bucket = ?")
                .bind(bucket)
                .fetch_one(&mut *tx)
                .await?;
        if !rule.applies(local, state.rev) {
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO bucket_settings (bucket, versioning, lifecycle) VALUES (?, ?, ?) \
             ON CONFLICT (bucket) DO UPDATE SET versioning = excluded.versioning, \
             lifecycle = excluded.lifecycle",
        )
        .bind(bucket)
        .bind(&state.versioning)
        .bind(&state.lifecycle)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE replica_state SET settings_rev = ? WHERE bucket = ?")
            .bind(state.rev)
            .bind(bucket)
            .execute(&mut *tx)
            .await?;
        Self::raise_seq(&mut tx, bucket, state.rev).await?;
        self.commit(bucket, tx).await?;
        Ok(true)
    }

    /// Up to `limit` keys after `after` with their revisions, in key order; tombstones only with
    /// `deleted`.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn revs(
        &self,
        bucket: &str,
        after: &str,
        limit: u32,
        deleted: bool,
    ) -> MetaResult<Vec<RevEntry>> {
        let pool = self.pool(bucket).await?;
        let rows: Vec<(String, i64, i64)> = sqlx::query_as(
            "SELECT name, rev, deleted FROM revs WHERE bucket = ? AND name > ? \
             AND (deleted = 0 OR ? = 1) ORDER BY name LIMIT ?",
        )
        .bind(bucket)
        .bind(after)
        .bind(i64::from(deleted))
        .bind(i64::from(limit))
        .fetch_all(&pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(name, rev, deleted)| RevEntry {
                name,
                rev,
                deleted: deleted == 1,
            })
            .collect())
    }

    /// Live keys after `after` and up to `until` (inclusive; `None`: to the end) with their
    /// revisions, in key order.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn revs_between(
        &self,
        bucket: &str,
        after: &str,
        until: Option<&str>,
    ) -> MetaResult<Vec<RevEntry>> {
        let pool = self.pool(bucket).await?;
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT name, rev FROM revs WHERE bucket = ?1 AND name > ?2 AND deleted = 0 \
             AND (?3 IS NULL OR name <= ?3) ORDER BY name",
        )
        .bind(bucket)
        .bind(after)
        .bind(until)
        .fetch_all(&pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(name, rev)| RevEntry {
                name,
                rev,
                deleted: false,
            })
            .collect())
    }

    /// The bucket's digest.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn digest(&self, bucket: &str) -> MetaResult<Digest> {
        let pool = self.pool(bucket).await?;
        let mut conn = pool.acquire().await?;
        let settings: Option<i64> =
            sqlx::query_scalar("SELECT settings_rev FROM replica_state WHERE bucket = ?")
                .bind(bucket)
                .fetch_optional(&mut *conn)
                .await?;
        let mut hash = digest::Context::new(&digest::SHA256);
        hash.update(&settings.unwrap_or(0).to_be_bytes());
        let mut keys = 0u64;
        let mut rows = sqlx::query_as::<_, (String, i64)>(
            "SELECT name, rev FROM revs WHERE bucket = ? AND deleted = 0 ORDER BY name",
        )
        .bind(bucket)
        .fetch(&mut *conn);
        while let Some(row) = rows.next().await {
            let (name, rev) = row?;
            hash.update(&u64::try_from(name.len()).unwrap_or(0).to_be_bytes());
            hash.update(name.as_bytes());
            hash.update(&rev.to_be_bytes());
            keys += 1;
        }
        Ok(Digest {
            keys,
            hash: crate::hex(hash.finish().as_ref()),
        })
    }

    /// The bucket's replication counters.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn counters(&self, bucket: &str) -> MetaResult<ReplicaCounters> {
        let pool = self.pool(bucket).await?;
        let row: Option<(i64, i64, i64, i64)> = sqlx::query_as(
            "SELECT promised, recovered, seq, settings_rev FROM replica_state WHERE bucket = ?",
        )
        .bind(bucket)
        .fetch_optional(&pool)
        .await?;
        Ok(row.map_or_else(
            ReplicaCounters::default,
            |(promised, recovered, seq, settings_rev)| ReplicaCounters {
                promised,
                recovered,
                seq,
                settings_rev,
            },
        ))
    }

    /// Promises `epoch` (raises the promised epoch); returns the promised epoch afterwards.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn promise(&self, bucket: &str, epoch: i64) -> MetaResult<i64> {
        let mut tx = self.write(bucket).await?;
        sqlx::query(
            "INSERT INTO replica_state (bucket) VALUES (?) ON CONFLICT (bucket) DO NOTHING",
        )
        .bind(bucket)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE replica_state SET promised = ? WHERE bucket = ? AND promised < ?")
            .bind(epoch)
            .bind(bucket)
            .bind(epoch)
            .execute(&mut *tx)
            .await?;
        let promised = sqlx::query_scalar("SELECT promised FROM replica_state WHERE bucket = ?")
            .bind(bucket)
            .fetch_one(&mut *tx)
            .await?;
        self.commit(bucket, tx).await?;
        Ok(promised)
    }

    /// Records that recovery for `epoch` is complete: the counter continues above every revision
    /// seen and above the epoch's base.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn finish_recovery(&self, bucket: &str, epoch: i64) -> MetaResult<()> {
        let mut tx = self.write(bucket).await?;
        let max: Option<i64> = sqlx::query_scalar("SELECT MAX(rev) FROM revs WHERE bucket = ?")
            .bind(bucket)
            .fetch_one(&mut *tx)
            .await?;
        let base = epoch.checked_shl(32).unwrap_or(i64::MAX);
        Self::raise_seq(&mut tx, bucket, max.unwrap_or(0).max(base)).await?;
        sqlx::query("UPDATE replica_state SET recovered = ? WHERE bucket = ?")
            .bind(epoch)
            .bind(bucket)
            .execute(&mut *tx)
            .await?;
        self.commit(bucket, tx).await?;
        Ok(())
    }

    /// Whether anything is stored for the bucket.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn holds_data(&self, bucket: &str) -> MetaResult<bool> {
        let pool = self.pool(bucket).await?;
        let any: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM revs WHERE bucket = ?1 UNION ALL SELECT 1 FROM uploads WHERE bucket = ?1 \
             LIMIT 1",
        )
        .bind(bucket)
        .fetch_optional(&pool)
        .await?;
        Ok(any.is_some())
    }

    /// Removes everything stored for a bucket this node no longer holds (the bucket itself
    /// stays known). Blobs are left to garbage collection.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn purge(&self, bucket: &str) -> MetaResult<()> {
        let mut tx = self.write(bucket).await?;
        for statement in [
            "DELETE FROM objects WHERE bucket = ?",
            "DELETE FROM versions WHERE bucket = ?",
            "DELETE FROM uploads WHERE bucket = ?",
            "DELETE FROM revs WHERE bucket = ?",
            "DELETE FROM bucket_settings WHERE bucket = ?",
            "DELETE FROM replica_state WHERE bucket = ?",
        ] {
            sqlx::query(statement)
                .bind(bucket)
                .execute(&mut *tx)
                .await?;
        }
        self.commit(bucket, tx).await?;
        Ok(())
    }

    /// Removes tombstones recorded before `before` (Unix milliseconds); returns how many.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn prune_tombstones(&self, before: i64) -> MetaResult<u64> {
        const QUERY: &str = "DELETE FROM revs WHERE deleted = 1 AND changed < ?";
        let mut pruned = sqlx::query(QUERY)
            .bind(before)
            .execute(&self.node)
            .await?
            .rows_affected();
        for bucket in self.sharded().await? {
            if let Some(pool) = self.shard(&bucket).await? {
                pruned += sqlx::query(QUERY)
                    .bind(before)
                    .execute(&pool)
                    .await?
                    .rows_affected();
            }
        }
        Ok(pruned)
    }
}

impl From<serde_json::Error> for MetaError {
    fn from(_: serde_json::Error) -> Self {
        Self::Corrupt("replication state")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meta::{Condition, Object};

    async fn meta() -> (Meta, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("opngw-replica-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let meta = Meta::open(&dir.join("meta.db")).await.unwrap();
        meta.set_buckets(&[("b".to_owned(), Uuid::nil())], 0)
            .await
            .unwrap();
        (meta, dir)
    }

    fn object(key: &str, blob: Uuid) -> Object {
        Object {
            key: key.to_owned(),
            size: 3,
            etag: "e".to_owned(),
            headers: crate::meta::Headers::new(),
            blobs: vec![(blob, 3)],
            chunks: None,
            modified: 1,
        }
    }

    #[tokio::test]
    async fn revisions_states_and_rules() {
        let (a, dir_a) = meta().await;
        let (b, dir_b) = meta().await;
        let blob = Uuid::new_v4();
        a.put_object("b", &object("k", blob), &Condition::default())
            .await
            .unwrap();
        let state = a.key_state("b", "k").await.unwrap();
        assert_eq!(state.rev, 1);
        assert_eq!(state.blobs().unwrap(), vec![(blob, 3)]);
        assert_eq!(
            b.apply_key("b", &state, ApplyRule::Newer).await.unwrap(),
            Some(Vec::new())
        );
        // Not again: the revision is not newer.
        assert_eq!(
            b.apply_key("b", &state, ApplyRule::Newer).await.unwrap(),
            None
        );
        assert_eq!(a.digest("b").await.unwrap(), b.digest("b").await.unwrap());
        assert_eq!(
            b.object("b", "k").await.unwrap().map(|o| o.blobs),
            Some(vec![(blob, 3)])
        );

        // A delete leaves a tombstone that an older push cannot undo.
        a.delete_object("b", "k").await.unwrap();
        let deleted = a.key_state("b", "k").await.unwrap();
        assert!(deleted.is_deleted() && deleted.rev == 2);
        assert_eq!(
            b.apply_key("b", &deleted, ApplyRule::Newer).await.unwrap(),
            Some(vec![blob])
        );
        assert_eq!(
            b.apply_key("b", &state, ApplyRule::Newer).await.unwrap(),
            None
        );
        assert!(b.object("b", "k").await.unwrap().is_none());
        assert_eq!(b.revs("b", "", 10, false).await.unwrap(), Vec::new());
        assert_eq!(b.revs("b", "", 10, true).await.unwrap().len(), 1);

        // The primary's state wins in repair when the local one is not newer than its counter.
        assert_eq!(
            b.apply_key("b", &state, ApplyRule::Authoritative { snapshot: 2 })
                .await
                .unwrap(),
            Some(Vec::new())
        );
        assert_eq!(b.drop_key("b", "k", 0).await.unwrap(), Vec::<Uuid>::new());
        assert_eq!(b.drop_key("b", "k", 1).await.unwrap(), vec![blob]);

        // Settings travel with their own revision.
        a.set_versioning("b", true).await.unwrap();
        let settings = a.settings_state("b").await.unwrap();
        assert_eq!(settings.versioning, "Enabled");
        assert!(
            b.apply_settings("b", &settings, ApplyRule::Newer)
                .await
                .unwrap()
        );
        assert_eq!(
            b.versioning("b").await.unwrap(),
            crate::meta::Versioning::Enabled
        );

        // Promises only rise; recovery continues above the epoch's base.
        assert_eq!(b.promise("b", 3).await.unwrap(), 3);
        assert_eq!(b.promise("b", 2).await.unwrap(), 3);
        b.finish_recovery("b", 3).await.unwrap();
        let counters = b.counters("b").await.unwrap();
        assert_eq!((counters.recovered, counters.seq), (3, 3 << 32));
        assert!(b.holds_data("b").await.unwrap());
        b.purge("b").await.unwrap();
        assert!(!b.holds_data("b").await.unwrap());
        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }
}
