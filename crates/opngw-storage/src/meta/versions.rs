//! Versioning and lifecycle rules per bucket (S3 `PutBucketVersioning`,
//! `PutBucketLifecycleConfiguration`).
//!
//! The current version of a key stays in `objects` (with its version id, `null` without
//! versioning); older versions and delete markers live in `versions`. While versioning is enabled
//! a write or delete moves the current object there instead of freeing its blobs; while it is
//! suspended writes and deletes use the version `null`, replacing an earlier `null` version.

use serde::{Deserialize, Serialize};
use sqlx::Row as _;
use uuid::Uuid;

use super::{Meta, MetaError, MetaResult, Object, decode_blobs, decode_data, decode_headers, uint};

/// A bucket's versioning state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Versioning {
    /// Never enabled.
    Off,
    Enabled,
    Suspended,
}

impl Versioning {
    fn parse(text: &str) -> Self {
        match text {
            "Enabled" => Self::Enabled,
            "Suspended" => Self::Suspended,
            _ => Self::Off,
        }
    }

    /// The S3 status (`Enabled`, `Suspended`), none when never enabled.
    #[must_use]
    pub const fn status(self) -> Option<&'static str> {
        match self {
            Self::Off => None,
            Self::Enabled => Some("Enabled"),
            Self::Suspended => Some("Suspended"),
        }
    }

    /// The version id of a write in this state.
    pub(super) fn new_version(self) -> String {
        if self == Self::Enabled {
            Uuid::new_v4().simple().to_string()
        } else {
            "null".to_owned()
        }
    }
}

/// A lifecycle rule (the subset of S3's the engine applies).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleRule {
    pub id: String,
    pub enabled: bool,
    /// Keys the rule applies to.
    pub prefix: String,
    /// Current objects are deleted (behind a delete marker with versioning) this many days after
    /// they were written.
    pub expiration_days: Option<u32>,
    /// Noncurrent versions and delete markers are removed this many days after they stopped
    /// being current.
    pub noncurrent_days: Option<u32>,
    /// Multipart uploads are aborted this many days after they started.
    pub abort_upload_days: Option<u32>,
}

/// A bucket's lifecycle rules.
pub type Lifecycle = Vec<LifecycleRule>;

/// A version of a key, current or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub key: String,
    pub version: String,
    pub size: u64,
    pub etag: String,
    pub modified: i64,
    pub latest: bool,
    pub delete_marker: bool,
}

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

impl Meta {
    pub(super) async fn versioning_in(
        tx: &mut sqlx::SqliteConnection,
        bucket: &str,
    ) -> MetaResult<Versioning> {
        let text: Option<String> =
            sqlx::query_scalar("SELECT versioning FROM bucket_settings WHERE bucket = ?")
                .bind(bucket)
                .fetch_optional(&mut *tx)
                .await?;
        Ok(text.map_or(Versioning::Off, |t| Versioning::parse(&t)))
    }

    /// Whether a write in state `mode` keeps the current object as a noncurrent version.
    pub(super) async fn keeps_current(
        tx: &mut sqlx::SqliteConnection,
        bucket: &str,
        key: &str,
        mode: Versioning,
    ) -> MetaResult<bool> {
        Ok(match mode {
            Versioning::Off => false,
            Versioning::Enabled => true,
            Versioning::Suspended => {
                let version: Option<String> =
                    sqlx::query_scalar("SELECT version FROM objects WHERE bucket = ? AND name = ?")
                        .bind(bucket)
                        .bind(key)
                        .fetch_optional(&mut *tx)
                        .await?;
                version.is_some_and(|v| v != "null")
            }
        })
    }

    /// Makes room for a new current version of `key`: keeps the current object as a noncurrent
    /// version where versioning asks for it, and returns the blobs no longer needed (`old`, the
    /// current object's, when it is not kept, and those of a replaced `null` version).
    pub(super) async fn retire(
        tx: &mut sqlx::SqliteConnection,
        bucket: &str,
        key: &str,
        mode: Versioning,
        old: Vec<Uuid>,
    ) -> MetaResult<Vec<Uuid>> {
        if mode == Versioning::Off {
            return Ok(old);
        }
        let mut released = Vec::new();
        if mode == Versioning::Suspended {
            // The new write is the `null` version: an earlier one goes.
            let blobs: Vec<String> = sqlx::query_scalar(
                "DELETE FROM versions WHERE bucket = ? AND name = ? AND version = 'null' \
                 RETURNING blobs",
            )
            .bind(bucket)
            .bind(key)
            .fetch_all(&mut *tx)
            .await?;
            for b in blobs {
                released.extend(decode_blobs(&b)?.into_iter().map(|(id, _)| id));
            }
        }
        if Self::keeps_current(tx, bucket, key, mode).await? {
            sqlx::query(
                "INSERT OR REPLACE INTO versions (bucket, name, version, size, etag, headers, \
                 blobs, modified, replaced, delete_marker) \
                 SELECT bucket, name, version, size, etag, headers, blobs, modified, ?, 0 \
                 FROM objects WHERE bucket = ? AND name = ?",
            )
            .bind(crate::store::now_millis())
            .bind(bucket)
            .bind(key)
            .execute(&mut *tx)
            .await?;
        } else {
            released.extend(old);
        }
        Ok(released)
    }

    pub(super) async fn add_delete_marker(
        tx: &mut sqlx::SqliteConnection,
        bucket: &str,
        key: &str,
        version: &str,
    ) -> MetaResult<()> {
        let now = crate::store::now_millis();
        sqlx::query(
            "INSERT OR REPLACE INTO versions (bucket, name, version, size, etag, headers, blobs, \
             modified, replaced, delete_marker) VALUES (?, ?, ?, 0, '', '{}', '[]', ?, ?, 1)",
        )
        .bind(bucket)
        .bind(key)
        .bind(version)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        Ok(())
    }

    /// A bucket's versioning state.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn versioning(&self, bucket: &str) -> MetaResult<Versioning> {
        let pool = self.pool(bucket).await?;
        let mut conn = pool.acquire().await?;
        Self::versioning_in(&mut conn, bucket).await
    }

    /// Enables or suspends versioning (it cannot be switched off again, as in S3).
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn set_versioning(&self, bucket: &str, enabled: bool) -> MetaResult<()> {
        let mut tx = self.write(bucket).await?;
        sqlx::query(
            "INSERT INTO bucket_settings (bucket, versioning) VALUES (?, ?) \
             ON CONFLICT (bucket) DO UPDATE SET versioning = excluded.versioning",
        )
        .bind(bucket)
        .bind(if enabled { "Enabled" } else { "Suspended" })
        .execute(&mut *tx)
        .await?;
        Self::touch_settings(&mut tx, bucket).await?;
        self.commit(bucket, tx).await?;
        crate::replication::note_settings(bucket);
        Ok(())
    }

    /// A bucket's lifecycle rules.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn lifecycle(&self, bucket: &str) -> MetaResult<Lifecycle> {
        let pool = self.pool(bucket).await?;
        let text: Option<String> =
            sqlx::query_scalar("SELECT lifecycle FROM bucket_settings WHERE bucket = ?")
                .bind(bucket)
                .fetch_optional(&pool)
                .await?;
        text.map_or_else(
            || Ok(Vec::new()),
            |t| serde_json::from_str(&t).map_err(|_| MetaError::Corrupt("lifecycle")),
        )
    }

    /// Replaces a bucket's lifecycle rules (none: removes them).
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn set_lifecycle(&self, bucket: &str, rules: &Lifecycle) -> MetaResult<()> {
        let text = serde_json::to_string(rules).map_err(|_| MetaError::Corrupt("lifecycle"))?;
        let mut tx = self.write(bucket).await?;
        sqlx::query(
            "INSERT INTO bucket_settings (bucket, lifecycle) VALUES (?, ?) \
             ON CONFLICT (bucket) DO UPDATE SET lifecycle = excluded.lifecycle",
        )
        .bind(bucket)
        .bind(text)
        .execute(&mut *tx)
        .await?;
        Self::touch_settings(&mut tx, bucket).await?;
        self.commit(bucket, tx).await?;
        crate::replication::note_settings(bucket);
        Ok(())
    }

    /// What version `version` of `key` is: the current object, a noncurrent version, a delete
    /// marker, or nothing.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn object_version(
        &self,
        bucket: &str,
        key: &str,
        version: &str,
    ) -> MetaResult<VersionLookup> {
        let pool = self.pool(bucket).await?;
        let current =
            sqlx::query("SELECT * FROM objects WHERE bucket = ? AND name = ? AND version = ?")
                .bind(bucket)
                .bind(key)
                .bind(version)
                .fetch_optional(&pool)
                .await?;
        if let Some(row) = current {
            return Ok(VersionLookup::Object(super::object(&row)?));
        }
        let row =
            sqlx::query("SELECT * FROM versions WHERE bucket = ? AND name = ? AND version = ?")
                .bind(bucket)
                .bind(key)
                .bind(version)
                .fetch_optional(&pool)
                .await?;
        let Some(row) = row else {
            return Ok(VersionLookup::Missing);
        };
        if row.try_get::<i64, _>("delete_marker")? != 0 {
            return Ok(VersionLookup::DeleteMarker);
        }
        let (blobs, chunks) = decode_data(row.try_get("blobs")?)?;
        Ok(VersionLookup::Object(Object {
            key: row.try_get("name")?,
            size: uint(row.try_get("size")?),
            etag: row.try_get("etag")?,
            headers: decode_headers(row.try_get("headers")?)?,
            blobs,
            chunks,
            modified: row.try_get("modified")?,
        }))
    }

    /// The version id of the current object.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn current_version(&self, bucket: &str, key: &str) -> MetaResult<Option<String>> {
        let pool = self.pool(bucket).await?;
        Ok(
            sqlx::query_scalar("SELECT version FROM objects WHERE bucket = ? AND name = ?")
                .bind(bucket)
                .bind(key)
                .fetch_optional(&pool)
                .await?,
        )
    }

    /// Removes one version for good; returns its blobs, `None` if there is no such version.
    /// Without a current object afterwards, the newest remaining version becomes current unless
    /// it is a delete marker.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn delete_version(
        &self,
        bucket: &str,
        key: &str,
        version: &str,
    ) -> MetaResult<Option<Vec<Uuid>>> {
        let mut tx = self.write(bucket).await?;
        let current: Option<String> = sqlx::query_scalar(
            "DELETE FROM objects WHERE bucket = ? AND name = ? AND version = ? RETURNING blobs",
        )
        .bind(bucket)
        .bind(key)
        .bind(version)
        .fetch_optional(&mut *tx)
        .await?;
        let blobs = if current.is_some() {
            current
        } else {
            sqlx::query_scalar(
                "DELETE FROM versions WHERE bucket = ? AND name = ? AND version = ? \
                 RETURNING blobs",
            )
            .bind(bucket)
            .bind(key)
            .bind(version)
            .fetch_optional(&mut *tx)
            .await?
        };
        // Without a current object the newest remaining version takes over, unless it is a
        // delete marker (then the key stays deleted).
        let has_current: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM objects WHERE bucket = ? AND name = ?")
                .bind(bucket)
                .bind(key)
                .fetch_optional(&mut *tx)
                .await?;
        if blobs.is_some() && has_current.is_none() {
            let newest: Option<(String, i64)> = sqlx::query_as(
                "SELECT version, delete_marker FROM versions WHERE bucket = ? AND name = ? \
                 ORDER BY replaced DESC, modified DESC LIMIT 1",
            )
            .bind(bucket)
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some((next, 0)) = newest {
                sqlx::query(
                    "INSERT INTO objects (bucket, name, size, etag, headers, blobs, modified, \
                     version) SELECT bucket, name, size, etag, headers, blobs, modified, version \
                     FROM versions WHERE bucket = ? AND name = ? AND version = ?",
                )
                .bind(bucket)
                .bind(key)
                .bind(&next)
                .execute(&mut *tx)
                .await?;
                sqlx::query("DELETE FROM versions WHERE bucket = ? AND name = ? AND version = ?")
                    .bind(bucket)
                    .bind(key)
                    .bind(&next)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        if blobs.is_some() {
            Self::touch(&mut tx, bucket, key).await?;
        }
        self.commit(bucket, tx).await?;
        if blobs.is_some() {
            crate::replication::note_key(bucket, key);
        }
        blobs
            .map(|b| Ok(decode_blobs(&b)?.into_iter().map(|(id, _)| id).collect()))
            .transpose()
    }

    /// Versions of up to `limit` keys after `after` with `prefix`, by key and newest first;
    /// the second value says whether more keys follow.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn list_versions(
        &self,
        bucket: &str,
        prefix: &str,
        after: &str,
        limit: u32,
    ) -> MetaResult<(Vec<Version>, bool)> {
        let pool = self.pool(bucket).await?;
        let keys: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM (SELECT name FROM objects WHERE bucket = ?1 \
             UNION SELECT name FROM versions WHERE bucket = ?1) \
             WHERE name > ?2 AND name >= ?3 AND substr(name, 1, length(?3)) = ?3 \
             ORDER BY name LIMIT ?4",
        )
        .bind(bucket)
        .bind(after)
        .bind(prefix)
        .bind(i64::from(limit) + 1)
        .fetch_all(&pool)
        .await?;
        let more = keys.len() > limit as usize;
        let mut out = Vec::new();
        for key in keys.iter().take(limit as usize) {
            let current = sqlx::query(
                "SELECT version, size, etag, modified FROM objects WHERE bucket = ? AND name = ?",
            )
            .bind(bucket)
            .bind(key)
            .fetch_optional(&pool)
            .await?;
            let had_current = current.is_some();
            if let Some(row) = current {
                out.push(Version {
                    key: key.clone(),
                    version: row.try_get("version")?,
                    size: uint(row.try_get("size")?),
                    etag: row.try_get("etag")?,
                    modified: row.try_get("modified")?,
                    latest: true,
                    delete_marker: false,
                });
            }
            let rows = sqlx::query(
                "SELECT version, size, etag, modified, delete_marker FROM versions \
                 WHERE bucket = ? AND name = ? ORDER BY replaced DESC, modified DESC",
            )
            .bind(bucket)
            .bind(key)
            .fetch_all(&pool)
            .await?;
            for (i, row) in rows.iter().enumerate() {
                out.push(Version {
                    key: key.clone(),
                    version: row.try_get("version")?,
                    size: uint(row.try_get("size")?),
                    etag: row.try_get("etag")?,
                    modified: row.try_get("modified")?,
                    latest: !had_current && i == 0,
                    delete_marker: row.try_get::<i64, _>("delete_marker")? != 0,
                });
            }
        }
        Ok((out, more))
    }

    /// Buckets with lifecycle rules.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn lifecycle_buckets(&self) -> MetaResult<Vec<(String, Lifecycle)>> {
        const QUERY: &str = "SELECT bucket, lifecycle FROM bucket_settings WHERE lifecycle <> '[]'";
        let mut rows: Vec<(String, String)> = sqlx::query_as(QUERY).fetch_all(&self.node).await?;
        for bucket in self.sharded().await? {
            if let Some(pool) = self.shard(&bucket).await? {
                rows.extend(
                    sqlx::query_as::<_, (String, String)>(QUERY)
                        .fetch_all(&pool)
                        .await?,
                );
            }
        }
        rows.into_iter()
            .map(|(b, t)| {
                Ok((
                    b,
                    serde_json::from_str(&t).map_err(|_| MetaError::Corrupt("lifecycle"))?,
                ))
            })
            .collect()
    }

    /// Up to 1000 current objects with `prefix` written before `now - days`.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn expired_objects(
        &self,
        bucket: &str,
        prefix: &str,
        days: u32,
        now: i64,
    ) -> MetaResult<Vec<String>> {
        let pool = self.pool(bucket).await?;
        Ok(sqlx::query_scalar(
            "SELECT name FROM objects WHERE bucket = ?1 AND substr(name, 1, length(?2)) = ?2 \
             AND modified < ?3 ORDER BY modified LIMIT 1000",
        )
        .bind(bucket)
        .bind(prefix)
        .bind(now - i64::from(days) * DAY_MS)
        .fetch_all(&pool)
        .await?)
    }

    /// Removes up to 1000 noncurrent versions and delete markers with `prefix` that stopped
    /// being current before `now - days`; returns their blobs.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn expire_versions(
        &self,
        bucket: &str,
        prefix: &str,
        days: u32,
        now: i64,
    ) -> MetaResult<Vec<Uuid>> {
        let mut tx = self.write(bucket).await?;
        let stale: Vec<(String, String)> = sqlx::query_as(
            "SELECT name, version FROM versions WHERE bucket = ?1 \
             AND substr(name, 1, length(?2)) = ?2 AND replaced < ?3 ORDER BY replaced LIMIT 1000",
        )
        .bind(bucket)
        .bind(prefix)
        .bind(now - i64::from(days) * DAY_MS)
        .fetch_all(&mut *tx)
        .await?;
        let mut blobs = Vec::new();
        let mut touched = std::collections::BTreeSet::new();
        for (name, version) in stale {
            let removed: Option<String> = sqlx::query_scalar(
                "DELETE FROM versions WHERE bucket = ? AND name = ? AND version = ? \
                 RETURNING blobs",
            )
            .bind(bucket)
            .bind(&name)
            .bind(&version)
            .fetch_optional(&mut *tx)
            .await?;
            blobs.extend(removed);
            touched.insert(name);
        }
        for name in &touched {
            Self::touch(&mut tx, bucket, name).await?;
        }
        self.commit(bucket, tx).await?;
        for name in &touched {
            crate::replication::note_key(bucket, name);
        }
        let mut ids = Vec::new();
        for b in blobs {
            ids.extend(decode_blobs(&b)?.into_iter().map(|(id, _)| id));
        }
        Ok(ids)
    }

    /// Ids of up to 1000 multipart uploads into `bucket` with `prefix` started before
    /// `now - days`.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn stale_uploads(
        &self,
        bucket: &str,
        prefix: &str,
        days: u32,
        now: i64,
    ) -> MetaResult<Vec<String>> {
        let pool = self.pool(bucket).await?;
        Ok(sqlx::query_scalar(
            "SELECT id FROM uploads WHERE bucket = ?1 AND substr(name, 1, length(?2)) = ?2 \
             AND created < ?3 ORDER BY created LIMIT 1000",
        )
        .bind(bucket)
        .bind(prefix)
        .bind(now - i64::from(days) * DAY_MS)
        .fetch_all(&pool)
        .await?)
    }

    /// Bytes of a bucket: current objects, noncurrent versions and unfinished uploads.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn bucket_bytes(&self, bucket: &str) -> MetaResult<u64> {
        let pool = self.pool(bucket).await?;
        let used: i64 = sqlx::query_scalar(
            "SELECT (SELECT COALESCE(SUM(size), 0) FROM objects WHERE bucket = ?1)
                  + (SELECT COALESCE(SUM(size), 0) FROM versions WHERE bucket = ?1)
                  + (SELECT COALESCE(SUM(p.size), 0) FROM parts p JOIN uploads u
                       ON u.id = p.upload WHERE u.bucket = ?1)",
        )
        .bind(bucket)
        .fetch_one(&pool)
        .await?;
        Ok(uint(used))
    }
}

/// What a version id names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionLookup {
    Object(Object),
    DeleteMarker,
    Missing,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meta::Condition;

    fn object(key: &str, blob: Uuid, modified: i64) -> Object {
        Object {
            key: key.to_owned(),
            size: 3,
            etag: "e".to_owned(),
            headers: super::super::Headers::new(),
            blobs: vec![(blob, 3)],
            chunks: None,
            modified,
        }
    }

    #[tokio::test]
    async fn lifecycle_queries_count_days() {
        let dir = std::env::temp_dir().join(format!("opngw-meta-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let meta = Meta::open(&dir.join("meta.db")).await.unwrap();
        meta.set_buckets(&[("b".to_owned(), Uuid::new_v4())], 0)
            .await
            .unwrap();
        meta.set_versioning("b", true).await.unwrap();
        let now = crate::store::now_millis();
        let (one, two) = (Uuid::new_v4(), Uuid::new_v4());
        meta.put_object("b", &object("logs/a", one, now), &Condition::default())
            .await
            .unwrap();
        // The second write keeps the first as a noncurrent version.
        let released = meta
            .put_object("b", &object("logs/a", two, now), &Condition::default())
            .await
            .unwrap();
        assert_eq!(released, Vec::<Uuid>::new());
        assert!(meta.referenced().await.unwrap().contains(&one));
        assert_eq!(meta.bucket_bytes("b").await.unwrap(), 6);
        assert_eq!(
            meta.expired_objects("b", "logs/", 1, now).await.unwrap(),
            Vec::<String>::new()
        );
        let later = now + 2 * DAY_MS;
        assert_eq!(
            meta.expired_objects("b", "logs/", 1, later).await.unwrap(),
            ["logs/a"]
        );
        assert_eq!(
            meta.expired_objects("b", "other/", 1, later).await.unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            meta.expire_versions("b", "logs/", 1, now).await.unwrap(),
            Vec::<Uuid>::new()
        );
        assert_eq!(
            meta.expire_versions("b", "logs/", 1, later).await.unwrap(),
            [one]
        );
        assert_eq!(meta.bucket_bytes("b").await.unwrap(), 3);
        let _ = std::fs::remove_dir_all(dir);
    }
}
