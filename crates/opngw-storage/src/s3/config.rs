//! Versioning and lifecycle configuration of a bucket, and its version listing
//! (`?versioning`, `?lifecycle`, `?versions`).

use std::fmt::Write as _;

use axum::body::Body;
use axum::response::Response;
use http::StatusCode;

use super::{Ctx, NS, S3Error, body, empty, iso, xml};
use crate::meta::{Lifecycle, LifecycleRule};
use crate::xml::escape;

/// Largest configuration document.
const MAX_CONFIG_BODY: u64 = 64 * 1024;
/// Most lifecycle rules of a bucket (as S3).
const MAX_RULES: usize = 1000;

/// `PUT ?versioning`: `Enabled` or `Suspended`.
pub(super) async fn put_versioning(
    ctx: &Ctx,
    bucket: &str,
    body: Body,
) -> Result<Response, S3Error> {
    let bucket = ctx.bucket(bucket, true)?;
    let document = body::small(ctx, body, MAX_CONFIG_BODY).await?;
    let root = crate::xml::parse(&document).map_err(|_| S3Error::MalformedXml)?;
    if root.name != "VersioningConfiguration" {
        return Err(S3Error::MalformedXml);
    }
    if root.text_of("MfaDelete") == Some("Enabled") {
        return Err(S3Error::NotImplemented(
            "MFA delete is not supported".to_owned(),
        ));
    }
    let enabled = match root.text_of("Status") {
        Some("Enabled") => true,
        Some("Suspended") => false,
        _ => return Err(S3Error::MalformedXml),
    };
    ctx.storage
        .meta
        .set_versioning(&bucket.name, enabled)
        .await?;
    Ok(empty(StatusCode::OK))
}

fn days(rule: &crate::xml::Element, parent: &str, name: &str) -> Result<Option<u32>, S3Error> {
    rule.child(parent)
        .map(|p| {
            p.text_of(name)
                .and_then(|d| d.parse::<u32>().ok())
                .filter(|d| *d > 0)
                .ok_or_else(|| {
                    S3Error::InvalidArgument(format!("{parent}/{name} must be a positive number"))
                })
        })
        .transpose()
}

/// `PUT ?lifecycle`: rules with a prefix (`Filter/Prefix` or `Prefix`), `Expiration/Days`,
/// `NoncurrentVersionExpiration/NoncurrentDays` and `AbortIncompleteMultipartUpload/
/// DaysAfterInitiation`. Other actions (transitions, dates, tags) are refused.
pub(super) async fn put_lifecycle(
    ctx: &Ctx,
    bucket: &str,
    body: Body,
) -> Result<Response, S3Error> {
    let bucket = ctx.bucket(bucket, true)?;
    let document = body::small(ctx, body, MAX_CONFIG_BODY).await?;
    let root = crate::xml::parse(&document).map_err(|_| S3Error::MalformedXml)?;
    if root.name != "LifecycleConfiguration" {
        return Err(S3Error::MalformedXml);
    }
    let mut rules: Lifecycle = Vec::new();
    for rule in root.all("Rule") {
        for unsupported in ["Transition", "NoncurrentVersionTransition"] {
            if rule.child(unsupported).is_some() {
                return Err(S3Error::NotImplemented(format!(
                    "{unsupported} is not supported"
                )));
            }
        }
        if rule.child("Expiration").is_some_and(|e| {
            e.child("Date").is_some() || e.child("ExpiredObjectDeleteMarker").is_some()
        }) {
            return Err(S3Error::NotImplemented(
                "only Expiration/Days is supported".to_owned(),
            ));
        }
        let filter = rule.child("Filter");
        if filter.is_some_and(|f| f.child("Tag").is_some() || f.child("And").is_some()) {
            return Err(S3Error::NotImplemented(
                "filters other than Prefix are not supported".to_owned(),
            ));
        }
        let prefix = filter
            .and_then(|f| f.text_of("Prefix"))
            .or_else(|| rule.text_of("Prefix"))
            .unwrap_or("")
            .to_owned();
        let parsed = LifecycleRule {
            id: rule.text_of("ID").unwrap_or("").chars().take(255).collect(),
            enabled: match rule.text_of("Status") {
                Some("Enabled") => true,
                Some("Disabled") => false,
                _ => return Err(S3Error::MalformedXml),
            },
            prefix,
            expiration_days: days(rule, "Expiration", "Days")?,
            noncurrent_days: days(rule, "NoncurrentVersionExpiration", "NoncurrentDays")?,
            abort_upload_days: days(
                rule,
                "AbortIncompleteMultipartUpload",
                "DaysAfterInitiation",
            )?,
        };
        if parsed.expiration_days.is_none()
            && parsed.noncurrent_days.is_none()
            && parsed.abort_upload_days.is_none()
        {
            return Err(S3Error::InvalidRequest(
                "a rule needs at least one action".to_owned(),
            ));
        }
        rules.push(parsed);
    }
    if rules.is_empty() || rules.len() > MAX_RULES {
        return Err(S3Error::MalformedXml);
    }
    ctx.storage.meta.set_lifecycle(&bucket.name, &rules).await?;
    Ok(empty(StatusCode::OK))
}

/// `GET ?lifecycle`.
pub(super) async fn get_lifecycle(ctx: &Ctx, bucket: &str) -> Result<Response, S3Error> {
    let bucket = ctx.bucket(bucket, false)?;
    let rules = ctx.storage.meta.lifecycle(&bucket.name).await?;
    if rules.is_empty() {
        return Err(S3Error::NoSuchLifecycleConfiguration);
    }
    let mut out = format!("<LifecycleConfiguration xmlns=\"{NS}\">");
    for rule in rules {
        let _ = write!(
            out,
            "<Rule><ID>{}</ID><Filter><Prefix>{}</Prefix></Filter><Status>{}</Status>",
            escape(&rule.id),
            escape(&rule.prefix),
            if rule.enabled { "Enabled" } else { "Disabled" }
        );
        if let Some(days) = rule.expiration_days {
            let _ = write!(out, "<Expiration><Days>{days}</Days></Expiration>");
        }
        if let Some(days) = rule.noncurrent_days {
            let _ = write!(
                out,
                "<NoncurrentVersionExpiration><NoncurrentDays>{days}</NoncurrentDays></NoncurrentVersionExpiration>"
            );
        }
        if let Some(days) = rule.abort_upload_days {
            let _ = write!(
                out,
                "<AbortIncompleteMultipartUpload><DaysAfterInitiation>{days}</DaysAfterInitiation></AbortIncompleteMultipartUpload>"
            );
        }
        out.push_str("</Rule>");
    }
    out.push_str("</LifecycleConfiguration>");
    Ok(xml(out))
}

/// `DELETE ?lifecycle`.
pub(super) async fn delete_lifecycle(ctx: &Ctx, bucket: &str) -> Result<Response, S3Error> {
    let bucket = ctx.bucket(bucket, true)?;
    ctx.storage
        .meta
        .set_lifecycle(&bucket.name, &Vec::new())
        .await?;
    Ok(empty(StatusCode::NO_CONTENT))
}

/// `GET ?versions` (`ListObjectVersions`) with `prefix`, `key-marker` and `max-keys`; a page ends
/// at a key boundary, `max-keys` counts keys.
pub(super) async fn list_versions(ctx: &Ctx, bucket: &str) -> Result<Response, S3Error> {
    let bucket = ctx.bucket(bucket, false)?;
    let prefix = ctx.query("prefix").unwrap_or("");
    let marker = ctx.query("key-marker").unwrap_or("");
    let max = ctx
        .query("max-keys")
        .map(|m| {
            m.parse::<u32>()
                .map_err(|_| S3Error::InvalidArgument("max-keys".to_owned()))
        })
        .transpose()?
        .unwrap_or(1000)
        .min(1000);
    let (versions, more) = ctx
        .storage
        .meta
        .list_versions(&bucket.name, prefix, marker, max)
        .await?;
    let mut out = format!(
        "<ListVersionsResult xmlns=\"{NS}\"><Name>{}</Name><Prefix>{}</Prefix><KeyMarker>{}</KeyMarker><MaxKeys>{max}</MaxKeys><IsTruncated>{more}</IsTruncated>",
        escape(&bucket.name),
        escape(prefix),
        escape(marker),
    );
    if more && let Some(last) = versions.last() {
        let _ = write!(out, "<NextKeyMarker>{}</NextKeyMarker>", escape(&last.key));
    }
    for v in &versions {
        let common = format!(
            "<Key>{}</Key><VersionId>{}</VersionId><IsLatest>{}</IsLatest><LastModified>{}</LastModified>",
            escape(&v.key),
            escape(&v.version),
            v.latest,
            iso(v.modified)
        );
        if v.delete_marker {
            let _ = write!(out, "<DeleteMarker>{common}</DeleteMarker>");
        } else {
            let _ = write!(
                out,
                "<Version>{common}<ETag>&quot;{}&quot;</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Version>",
                escape(&v.etag),
                v.size
            );
        }
    }
    out.push_str("</ListVersionsResult>");
    Ok(xml(out))
}
