//! S3 errors: a code, an HTTP status and an XML document (no body for `HEAD`).

use axum::body::Body;
use axum::response::Response;
use http::StatusCode;

use crate::chunked::ChunkError;
use crate::meta::MetaError;
use crate::sigv4::AuthError;
use crate::store::StorageError;
use crate::xml::escape;

/// An S3 error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[allow(missing_docs)]
pub enum S3Error {
    #[error("Access Denied")]
    AccessDenied,
    #[error("The AWS access key Id you provided does not exist in our records.")]
    InvalidAccessKeyId,
    #[error("The request signature we calculated does not match the signature you provided.")]
    SignatureDoesNotMatch,
    #[error("The difference between the request time and the current time is too large.")]
    RequestTimeTooSkewed,
    #[error("Request has expired")]
    Expired,
    #[error("The authorization header is malformed.")]
    AuthorizationHeaderMalformed,
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    InvalidRequest(String),
    #[error("Couldn't parse the specified URI.")]
    InvalidUri,
    #[error("Your key is too long")]
    KeyTooLong,
    #[error("The specified bucket does not exist")]
    NoSuchBucket,
    #[error("The specified key does not exist.")]
    NoSuchKey,
    #[error("The specified upload does not exist.")]
    NoSuchUpload,
    #[error("The specified version does not exist.")]
    NoSuchVersion,
    #[error("The lifecycle configuration does not exist.")]
    NoSuchLifecycleConfiguration,
    #[error(
        "One or more of the specified parts could not be found or its entity tag did not match."
    )]
    InvalidPart,
    #[error("The list of parts was not in ascending order.")]
    InvalidPartOrder,
    #[error("Your proposed upload is smaller than the minimum allowed object size.")]
    EntityTooSmall,
    #[error("Your proposed upload exceeds the maximum allowed object size.")]
    EntityTooLarge,
    #[error("The Content-MD5 or checksum you specified did not match what we received.")]
    BadDigest,
    #[error("The Content-MD5 you specified was invalid.")]
    InvalidDigest,
    #[error("The provided 'x-amz-content-sha256' header does not match what was computed.")]
    ContentSha256Mismatch,
    #[error("You did not provide the number of bytes specified by the Content-Length HTTP header.")]
    IncompleteBody,
    #[error("You must provide the Content-Length HTTP header.")]
    MissingContentLength,
    #[error(
        "The XML you provided was not well-formed or did not validate against our published schema."
    )]
    MalformedXml,
    #[error("Your metadata headers exceed the maximum allowed metadata size.")]
    MetadataTooLarge,
    #[error("The requested range is not satisfiable")]
    InvalidRange { size: u64 },
    #[error("At least one of the pre-conditions you specified did not hold")]
    PreconditionFailed,
    #[error("The tenant's storage quota is used up.")]
    QuotaExceeded,
    /// Not an error in S3's sense: `304 Not Modified` with the object's validators.
    #[error("Not Modified")]
    NotModified { etag: String, last_modified: String },
    #[error("The specified method is not allowed against this resource.")]
    MethodNotAllowed,
    #[error("{0}")]
    NotImplemented(String),
    #[error("We encountered an internal error. Please try again.")]
    Internal,
    /// The bucket's replicas cannot serve the request right now (ADR-0139 of opngw).
    #[error("{0}")]
    ServiceUnavailable(String),
}

impl S3Error {
    const fn code(&self) -> &'static str {
        match self {
            Self::AccessDenied | Self::Expired => "AccessDenied",
            Self::InvalidAccessKeyId => "InvalidAccessKeyId",
            Self::SignatureDoesNotMatch => "SignatureDoesNotMatch",
            Self::RequestTimeTooSkewed => "RequestTimeTooSkewed",
            Self::AuthorizationHeaderMalformed => "AuthorizationHeaderMalformed",
            Self::InvalidArgument(_) => "InvalidArgument",
            Self::InvalidRequest(_) => "InvalidRequest",
            Self::InvalidUri => "InvalidURI",
            Self::KeyTooLong => "KeyTooLongError",
            Self::NoSuchBucket => "NoSuchBucket",
            Self::NoSuchKey => "NoSuchKey",
            Self::NoSuchUpload => "NoSuchUpload",
            Self::NoSuchVersion => "NoSuchVersion",
            Self::NoSuchLifecycleConfiguration => "NoSuchLifecycleConfiguration",
            Self::InvalidPart => "InvalidPart",
            Self::InvalidPartOrder => "InvalidPartOrder",
            Self::EntityTooSmall => "EntityTooSmall",
            Self::EntityTooLarge => "EntityTooLarge",
            Self::BadDigest => "BadDigest",
            Self::InvalidDigest => "InvalidDigest",
            Self::ContentSha256Mismatch => "XAmzContentSHA256Mismatch",
            Self::IncompleteBody => "IncompleteBody",
            Self::MissingContentLength => "MissingContentLength",
            Self::MalformedXml => "MalformedXML",
            Self::MetadataTooLarge => "MetadataTooLarge",
            Self::InvalidRange { .. } => "InvalidRange",
            Self::PreconditionFailed => "PreconditionFailed",
            Self::QuotaExceeded => "QuotaExceeded",
            Self::NotModified { .. } => "NotModified",
            Self::MethodNotAllowed => "MethodNotAllowed",
            Self::NotImplemented(_) => "NotImplemented",
            Self::Internal => "InternalError",
            Self::ServiceUnavailable(_) => "ServiceUnavailable",
        }
    }

    const fn status(&self) -> StatusCode {
        match self {
            Self::AccessDenied
            | Self::Expired
            | Self::InvalidAccessKeyId
            | Self::SignatureDoesNotMatch
            | Self::RequestTimeTooSkewed
            | Self::QuotaExceeded => StatusCode::FORBIDDEN,
            Self::NoSuchBucket
            | Self::NoSuchKey
            | Self::NoSuchUpload
            | Self::NoSuchVersion
            | Self::NoSuchLifecycleConfiguration => StatusCode::NOT_FOUND,
            Self::MissingContentLength => StatusCode::LENGTH_REQUIRED,
            Self::InvalidRange { .. } => StatusCode::RANGE_NOT_SATISFIABLE,
            Self::PreconditionFailed => StatusCode::PRECONDITION_FAILED,
            Self::NotModified { .. } => StatusCode::NOT_MODIFIED,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::NotImplemented(_) => StatusCode::NOT_IMPLEMENTED,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            Self::ServiceUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::BAD_REQUEST,
        }
    }

    /// The response; `HEAD` requests get the status only.
    #[must_use]
    pub fn response(&self, head: bool, request_id: &str) -> Response {
        let mut builder = Response::builder().status(self.status());
        match self {
            Self::NotModified {
                etag,
                last_modified,
            } => {
                return builder
                    .header(http::header::ETAG, format!("\"{etag}\""))
                    .header(http::header::LAST_MODIFIED, last_modified)
                    .body(Body::empty())
                    .unwrap_or_default();
            }
            Self::InvalidRange { size } => {
                builder = builder.header(http::header::CONTENT_RANGE, format!("bytes */{size}"));
            }
            _ => {}
        }
        if head {
            return builder.body(Body::empty()).unwrap_or_default();
        }
        builder
            .header(http::header::CONTENT_TYPE, "application/xml")
            .body(Body::from(format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{}</Code><Message>{}</Message><RequestId>{request_id}</RequestId></Error>",
                self.code(),
                escape(&self.to_string())
            )))
            .unwrap_or_default()
    }
}

impl From<AuthError> for S3Error {
    fn from(error: AuthError) -> Self {
        match error {
            AuthError::Missing => Self::AccessDenied,
            AuthError::Malformed => Self::AuthorizationHeaderMalformed,
            AuthError::UnknownKey => Self::InvalidAccessKeyId,
            AuthError::Signature => Self::SignatureDoesNotMatch,
            AuthError::Skewed => Self::RequestTimeTooSkewed,
            AuthError::Expired => Self::Expired,
            AuthError::Payload => Self::InvalidArgument(
                "x-amz-content-sha256 must be a SHA-256 or a payload kind".to_owned(),
            ),
        }
    }
}

impl From<ChunkError> for S3Error {
    fn from(error: ChunkError) -> Self {
        match error {
            ChunkError::Signature => Self::SignatureDoesNotMatch,
            ChunkError::Malformed => Self::InvalidRequest("malformed aws-chunked body".to_owned()),
            ChunkError::Incomplete => Self::IncompleteBody,
        }
    }
}

impl From<MetaError> for S3Error {
    fn from(error: MetaError) -> Self {
        match error {
            MetaError::Precondition => Self::PreconditionFailed,
            MetaError::NoSuchUpload => Self::NoSuchUpload,
            MetaError::QuotaExceeded => Self::QuotaExceeded,
            error => {
                tracing::error!(%error, "storage metadata failed");
                Self::Internal
            }
        }
    }
}

impl From<StorageError> for S3Error {
    fn from(error: StorageError) -> Self {
        match error {
            StorageError::Meta(error) => error.into(),
            StorageError::Io(error) => error.into(),
        }
    }
}

impl From<std::io::Error> for S3Error {
    fn from(error: std::io::Error) -> Self {
        tracing::error!(%error, "storage I/O failed");
        Self::Internal
    }
}
