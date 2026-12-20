//! Fail-closed, constant-time Paymos `X-Webhook-Signature` verifier (`ssr-verify` feature).
//!
//! # Security Warning — Server-Side Only
//!
//! Webhook signing secrets (`whsec_*`) MUST remain strictly on your trusted SSR or API
//! backend. **NEVER** embed `whsec_*` secrets inside a browser/WASM bundle.
//!
//! Security guarantees:
//! - Canonical header ONLY: `X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]`.
//! - Rejects compressed or non-identity `Content-Encoding` with HTTP `415`.
//! - Enforces a `1 MiB` (`1_048_576` bytes) raw payload cap (`413`) and `0..=86_400s`
//!   replay tolerance (`0` allowed, `300s` default).
//! - Evaluates ALL `(secret, v1)` pairs using constant-time byte comparison with zero
//!   early exit across primary + rotated `whsec_*` secrets.
//! - Uses a non-prefixed dummy HMAC key for constant-work rejection on missing or
//!   malformed secrets so timing cannot leak secret presence.
//! - Parses verified payloads through a strict depth-bounded (`<= 32`), duplicate-key-
//!   and prototype-key-rejecting JSON parser.

use core::fmt;
use core::str::FromStr;

use crate::catalog::{WebhookEventType, WEBHOOK_SIGNATURE_HEADER};
use crate::crypto::{
    constant_time_eq, decode_lower_hex32, hmac_sha256, hmac_sha256_hex, sha256_hex,
};
use crate::problem::{validate_strict_json_object, PaymosProblemDetails};
use crate::redactor::{contains_control_char, REDACTED};

/// Default replay protection window in seconds (5 minutes).
pub const DEFAULT_TOLERANCE_SECONDS: u64 = 300;

/// Minimum permitted replay protection window in seconds (`0` allows exact timestamp match).
pub const MIN_TOLERANCE_SECONDS: u64 = 0;

/// Maximum permitted replay protection window in seconds (24 hours).
pub const MAX_TOLERANCE_SECONDS: u64 = 86_400;

/// Default and hard maximum accepted raw webhook body size (1 MiB).
pub const MAX_WEBHOOK_BODY_BYTES: usize = 1_048_576;

/// Maximum accepted `X-Webhook-Signature` header length in bytes.
pub const MAX_WEBHOOK_HEADER_BYTES: usize = 4_096;

/// Maximum number of `v1=` signatures accepted in a single header.
pub const MAX_WEBHOOK_SIGNATURES: usize = 16;

/// Maximum number of rotated `whsec_*` secrets evaluated during key rotation.
pub const MAX_ROTATION_SECRETS: usize = 8;

/// Maximum accepted 12-digit Unix timestamp.
pub const MAX_UNIX_TIMESTAMP_SECONDS: i64 = 999_999_999_999;

const MAX_JSON_DEPTH: usize = 32;
const MAX_EVENT_ID_LENGTH: usize = 128;
const MAX_EVENT_TYPE_LENGTH: usize = 128;

// Non-prefixed constant-work dummy HMAC key (zero secret-prefix collisions).
const DUMMY_TIMING_HMAC_KEY: &[u8] = b"paymos-yew-constant-time-dummy-key-00000000";

/// Verified Paymos webhook event envelope.
#[derive(Clone, Debug, PartialEq)]
pub struct PaymosWebhookEvent {
    /// Unique Paymos event identifier (`event_id`).
    pub event_id: String,
    /// Exact dot-separated wire event type (e.g. `"invoice.paid"`).
    pub event_type: String,
    /// Parsed canonical [`WebhookEventType`] if recognized among the 18 documented types.
    pub known_event_type: Option<WebhookEventType>,
    /// Positive schema version (`>= 1`).
    pub version: u32,
    /// Non-negative Unix timestamp in seconds when the event occurred.
    pub occurred_at: i64,
    /// Verified JSON object `data` payload.
    pub data: serde_json::Value,
    /// Lowercase 64-char hex SHA-256 of the exact raw webhook body bytes.
    pub payload_sha256: String,
}

/// Metadata returned when webhook signature verification succeeds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedSignature {
    /// Positive Unix timestamp `t` extracted from `X-Webhook-Signature`.
    pub timestamp: i64,
    /// Zero-based index of the matching `v1=` signature.
    pub matched_signature_index: usize,
    /// Zero-based index of the matching secret (`0` = primary, `>= 1` = rotated secret).
    pub matched_secret_index: usize,
    /// Total number of `v1=` signatures present in the header.
    pub signature_count: usize,
    /// Absolute skew in seconds between `now_unix` and `timestamp`.
    pub skew_seconds: u64,
}

/// Parsed representation of a valid `X-Webhook-Signature` header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedSignatureHeader<'a> {
    /// Strictly positive Unix timestamp (`t > 0`).
    pub timestamp: i64,
    /// One or more 64-character lowercase hexadecimal `v1` signatures.
    pub signatures: Vec<&'a str>,
}

/// Errors produced during webhook header extraction, signature verification, or JSON decoding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WebhookError {
    /// Invalid verifier configuration (secret format, tolerance, or body cap).
    Configuration(&'static str),
    /// Raw webhook payload or declared `Content-Length` exceeds the configured byte cap (HTTP `413`).
    PayloadTooLarge,
    /// Invalid or conflicting `Content-Length` / `Transfer-Encoding` framing headers (HTTP `400`).
    InvalidFraming(&'static str),
    /// Request carries a non-identity `Content-Encoding` such as `gzip` or `br` (HTTP `415`).
    UnsupportedContentEncoding,
    /// An HTTP header name violates RFC 9110 §5.6.2 token syntax (HTTP `400`).
    InvalidHeaderName,
    /// Request includes a forbidden non-canonical signature header alias (HTTP `400`).
    ForbiddenLegacyHeader,
    /// Request includes duplicate `X-Webhook-Signature` headers or values (HTTP `400`).
    DuplicateHeader,
    /// `X-Webhook-Signature` header is missing or blank (HTTP `401`).
    MissingSignature,
    /// `X-Webhook-Signature` header or HTTP header value is syntactically malformed (HTTP `401`).
    MalformedHeader(&'static str),
    /// Event timestamp `t` lies outside the configured `0..=86_400s` replay window (HTTP `401`).
    TimestampOutsideTolerance {
        /// Parsed Unix timestamp `t` from the header.
        timestamp: i64,
        /// Absolute skew in seconds relative to `now_unix`.
        skew_seconds: u64,
    },
    /// No `v1=` signature matched under any configured secret (HTTP `401`).
    SignatureMismatch,
    /// Verified payload bytes failed strict JSON or webhook envelope validation (HTTP `400`).
    InvalidPayload(&'static str),
    /// Strict event type checking rejected an unrecognized `event_type` (HTTP `400`).
    UnknownEventType,
    /// Reference `now_unix` timestamp is invalid (HTTP `400`).
    InvalidTimestamp,
}

impl WebhookError {
    /// Returns the canonical HTTP status code for this webhook failure.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::PayloadTooLarge => 413,
            Self::UnsupportedContentEncoding => 415,
            Self::MissingSignature
            | Self::MalformedHeader(_)
            | Self::TimestampOutsideTolerance { .. }
            | Self::SignatureMismatch => 401,
            Self::Configuration(_)
            | Self::InvalidFraming(_)
            | Self::InvalidHeaderName
            | Self::ForbiddenLegacyHeader
            | Self::DuplicateHeader
            | Self::InvalidPayload(_)
            | Self::UnknownEventType
            | Self::InvalidTimestamp => 400,
        }
    }

    /// Returns a stable machine-readable Paymos error code for RFC 9457 responses.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Configuration(_) => "invalid_webhook_configuration",
            Self::PayloadTooLarge => "payload_too_large",
            Self::InvalidFraming(_) => "invalid_framing",
            Self::UnsupportedContentEncoding => "unsupported_content_encoding",
            Self::InvalidHeaderName => "invalid_header_name",
            Self::ForbiddenLegacyHeader => "forbidden_legacy_header",
            Self::DuplicateHeader => "duplicate_signature_header",
            Self::MissingSignature => "missing_signature",
            Self::MalformedHeader(_) => "malformed_signature_header",
            Self::TimestampOutsideTolerance { .. } => "timestamp_outside_tolerance",
            Self::SignatureMismatch => "signature_mismatch",
            Self::InvalidPayload(_) => "invalid_webhook_payload",
            Self::UnknownEventType => "unknown_webhook_event_type",
            Self::InvalidTimestamp => "invalid_timestamp",
        }
    }

    /// Builds a strict RFC 9457 [`PaymosProblemDetails`] response envelope for this error
    /// with zero internal exception or secret leaks.
    #[must_use]
    pub fn to_problem_details(&self, instance: Option<&str>) -> PaymosProblemDetails {
        let (title, detail) = match self {
            Self::PayloadTooLarge => (
                "Payload Too Large",
                "Webhook payload exceeds maximum allowed size.",
            ),
            Self::InvalidFraming(_) => (
                "Bad Request",
                "Invalid or conflicting HTTP framing headers.",
            ),
            Self::UnsupportedContentEncoding => (
                "Unsupported Media Type",
                "Non-identity Content-Encoding is not supported for Paymos webhooks.",
            ),
            Self::MissingSignature => (
                "Unauthorized",
                "Missing X-Webhook-Signature header.",
            ),
            Self::MalformedHeader(_) => (
                "Unauthorized",
                "Malformed X-Webhook-Signature header.",
            ),
            Self::TimestampOutsideTolerance { .. } => (
                "Unauthorized",
                "Webhook timestamp is outside the allowed replay window.",
            ),
            Self::SignatureMismatch => (
                "Unauthorized",
                "Webhook signature verification failed.",
            ),
            Self::ForbiddenLegacyHeader => (
                "Bad Request",
                "Non-canonical webhook signature header is not permitted; send ONLY X-Webhook-Signature.",
            ),
            Self::DuplicateHeader => (
                "Bad Request",
                "Duplicate X-Webhook-Signature headers are not permitted.",
            ),
            Self::InvalidHeaderName => (
                "Bad Request",
                "HTTP header name violates RFC 9110 token syntax.",
            ),
            Self::UnknownEventType => (
                "Bad Request",
                "Unrecognized Paymos webhook event type.",
            ),
            Self::InvalidPayload(_) => (
                "Bad Request",
                "Webhook payload is not a valid Paymos event envelope.",
            ),
            Self::Configuration(_) | Self::InvalidTimestamp => (
                "Bad Request",
                "Invalid webhook verification parameters.",
            ),
        };
        PaymosProblemDetails::new(
            self.code(),
            self.http_status(),
            title,
            detail,
            None,
            instance,
            &[],
        )
    }
}

impl fmt::Display for WebhookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(msg)
            | Self::InvalidFraming(msg)
            | Self::MalformedHeader(msg)
            | Self::InvalidPayload(msg) => f.write_str(msg),
            Self::PayloadTooLarge => {
                f.write_str("webhook payload exceeds maximum allowed byte length")
            }
            Self::UnsupportedContentEncoding => {
                f.write_str("non-identity Content-Encoding is not supported for Paymos webhooks")
            }
            Self::InvalidHeaderName => {
                f.write_str("HTTP header name violates RFC 9110 token syntax")
            }
            Self::ForbiddenLegacyHeader => f.write_str(
                "non-canonical webhook signature header is forbidden; send ONLY X-Webhook-Signature",
            ),
            Self::DuplicateHeader => {
                f.write_str("duplicate X-Webhook-Signature headers are forbidden")
            }
            Self::MissingSignature => f.write_str("missing X-Webhook-Signature header"),
            Self::TimestampOutsideTolerance { skew_seconds, .. } => {
                write!(
                    f,
                    "webhook timestamp skew ({skew_seconds}s) exceeds allowed replay window"
                )
            }
            Self::SignatureMismatch => f.write_str("webhook signature did not match raw body"),
            Self::UnknownEventType => f.write_str("unrecognized Paymos webhook event_type"),
            Self::InvalidTimestamp => {
                f.write_str("reference Unix timestamp must be a positive integer")
            }
        }
    }
}

impl std::error::Error for WebhookError {}

/// RFC 9110 §5.6.3 ASCII-only OWS trimmer: trims ONLY `SP` (`0x20`) and `HTAB` (`0x09`).
#[must_use]
pub fn trim_ascii_ows(value: &str) -> &str {
    let bytes = value.as_bytes();
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && matches!(bytes[start], b' ' | b'\t') {
        start += 1;
    }
    while end > start && matches!(bytes[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    &value[start..end]
}

fn is_valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn has_forbidden_header_value_char(value: &str) -> bool {
    value
        .bytes()
        .any(|b| b <= 0x08 || (0x0a..=0x1f).contains(&b) || b >= 0x7f)
}

fn is_forbidden_signature_alias(lower_name: &str) -> bool {
    let vendor = "paymos";
    lower_name == format!("x-{vendor}-signature")
        || lower_name == format!("x-{vendor}-webhook")
        || lower_name == format!("x-{vendor}-webhook-signature")
        || lower_name == format!("{vendor}-signature")
        || matches!(
            lower_name,
            "webhook-signature"
                | "webhook-signatures"
                | "x-webhook-signatures"
                | "x-signature"
                | "x-hub-signature"
                | "x-hub-signature-256"
        )
}

/// Validates that a `whsec_*` webhook secret matches Paymos canonical syntax.
#[must_use]
pub fn is_valid_webhook_secret_format(secret: &str) -> bool {
    if secret.len() > 256 {
        return false;
    }
    let Some(rest) = secret.strip_prefix("whsec_") else {
        return false;
    };
    !rest.is_empty() && secret.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Checks whether a present `Content-Encoding` header value is strictly ASCII `"identity"`
/// (trimmed with ASCII-only OWS). Rejects empty, malformed, comma-separated, or compressed encodings.
#[must_use]
pub fn is_identity_content_encoding(value: &str) -> bool {
    if has_forbidden_header_value_char(value) || value.contains(',') {
        return false;
    }
    let trimmed = trim_ascii_ows(value);
    !trimmed.is_empty() && trimmed.eq_ignore_ascii_case("identity")
}

fn parse_canonical_content_length(value: &str) -> Result<u64, WebhookError> {
    if has_forbidden_header_value_char(value) || value.contains(',') {
        return Err(WebhookError::InvalidFraming(
            "Content-Length header is malformed.",
        ));
    }
    let trimmed = trim_ascii_ows(value);
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > 20 {
        return Err(WebhookError::InvalidFraming(
            "Content-Length header must be a canonical non-negative integer.",
        ));
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return Err(WebhookError::InvalidFraming(
            "Content-Length header must not contain leading zeros.",
        ));
    }
    if !bytes.iter().all(u8::is_ascii_digit) {
        return Err(WebhookError::InvalidFraming(
            "Content-Length header must contain only ASCII digits.",
        ));
    }
    trimmed.parse::<u64>().map_err(|_| {
        WebhookError::InvalidFraming("Content-Length header exceeds supported integer range.")
    })
}

fn inspect_webhook_headers<'a, I>(
    headers: I,
    max_body_bytes: usize,
    actual_body_len: Option<usize>,
) -> Result<&'a str, WebhookError>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    if let Some(body_len) = actual_body_len {
        if body_len > max_body_bytes {
            return Err(WebhookError::PayloadTooLarge);
        }
    }

    let mut entries: Vec<(&'a str, &'a str)> = headers.into_iter().collect();
    entries.sort_by(|a, b| {
        a.0.to_ascii_lowercase()
            .cmp(&b.0.to_ascii_lowercase())
            .then_with(|| a.1.cmp(b.1))
    });

    let mut content_lengths: Vec<&'a str> = Vec::new();
    let mut transfer_encodings: Vec<&'a str> = Vec::new();
    let mut content_encodings: Vec<&'a str> = Vec::new();
    let mut signatures: Vec<&'a str> = Vec::new();
    let mut other_values: Vec<&'a str> = Vec::new();
    let mut has_forbidden_alias = false;

    for (name, value) in entries {
        if !is_valid_http_header_name(name) {
            return Err(WebhookError::InvalidHeaderName);
        }
        let lower = name.to_ascii_lowercase();
        if lower == "content-length" {
            content_lengths.push(value);
        } else if lower == "transfer-encoding" {
            transfer_encodings.push(value);
        } else if lower == "content-encoding" {
            content_encodings.push(value);
        } else if is_forbidden_signature_alias(&lower) {
            has_forbidden_alias = true;
        } else if name.eq_ignore_ascii_case(WEBHOOK_SIGNATURE_HEADER) {
            signatures.push(value);
        } else {
            other_values.push(value);
        }
    }

    // 1. Strict HTTP framing enforcement (CL/TE smuggling defense + 413 cap before 415/signature).
    if !content_lengths.is_empty() && !transfer_encodings.is_empty() {
        return Err(WebhookError::InvalidFraming(
            "Conflicting Content-Length and Transfer-Encoding headers are forbidden.",
        ));
    }
    if transfer_encodings.len() > 1 {
        return Err(WebhookError::InvalidFraming(
            "Duplicate Transfer-Encoding headers are forbidden.",
        ));
    }
    if let Some(&te) = transfer_encodings.first() {
        if has_forbidden_header_value_char(te) || te.contains(',') {
            return Err(WebhookError::InvalidFraming(
                "Malformed or multi-value Transfer-Encoding header is forbidden.",
            ));
        }
        let trimmed_te = trim_ascii_ows(te);
        if !trimmed_te.eq_ignore_ascii_case("chunked") {
            return Err(WebhookError::InvalidFraming(
                "Transfer-Encoding must be strictly 'chunked'.",
            ));
        }
    }
    if content_lengths.len() > 1 {
        return Err(WebhookError::InvalidFraming(
            "Duplicate Content-Length headers are forbidden.",
        ));
    }
    if let Some(&cl_raw) = content_lengths.first() {
        let declared_len = parse_canonical_content_length(cl_raw)?;
        if declared_len > max_body_bytes as u64 {
            return Err(WebhookError::PayloadTooLarge);
        }
        if let Some(body_len) = actual_body_len {
            if declared_len != body_len as u64 {
                return Err(WebhookError::InvalidFraming(
                    "Content-Length header does not match raw webhook body byte length.",
                ));
            }
        }
    }

    // 2. Content-Encoding (415) checked BEFORE signature or unrelated header value checks.
    if content_encodings.len() > 1
        || content_encodings
            .iter()
            .any(|v| !is_identity_content_encoding(v))
    {
        return Err(WebhookError::UnsupportedContentEncoding);
    }

    // 3. Reject forbidden signature header aliases (even alongside X-Webhook-Signature).
    if has_forbidden_alias {
        return Err(WebhookError::ForbiddenLegacyHeader);
    }

    // 4. Canonical X-Webhook-Signature extraction & duplicate defense.
    if signatures.is_empty() {
        return Err(WebhookError::MissingSignature);
    }
    if signatures.len() > 1 {
        return Err(WebhookError::DuplicateHeader);
    }

    let raw_sig = signatures[0];
    if has_forbidden_header_value_char(raw_sig) {
        return Err(WebhookError::MalformedHeader(
            "X-Webhook-Signature header contains disallowed control or non-ASCII bytes.",
        ));
    }
    let trimmed = trim_ascii_ows(raw_sig);
    if trimmed.is_empty() {
        return Err(WebhookError::MissingSignature);
    }
    if trimmed.contains(", ") {
        return Err(WebhookError::DuplicateHeader);
    }
    let t_count = trimmed
        .split(',')
        .filter(|seg| trim_ascii_ows(seg).starts_with("t="))
        .count();
    if t_count > 1 {
        return Err(WebhookError::DuplicateHeader);
    }

    // 5. Reject forbidden control / non-ASCII bytes on all remaining headers.
    for val in other_values {
        if has_forbidden_header_value_char(val) {
            return Err(WebhookError::MalformedHeader(
                "HTTP header value contains disallowed control or non-ASCII bytes.",
            ));
        }
    }

    Ok(trimmed)
}

/// Extracts ONLY the canonical `X-Webhook-Signature` header from an iterator of HTTP headers.
///
/// Enforces fail-closed validation in deterministic ASCII-sorted order:
/// 1. RFC 9110 header name syntax.
/// 2. Strict `Content-Length` / `Transfer-Encoding` framing (rejects `CL+TE`, duplicate/non-chunked
///    `Transfer-Encoding`, duplicate/non-canonical `Content-Length`, and declared `Content-Length > 1 MiB` -> `413`).
/// 3. `Content-Encoding` must be absent or strictly `"identity"` (`415` otherwise).
/// 4. Rejects forbidden legacy/alias signature headers even alongside `X-Webhook-Signature`.
/// 5. Rejects duplicate `X-Webhook-Signature` headers or comma-joined duplicates.
///
/// # Errors
///
/// Returns [`WebhookError`] on invalid headers, framing conflicts, oversized `Content-Length`,
/// non-identity `Content-Encoding`, aliases, duplicates, or missing signature.
pub fn extract_webhook_signature_header<'a, I>(headers: I) -> Result<&'a str, WebhookError>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    inspect_webhook_headers(headers, MAX_WEBHOOK_BODY_BYTES, None)
}

/// Strictly parses an `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`).
///
/// # Errors
///
/// Returns [`WebhookError::MalformedHeader`] for invalid syntax, non-positive or duplicate `t=`,
/// non-64-lower-hex `v1=`, unknown keys, whitespace, or `> 16` signatures.
pub fn parse_signature_header(header: &str) -> Result<ParsedSignatureHeader<'_>, WebhookError> {
    if header.is_empty() || has_forbidden_header_value_char(header) {
        return Err(WebhookError::MalformedHeader(
            "X-Webhook-Signature header is missing or contains disallowed characters.",
        ));
    }
    let trimmed = trim_ascii_ows(header);
    if trimmed.is_empty() || trimmed.len() > MAX_WEBHOOK_HEADER_BYTES {
        return Err(WebhookError::MalformedHeader(
            "X-Webhook-Signature header is empty or exceeds maximum length.",
        ));
    }
    if !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(WebhookError::MalformedHeader(
            "X-Webhook-Signature header must not contain internal whitespace or non-ASCII bytes.",
        ));
    }

    let mut timestamp: Option<i64> = None;
    let mut signatures: Vec<&str> = Vec::new();

    for segment in trimmed.split(',') {
        if segment.is_empty() {
            return Err(WebhookError::MalformedHeader(
                "X-Webhook-Signature contains an empty segment.",
            ));
        }
        let Some((key, val)) = segment.split_once('=') else {
            return Err(WebhookError::MalformedHeader(
                "X-Webhook-Signature segment is missing '='.",
            ));
        };
        if key.is_empty() || val.is_empty() || val.contains('=') {
            return Err(WebhookError::MalformedHeader(
                "X-Webhook-Signature segment is malformed.",
            ));
        }

        match key {
            "t" => {
                if timestamp.is_some() {
                    return Err(WebhookError::MalformedHeader(
                        "X-Webhook-Signature must contain exactly one 't=' timestamp.",
                    ));
                }
                let bytes = val.as_bytes();
                if bytes.len() > 12
                    || !(b'1'..=b'9').contains(&bytes[0])
                    || !bytes.iter().all(u8::is_ascii_digit)
                {
                    return Err(WebhookError::MalformedHeader(
                        "X-Webhook-Signature 't=' must be a canonical positive Unix timestamp.",
                    ));
                }
                let parsed: i64 = val.parse().map_err(|_| {
                    WebhookError::MalformedHeader("X-Webhook-Signature 't=' timestamp overflow.")
                })?;
                if parsed <= 0 || parsed > MAX_UNIX_TIMESTAMP_SECONDS {
                    return Err(WebhookError::MalformedHeader(
                        "X-Webhook-Signature 't=' timestamp out of bounds.",
                    ));
                }
                timestamp = Some(parsed);
            }
            "v1" => {
                if decode_lower_hex32(val).is_none() {
                    return Err(WebhookError::MalformedHeader(
                        "X-Webhook-Signature 'v1=' must be 64 lowercase hexadecimal characters.",
                    ));
                }
                if signatures.len() >= MAX_WEBHOOK_SIGNATURES {
                    return Err(WebhookError::MalformedHeader(
                        "X-Webhook-Signature exceeds maximum allowed 'v1=' entries.",
                    ));
                }
                signatures.push(val);
            }
            _ => {
                return Err(WebhookError::MalformedHeader(
                    "X-Webhook-Signature contains an unsupported key.",
                ));
            }
        }
    }

    let Some(ts) = timestamp else {
        return Err(WebhookError::MalformedHeader(
            "X-Webhook-Signature is missing 't='.",
        ));
    };
    if signatures.is_empty() {
        return Err(WebhookError::MalformedHeader(
            "X-Webhook-Signature is missing at least one 'v1=' signature.",
        ));
    }

    Ok(ParsedSignatureHeader {
        timestamp: ts,
        signatures,
    })
}

/// Computes a lowercase 64-character hex HMAC-SHA256 `v1` signature for `{timestamp}.{raw_body}`.
///
/// # Errors
///
/// Returns [`WebhookError::Configuration`] or [`WebhookError::PayloadTooLarge`] on invalid inputs.
pub fn sign_webhook_payload(
    secret: &str,
    timestamp: i64,
    raw_body: &[u8],
) -> Result<String, WebhookError> {
    if !is_valid_webhook_secret_format(secret) {
        return Err(WebhookError::Configuration(
            "webhook secret must match canonical whsec_<printable-ascii> format.",
        ));
    }
    if timestamp <= 0 || timestamp > MAX_UNIX_TIMESTAMP_SECONDS {
        return Err(WebhookError::Configuration(
            "webhook signing timestamp must be a positive Unix timestamp.",
        ));
    }
    if raw_body.len() > MAX_WEBHOOK_BODY_BYTES {
        return Err(WebhookError::PayloadTooLarge);
    }
    let mut payload = timestamp.to_string().into_bytes();
    payload.push(b'.');
    payload.extend_from_slice(raw_body);
    Ok(hmac_sha256_hex(secret.as_bytes(), &payload))
}

/// Builds a canonical `X-Webhook-Signature` header (`t={unix},v1={hex}[,v1={hex}]`).
///
/// # Errors
///
/// Returns [`WebhookError`] if any secret, timestamp, or body length is invalid.
pub fn build_webhook_signature_header(
    primary_secret: &str,
    timestamp: i64,
    raw_body: &[u8],
    rotated_secret: Option<&str>,
) -> Result<String, WebhookError> {
    let primary = sign_webhook_payload(primary_secret, timestamp, raw_body)?;
    match rotated_secret {
        Some(sec) => {
            let secondary = sign_webhook_payload(sec, timestamp, raw_body)?;
            Ok(format!("t={timestamp},v1={primary},v1={secondary}"))
        }
        None => Ok(format!("t={timestamp},v1={primary}")),
    }
}

/// Stateless, constant-time Paymos `X-Webhook-Signature` verifier supporting primary + rotated
/// `whsec_*` secrets.
///
/// Runs a constant-work dummy HMAC using a non-prefixed dummy key when `secrets` is empty or
/// contains an invalid secret format, returning uniform [`WebhookError::SignatureMismatch`]
/// with zero secret-presence or timing oracle.
///
/// # Errors
///
/// Returns [`WebhookError`] on body-cap, tolerance, header, replay-skew, or signature failure.
pub fn verify_webhook_signature(
    secrets: &[&str],
    signature_header: &str,
    raw_body: &[u8],
    now_unix: i64,
    tolerance_seconds: u64,
    max_body_bytes: usize,
) -> Result<VerifiedSignature, WebhookError> {
    if max_body_bytes == 0 || max_body_bytes > MAX_WEBHOOK_BODY_BYTES {
        return Err(WebhookError::Configuration(
            "max_body_bytes must be between 1 and 1048576.",
        ));
    }
    if raw_body.len() > max_body_bytes {
        return Err(WebhookError::PayloadTooLarge);
    }
    if tolerance_seconds > MAX_TOLERANCE_SECONDS {
        return Err(WebhookError::Configuration(
            "replay tolerance must be between 0 and 86400 seconds.",
        ));
    }
    if now_unix <= 0 || now_unix > MAX_UNIX_TIMESTAMP_SECONDS {
        return Err(WebhookError::InvalidTimestamp);
    }

    let parsed = parse_signature_header(signature_header)?;
    let skew_seconds = now_unix.abs_diff(parsed.timestamp);
    if skew_seconds > tolerance_seconds {
        return Err(WebhookError::TimestampOutsideTolerance {
            timestamp: parsed.timestamp,
            skew_seconds,
        });
    }

    let mut signed_payload = parsed.timestamp.to_string().into_bytes();
    signed_payload.push(b'.');
    signed_payload.extend_from_slice(raw_body);

    let candidate_digests: Vec<[u8; 32]> = parsed
        .signatures
        .iter()
        .filter_map(|sig| decode_lower_hex32(sig))
        .collect();

    let mut unique_secrets: Vec<&str> = Vec::new();
    let mut secrets_valid = !secrets.is_empty() && secrets.len() <= MAX_ROTATION_SECRETS;
    if secrets_valid {
        for &sec in secrets {
            if !is_valid_webhook_secret_format(sec) {
                secrets_valid = false;
                break;
            }
            if !unique_secrets.contains(&sec) {
                unique_secrets.push(sec);
            }
        }
    }

    if !secrets_valid {
        // Constant-work non-prefixed dummy HMAC across all candidate v1 signatures.
        let dummy_expected = hmac_sha256(DUMMY_TIMING_HMAC_KEY, &signed_payload);
        let mut sink = 0u8;
        for digest in &candidate_digests {
            sink |= u8::from(constant_time_eq(&dummy_expected, digest));
        }
        let _ = core::hint::black_box(sink);
        return Err(WebhookError::SignatureMismatch);
    }

    let mut matched = 0u8;
    let mut matched_signature_index = 0usize;
    let mut matched_secret_index = 0usize;

    for (secret_idx, sec) in unique_secrets.iter().enumerate() {
        let expected = hmac_sha256(sec.as_bytes(), &signed_payload);
        for (sig_idx, digest) in candidate_digests.iter().enumerate() {
            let eq = constant_time_eq(&expected, digest);
            let take = usize::from(eq) & usize::from(matched == 0);
            let mask = 0usize.wrapping_sub(take);
            matched_signature_index = (matched_signature_index & !mask) | (sig_idx & mask);
            matched_secret_index = (matched_secret_index & !mask) | (secret_idx & mask);
            matched |= u8::from(eq);
        }
    }

    if core::hint::black_box(matched) == 1 {
        Ok(VerifiedSignature {
            timestamp: parsed.timestamp,
            matched_signature_index,
            matched_secret_index,
            signature_count: parsed.signatures.len(),
            skew_seconds,
        })
    } else {
        Err(WebhookError::SignatureMismatch)
    }
}

/// Reusable, constant-time Paymos webhook verifier supporting secret rotation,
/// replay tolerance (`0..=86_400s`), `Content-Encoding` enforcement, and `1 MiB` cap.
#[derive(Clone, Eq, PartialEq)]
pub struct WebhookVerifier {
    secrets: Vec<String>,
    tolerance_seconds: u64,
    max_body_bytes: usize,
}

impl fmt::Debug for WebhookVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookVerifier")
            .field("secret_count", &self.secrets.len())
            .field("secrets", &REDACTED)
            .field("tolerance_seconds", &self.tolerance_seconds)
            .field("max_body_bytes", &self.max_body_bytes)
            .finish()
    }
}

impl WebhookVerifier {
    /// Creates a new verifier with a primary `whsec_*` secret, `300s` replay tolerance,
    /// and `1 MiB` body cap.
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError::Configuration`] if `primary_secret` is invalid.
    pub fn new(primary_secret: impl Into<String>) -> Result<Self, WebhookError> {
        let primary_secret = primary_secret.into();
        if !is_valid_webhook_secret_format(&primary_secret) {
            return Err(WebhookError::Configuration(
                "primary webhook secret must match canonical whsec_<printable-ascii> format.",
            ));
        }
        Ok(Self {
            secrets: vec![primary_secret],
            tolerance_seconds: DEFAULT_TOLERANCE_SECONDS,
            max_body_bytes: MAX_WEBHOOK_BODY_BYTES,
        })
    }

    /// Constructs a fail-closed verifier from optional primary and rotated webhook secrets
    /// (for example directly from environment variables).
    ///
    /// Whenever `primary` is `None` or invalid (or `previous` is non-empty and invalid), this
    /// constructor ignores `previous` and stores zero active secrets so subsequent verification
    /// calls execute the full pipeline plus the constant-work non-prefixed dummy HMAC and return
    /// uniform `401` [`WebhookError::SignatureMismatch`] with zero configuration-presence oracle.
    #[must_use]
    pub fn from_optional(primary: Option<&str>, previous: Option<&str>) -> Self {
        let mut secrets = Vec::new();
        if let Some(p) = primary {
            if is_valid_webhook_secret_format(p) {
                secrets.push(p.to_owned());
                if let Some(prev) = previous {
                    if !prev.is_empty() {
                        if is_valid_webhook_secret_format(prev) {
                            if prev != p {
                                secrets.push(prev.to_owned());
                            }
                        } else {
                            // Fail closed on invalid rotated secret as well.
                            secrets.clear();
                        }
                    }
                }
            }
        }
        Self {
            secrets,
            tolerance_seconds: DEFAULT_TOLERANCE_SECONDS,
            max_body_bytes: MAX_WEBHOOK_BODY_BYTES,
        }
    }

    /// Appends a rotated `whsec_*` secret for zero-downtime secret rotation (up to 8 secrets).
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError::Configuration`] if no primary secret is configured, the secret is
    /// invalid, or the rotation limit is exceeded.
    pub fn with_previous_secret(
        mut self,
        previous_secret: impl Into<String>,
    ) -> Result<Self, WebhookError> {
        if self.secrets.is_empty() {
            return Err(WebhookError::Configuration(
                "cannot configure a rotated secret without a valid primary webhook secret.",
            ));
        }
        let previous_secret = previous_secret.into();
        if !is_valid_webhook_secret_format(&previous_secret) {
            return Err(WebhookError::Configuration(
                "rotated webhook secret must match canonical whsec_<printable-ascii> format.",
            ));
        }
        if !self.secrets.contains(&previous_secret) {
            if self.secrets.len() >= MAX_ROTATION_SECRETS {
                return Err(WebhookError::Configuration(
                    "maximum 8 webhook rotation secrets permitted.",
                ));
            }
            self.secrets.push(previous_secret);
        }
        Ok(self)
    }

    /// Sets the replay tolerance window in seconds (`0..=86_400`; `0` is allowed).
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError::Configuration`] if `tolerance_seconds > 86_400`.
    pub fn with_tolerance_seconds(mut self, tolerance_seconds: u64) -> Result<Self, WebhookError> {
        if tolerance_seconds > MAX_TOLERANCE_SECONDS {
            return Err(WebhookError::Configuration(
                "replay tolerance must be between 0 and 86400 seconds.",
            ));
        }
        self.tolerance_seconds = tolerance_seconds;
        Ok(self)
    }

    /// Sets the maximum accepted raw webhook body size in bytes (`1..=1_048_576`).
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError::Configuration`] if `max_body_bytes` is `0` or exceeds `1 MiB`.
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Result<Self, WebhookError> {
        if max_body_bytes == 0 || max_body_bytes > MAX_WEBHOOK_BODY_BYTES {
            return Err(WebhookError::Configuration(
                "max_body_bytes must be between 1 and 1048576.",
            ));
        }
        self.max_body_bytes = max_body_bytes;
        Ok(self)
    }

    /// Verifies `X-Webhook-Signature` against exact raw UTF-8 payload bytes at `now_unix`.
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError`] if body size, header syntax, replay tolerance, or HMAC fails.
    pub fn verify_at(
        &self,
        signature_header: &str,
        raw_body: &[u8],
        now_unix: i64,
    ) -> Result<VerifiedSignature, WebhookError> {
        let secret_refs: Vec<&str> = self.secrets.iter().map(String::as_str).collect();
        verify_webhook_signature(
            &secret_refs,
            signature_header,
            raw_body,
            now_unix,
            self.tolerance_seconds,
            self.max_body_bytes,
        )
    }

    /// Extracts and validates HTTP headers (enforcing `Content-Encoding: identity` and
    /// canonical `X-Webhook-Signature` only), then verifies the raw body at `now_unix`.
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError`] on header, `Content-Encoding` (`415`), body cap (`413`),
    /// replay-window, or HMAC verification failures.
    pub fn verify_headers_at<'a, I>(
        &self,
        headers: I,
        raw_body: &[u8],
        now_unix: i64,
    ) -> Result<VerifiedSignature, WebhookError>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let header_value =
            inspect_webhook_headers(headers, self.max_body_bytes, Some(raw_body.len()))?;
        self.verify_at(header_value, raw_body, now_unix)
    }

    /// Verifies `X-Webhook-Signature` FIRST, then strictly decodes the Paymos webhook envelope.
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError`] on signature or payload validation failure.
    pub fn parse_event_at(
        &self,
        signature_header: &str,
        raw_body: &[u8],
        now_unix: i64,
        strict_event_types: bool,
    ) -> Result<(VerifiedSignature, PaymosWebhookEvent), WebhookError> {
        let verified = self.verify_at(signature_header, raw_body, now_unix)?;
        let event = decode_verified_webhook_event(raw_body, strict_event_types)?;
        Ok((verified, event))
    }

    /// Validates HTTP headers (`Content-Encoding`, canonical `X-Webhook-Signature`), verifies
    /// signature FIRST, then strictly decodes the Paymos webhook envelope.
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError`] on header, `Content-Encoding`, body cap, signature, or payload failure.
    pub fn parse_event_from_headers_at<'a, I>(
        &self,
        headers: I,
        raw_body: &[u8],
        now_unix: i64,
        strict_event_types: bool,
    ) -> Result<(VerifiedSignature, PaymosWebhookEvent), WebhookError>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let verified = self.verify_headers_at(headers, raw_body, now_unix)?;
        let event = decode_verified_webhook_event(raw_body, strict_event_types)?;
        Ok((verified, event))
    }
}

/// Strictly decodes an already-verified raw webhook body into [`PaymosWebhookEvent`].
///
/// Rejects oversized (`> 1 MiB`) or non-UTF-8 payloads, duplicate JSON keys, prototype keys
/// (`__proto__`, `constructor`, `prototype`), nesting depth `> 32`, missing or control-bearing
/// envelope fields, out-of-range `occurred_at`, and (when `strict_event_types` is `true`)
/// unknown `event_type` strings.
///
/// # Errors
///
/// Returns [`WebhookError::PayloadTooLarge`], [`WebhookError::InvalidPayload`], or
/// [`WebhookError::UnknownEventType`].
pub fn decode_verified_webhook_event(
    raw_body: &[u8],
    strict_event_types: bool,
) -> Result<PaymosWebhookEvent, WebhookError> {
    if raw_body.len() > MAX_WEBHOOK_BODY_BYTES {
        return Err(WebhookError::PayloadTooLarge);
    }
    let raw_str = core::str::from_utf8(raw_body)
        .map_err(|_| WebhookError::InvalidPayload("webhook payload must be valid UTF-8."))?;
    validate_strict_json_object(raw_str, MAX_JSON_DEPTH, true)
        .map_err(WebhookError::InvalidPayload)?;

    let serde_json::Value::Object(mut obj) = serde_json::from_str::<serde_json::Value>(raw_str)
        .map_err(|_| WebhookError::InvalidPayload("webhook payload is not valid JSON."))?
    else {
        return Err(WebhookError::InvalidPayload(
            "webhook payload root must be a JSON object.",
        ));
    };

    let event_id = obj
        .remove("event_id")
        .and_then(|v| match v {
            serde_json::Value::String(s)
                if !s.is_empty()
                    && s.trim() == s
                    && s.len() <= MAX_EVENT_ID_LENGTH
                    && !contains_control_char(&s) =>
            {
                Some(s)
            }
            _ => None,
        })
        .ok_or(WebhookError::InvalidPayload(
            "webhook envelope missing valid string 'event_id'.",
        ))?;

    let event_type = obj
        .remove("event_type")
        .and_then(|v| match v {
            serde_json::Value::String(s)
                if !s.is_empty()
                    && s.trim() == s
                    && s.len() <= MAX_EVENT_TYPE_LENGTH
                    && !contains_control_char(&s) =>
            {
                Some(s)
            }
            _ => None,
        })
        .ok_or(WebhookError::InvalidPayload(
            "webhook envelope missing valid string 'event_type'.",
        ))?;

    let known_event_type = WebhookEventType::from_str(&event_type).ok();
    if strict_event_types && known_event_type.is_none() {
        return Err(WebhookError::UnknownEventType);
    }

    let version = obj
        .remove("version")
        .and_then(|v| v.as_u64())
        .and_then(|n| u32::try_from(n).ok())
        .filter(|&v| v >= 1)
        .ok_or(WebhookError::InvalidPayload(
            "webhook envelope missing positive integer 'version'.",
        ))?;

    let occurred_at = obj
        .remove("occurred_at")
        .and_then(|v| v.as_i64())
        .filter(|&ts| (0..=MAX_UNIX_TIMESTAMP_SECONDS).contains(&ts))
        .ok_or(WebhookError::InvalidPayload(
            "webhook envelope missing valid integer 'occurred_at'.",
        ))?;

    let data = obj
        .remove("data")
        .filter(serde_json::Value::is_object)
        .ok_or(WebhookError::InvalidPayload(
            "webhook envelope missing JSON object 'data'.",
        ))?;

    Ok(PaymosWebhookEvent {
        event_id,
        event_type,
        known_event_type,
        version,
        occurred_at,
        data,
        payload_sha256: sha256_hex(raw_body),
    })
}
