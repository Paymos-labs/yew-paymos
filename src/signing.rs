//! Canonical server-side Paymos Merchant API v1 request signing (`ssr-verify` feature).
//!
//! # Security Warning — Server-Side Only
//!
//! API keys (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`) and API secrets
//! (`sk_live_*`, `sk_test_*`) MUST remain strictly on your trusted SSR or API backend.
//! **NEVER** enable `ssr-verify` with embedded secrets in a browser/WASM bundle.
//!
//! Enforces:
//! - Canonical `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` and
//!   `X-Request-Timestamp: {unix_seconds}`.
//! - Canonical string `{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}`
//!   where empty body hashes to `""` (never `sha256("")`).
//! - RFC 3986 encode-before-sort query canonicalization.
//! - Multi-pass (up to 6 passes) percent-decoded route, key-role, and environment checks.

use core::fmt;

use crate::catalog::{API_BASE_URL, AUTH_SCHEME, REQUEST_TIMESTAMP_HEADER, TIME_PATH, USER_AGENT};
use crate::crypto::{hmac_sha256_base64, rfc3986_encode, sha256_body_hash};
use crate::problem::validate_strict_json_object;
use crate::redactor::{
    contains_anchored_secret_prefix, contains_control_char, decode_escaped_variants,
    redact_secrets, MAX_DECODE_PASSES, REDACTED,
};

/// Minimum accepted Unix timestamp returned by `GET /v1/time`.
pub const MIN_SERVER_TIME_SECONDS: i64 = 1;

/// Maximum accepted Unix timestamp returned by `GET /v1/time` (`2100-01-01T00:00:00Z`).
pub const MAX_SERVER_TIME_SECONDS: i64 = 4_102_444_800;

/// Maximum accepted request signing timestamp (12-digit Unix seconds).
pub const MAX_REQUEST_TIMESTAMP_SECONDS: u64 = 999_999_999_999;

const MAX_URL_LENGTH: usize = 2_048;
const MAX_CREDENTIAL_LENGTH: usize = 256;
const MAX_SERVER_TIME_BODY_BYTES: usize = 4_096;

/// Functional role of a Paymos API key.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum KeyRole {
    /// Payment key (`pk_live_*` / `pk_test_*`) for invoices, refunds, and payment channels.
    Payment,
    /// Payout key (`rk_live_*` / `rk_test_*`) for balances and withdrawals.
    Payout,
}

/// Environment selected by a Paymos API key/secret pair on `https://api.paymos.io`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum KeyEnvironment {
    /// Production credentials (`pk_live_*`, `rk_live_*`, `sk_live_*`).
    Live,
    /// Sandbox credentials (`pk_test_*`, `rk_test_*`, `sk_test_*`).
    Test,
}

/// Validated classification of a Paymos API key.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ApiKeyInfo {
    /// Key functional role (`Payment` or `Payout`).
    pub role: KeyRole,
    /// Key environment (`Live` or `Test`).
    pub environment: KeyEnvironment,
}

/// Errors produced by API credential validation, route/role checks, signing, or `/v1/time` parsing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SigningError {
    /// API key is empty, malformed, `wgt_*`, or lacks an exact lowercase `pk_*` / `rk_*` prefix.
    InvalidApiKey(&'static str),
    /// API secret is empty, malformed, or lacks an exact lowercase `sk_live_*` / `sk_test_*` prefix.
    InvalidApiSecret(&'static str),
    /// API key environment (`live` vs `test`) does not match API secret environment.
    EnvironmentMismatch,
    /// Endpoint requires a different key role (e.g. `rk_*` on `/v1/balances`).
    InvalidKeyRole {
        /// Key role required by the route.
        expected: KeyRole,
        /// Key role supplied by the caller.
        actual: KeyRole,
    },
    /// Sandbox simulation routes (`/v1/sandbox/...`) require `*_test_*` credentials.
    SandboxRequiresTestKey,
    /// Attempted to sign the anonymous public endpoint `/v1/time`.
    UnsignedEndpointViolation,
    /// HTTP method is empty or not ASCII alphabetic (`1..=32` letters).
    InvalidMethod,
    /// Request path is non-canonical, malformed, or failed 6-pass percent-decoded traversal checks.
    InvalidPath(&'static str),
    /// Request query contains disallowed characters, empty keys/values, malformed escapes, or credentials.
    InvalidQuery(&'static str),
    /// Request timestamp is `0` or exceeds `999_999_999_999`.
    InvalidTimestamp(&'static str),
    /// Path or query leaked an active signing secret or credential prefix.
    EmbeddedCredential(&'static str),
    /// API base URL is not `https://api.paymos.io` (or an explicitly allowed canonical loopback).
    InvalidBaseUrl(&'static str),
    /// `GET /v1/time` JSON payload was malformed or out of bounds.
    InvalidServerTime(&'static str),
}

impl fmt::Display for SigningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidApiKey(msg)
            | Self::InvalidApiSecret(msg)
            | Self::InvalidPath(msg)
            | Self::InvalidQuery(msg)
            | Self::InvalidTimestamp(msg)
            | Self::EmbeddedCredential(msg)
            | Self::InvalidBaseUrl(msg)
            | Self::InvalidServerTime(msg) => f.write_str(msg),
            Self::EnvironmentMismatch => f.write_str(
                "API key and API secret environments must match (live with sk_live_*, test with sk_test_*).",
            ),
            Self::InvalidKeyRole { expected, actual } => write!(
                f,
                "endpoint requires a {expected:?} key, but a {actual:?} key was provided"
            ),
            Self::SandboxRequiresTestKey => f.write_str(
                "sandbox routes (/v1/sandbox/...) require test credentials (pk_test_* or rk_test_*).",
            ),
            Self::UnsignedEndpointViolation => f.write_str(
                "/v1/time is an unsigned anonymous endpoint and must not carry Authorization or X-Request-Timestamp headers.",
            ),
            Self::InvalidMethod => f.write_str("HTTP method must be 1 to 32 ASCII letters."),
        }
    }
}

impl std::error::Error for SigningError {}

/// Validated server-side Paymos Merchant API credential pair (`pk_*`/`rk_*` + matching `sk_*`).
///
/// `Debug` output is unconditionally redacted.
#[derive(Clone, Eq, PartialEq)]
pub struct ApiCredentials {
    api_key: String,
    api_secret: String,
    info: ApiKeyInfo,
}

impl fmt::Debug for ApiCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiCredentials")
            .field("api_key", &REDACTED)
            .field("api_secret", &REDACTED)
            .field("role", &self.info.role)
            .field("environment", &self.info.environment)
            .finish()
    }
}

/// Validates and classifies an exact lowercase Paymos API key
/// (`pk_live_*`, `pk_test_*`, `rk_live_*`, or `rk_test_*`).
///
/// # Errors
///
/// Returns [`SigningError::InvalidApiKey`] for invalid syntax, `wgt_*`, `:`, or wrong prefixes.
pub fn validate_api_key(api_key: &str) -> Result<ApiKeyInfo, SigningError> {
    if api_key.is_empty() || api_key.len() > MAX_CREDENTIAL_LENGTH {
        return Err(SigningError::InvalidApiKey(
            "api_key must be 1 to 256 printable ASCII bytes.",
        ));
    }
    if !api_key
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && b != b':')
    {
        return Err(SigningError::InvalidApiKey(
            "api_key must be printable ASCII without whitespace, controls, or ':'.",
        ));
    }
    if api_key.len() >= 4 && api_key[..4].eq_ignore_ascii_case("wgt_") {
        return Err(SigningError::InvalidApiKey(
            "widget tokens (wgt_*) cannot sign Merchant API requests.",
        ));
    }

    if let Some(rest) = api_key.strip_prefix("pk_live_") {
        if !rest.is_empty() {
            return Ok(ApiKeyInfo {
                role: KeyRole::Payment,
                environment: KeyEnvironment::Live,
            });
        }
    } else if let Some(rest) = api_key.strip_prefix("pk_test_") {
        if !rest.is_empty() {
            return Ok(ApiKeyInfo {
                role: KeyRole::Payment,
                environment: KeyEnvironment::Test,
            });
        }
    } else if let Some(rest) = api_key.strip_prefix("rk_live_") {
        if !rest.is_empty() {
            return Ok(ApiKeyInfo {
                role: KeyRole::Payout,
                environment: KeyEnvironment::Live,
            });
        }
    } else if let Some(rest) = api_key.strip_prefix("rk_test_") {
        if !rest.is_empty() {
            return Ok(ApiKeyInfo {
                role: KeyRole::Payout,
                environment: KeyEnvironment::Test,
            });
        }
    }

    Err(SigningError::InvalidApiKey(
        "api_key must use an exact lowercase Paymos prefix: pk_live_*, pk_test_*, rk_live_*, or rk_test_*.",
    ))
}

/// Validates an exact lowercase Paymos API signing secret (`sk_live_*` or `sk_test_*`).
///
/// # Errors
///
/// Returns [`SigningError::InvalidApiSecret`] for malformed secrets or invalid prefixes.
pub fn validate_api_secret(api_secret: &str) -> Result<KeyEnvironment, SigningError> {
    if api_secret.is_empty() || api_secret.len() > MAX_CREDENTIAL_LENGTH {
        return Err(SigningError::InvalidApiSecret(
            "api_secret must be 1 to 256 printable ASCII bytes.",
        ));
    }
    if !api_secret.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(SigningError::InvalidApiSecret(
            "api_secret must be printable ASCII without whitespace or control characters.",
        ));
    }

    if let Some(rest) = api_secret.strip_prefix("sk_live_") {
        if !rest.is_empty() {
            return Ok(KeyEnvironment::Live);
        }
    } else if let Some(rest) = api_secret.strip_prefix("sk_test_") {
        if !rest.is_empty() {
            return Ok(KeyEnvironment::Test);
        }
    }

    Err(SigningError::InvalidApiSecret(
        "api_secret must use an exact lowercase Paymos prefix: sk_live_* or sk_test_*.",
    ))
}

impl ApiCredentials {
    /// Creates a validated Paymos API credential pair, enforcing matching `live`/`test` environments.
    ///
    /// # Errors
    ///
    /// Returns [`SigningError`] if either credential is invalid or their environments mismatch.
    pub fn new(
        api_key: impl Into<String>,
        api_secret: impl Into<String>,
    ) -> Result<Self, SigningError> {
        let api_key = api_key.into();
        let api_secret = api_secret.into();
        let info = validate_api_key(&api_key)?;
        let secret_env = validate_api_secret(&api_secret)?;
        if info.environment != secret_env {
            return Err(SigningError::EnvironmentMismatch);
        }
        Ok(Self {
            api_key,
            api_secret,
            info,
        })
    }

    /// Returns the validated key role (`Payment` or `Payout`).
    #[must_use]
    pub const fn role(&self) -> KeyRole {
        self.info.role
    }

    /// Returns the validated key environment (`Live` or `Test`).
    #[must_use]
    pub const fn environment(&self) -> KeyEnvironment {
        self.info.environment
    }

    /// Returns the validated [`ApiKeyInfo`].
    #[must_use]
    pub const fn info(&self) -> ApiKeyInfo {
        self.info
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn has_malformed_percent_escape(value: &str) -> bool {
    let bytes = value.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'%'
            && (i + 2 >= bytes.len()
                || hex_nibble(bytes[i + 1]).is_none()
                || hex_nibble(bytes[i + 2]).is_none())
        {
            return true;
        }
    }
    false
}

fn has_forbidden_percent_traversal(value: &str) -> bool {
    let bytes = value.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                if matches!(
                    decoded,
                    0x25 | 0x2e | 0x2f | 0x5c | 0x3b | 0x00 | 0x0a | 0x0d | 0x3f | 0x23
                ) {
                    return true;
                }
            }
        }
    }
    false
}

fn decode_percent_once_ascii(value: &str) -> Result<(String, bool), SigningError> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(SigningError::InvalidPath(
                    "request path contains a malformed percent escape.",
                ));
            }
            let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) else {
                return Err(SigningError::InvalidPath(
                    "request path contains a malformed percent escape.",
                ));
            };
            out.push((hi << 4) | lo);
            changed = true;
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let s = String::from_utf8(out)
        .map_err(|_| SigningError::InvalidPath("request path decoded to invalid UTF-8 bytes."))?;
    Ok((s, changed))
}

fn has_path_segment_anomaly(path: &str) -> bool {
    if path.contains('\\') || path.contains("//") || path.contains(';') {
        return true;
    }
    path.split('/').any(|seg| seg == "." || seg == "..")
}

fn trim_trailing_slashes(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn inspect_path_passes(raw_path: &str) -> Result<Vec<String>, SigningError> {
    if raw_path.is_empty()
        || raw_path.len() > MAX_URL_LENGTH
        || !raw_path.starts_with('/')
        || !raw_path.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || raw_path.contains('?')
        || raw_path.contains('#')
        || raw_path.contains('\\')
    {
        return Err(SigningError::InvalidPath(
            "request path must start with '/' and contain printable ASCII without '?', '#', '\\', or whitespace.",
        ));
    }

    if has_path_segment_anomaly(raw_path) || has_forbidden_percent_traversal(raw_path) {
        return Err(SigningError::InvalidPath(
            "request path rejected due to dot-segment, '//', ';', or percent-encoded traversal.",
        ));
    }
    if has_malformed_percent_escape(raw_path) {
        return Err(SigningError::InvalidPath(
            "request path contains a malformed percent escape.",
        ));
    }
    if contains_anchored_secret_prefix(raw_path) {
        return Err(SigningError::EmbeddedCredential(
            "request path must not contain Paymos credential prefixes.",
        ));
    }

    let mut passes_lower = vec![trim_trailing_slashes(&raw_path.to_ascii_lowercase())];
    let mut current = raw_path.to_owned();

    for _ in 0..MAX_DECODE_PASSES {
        let (decoded, changed) = decode_percent_once_ascii(&current)?;
        if !changed {
            break;
        }
        current = decoded;
        if !current.bytes().all(|b| (0x21..=0x7e).contains(&b))
            || has_path_segment_anomaly(&current)
            || has_forbidden_percent_traversal(&current)
            || current.contains('?')
            || current.contains('#')
            || has_malformed_percent_escape(&current)
        {
            return Err(SigningError::InvalidPath(
                "request path rejected after multi-pass percent decoding.",
            ));
        }
        if contains_anchored_secret_prefix(&current) {
            return Err(SigningError::EmbeddedCredential(
                "request path must not contain encoded Paymos credential prefixes.",
            ));
        }
        let lower = trim_trailing_slashes(&current.to_ascii_lowercase());
        if !passes_lower.contains(&lower) {
            passes_lower.push(lower);
        }
    }

    if current.contains('%') {
        let (_, still_changing) = decode_percent_once_ascii(&current)?;
        if still_changing {
            return Err(SigningError::InvalidPath(
                "request path contains deeply nested percent encoding (> 6 passes).",
            ));
        }
    }

    Ok(passes_lower)
}

fn matches_route_prefix(normalized_path: &str, prefix: &str) -> bool {
    normalized_path == prefix
        || (normalized_path.starts_with(prefix)
            && normalized_path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

fn assert_scope_on_pass(info: ApiKeyInfo, normalized_path: &str) -> Result<(), SigningError> {
    if !matches_route_prefix(normalized_path, "/v1") {
        return Err(SigningError::InvalidPath(
            "signed request path must target the /v1 Paymos API namespace.",
        ));
    }

    if normalized_path.starts_with(TIME_PATH) || normalized_path.starts_with("/v1/sandbox/time") {
        return Err(SigningError::UnsignedEndpointViolation);
    }

    if matches_route_prefix(normalized_path, "/v1/sandbox") {
        if info.environment != KeyEnvironment::Test {
            return Err(SigningError::SandboxRequiresTestKey);
        }
        if matches_route_prefix(normalized_path, "/v1/sandbox/balances")
            || matches_route_prefix(normalized_path, "/v1/sandbox/withdrawals")
        {
            if info.role != KeyRole::Payout {
                return Err(SigningError::InvalidKeyRole {
                    expected: KeyRole::Payout,
                    actual: info.role,
                });
            }
            return Ok(());
        }
        if matches_route_prefix(normalized_path, "/v1/sandbox/invoices")
            || matches_route_prefix(normalized_path, "/v1/sandbox/payment-channels")
            || matches_route_prefix(normalized_path, "/v1/sandbox/payment-channel-deposits")
            || matches_route_prefix(normalized_path, "/v1/sandbox/refunds")
        {
            if info.role != KeyRole::Payment {
                return Err(SigningError::InvalidKeyRole {
                    expected: KeyRole::Payment,
                    actual: info.role,
                });
            }
            return Ok(());
        }
        return Ok(());
    }

    if matches_route_prefix(normalized_path, "/v1/balances")
        || matches_route_prefix(normalized_path, "/v1/withdrawals")
    {
        if info.role != KeyRole::Payout {
            return Err(SigningError::InvalidKeyRole {
                expected: KeyRole::Payout,
                actual: info.role,
            });
        }
        return Ok(());
    }

    if (matches_route_prefix(normalized_path, "/v1/invoices")
        || matches_route_prefix(normalized_path, "/v1/payment-channels")
        || matches_route_prefix(normalized_path, "/v1/payment-channel-deposits")
        || matches_route_prefix(normalized_path, "/v1/refunds"))
        && info.role != KeyRole::Payment
    {
        return Err(SigningError::InvalidKeyRole {
            expected: KeyRole::Payment,
            actual: info.role,
        });
    }

    Ok(())
}

/// Validates a Paymos API path across raw and up to 6-pass percent-decoded variants,
/// enforcing route-vs-role and sandbox-environment policy on every decoded pass.
///
/// # Errors
///
/// Returns [`SigningError`] on path anomalies, unsigned `/v1/time`, role mismatch, or
/// production key targeting `/v1/sandbox/*`.
pub fn assert_key_scope_for_path(info: ApiKeyInfo, path: &str) -> Result<(), SigningError> {
    let passes = inspect_path_passes(path)?;
    for candidate in &passes {
        assert_scope_on_pass(info, candidate)?;
    }
    Ok(())
}

fn reject_credential_in_query_component(value: &str) -> Result<(), SigningError> {
    if value.is_empty() {
        return Ok(());
    }
    if redact_secrets(value, &[]) == REDACTED {
        return Err(SigningError::EmbeddedCredential(
            "query component contains disallowed credentials or deeply nested escapes.",
        ));
    }
    for variant in decode_escaped_variants(value) {
        if contains_control_char(&variant) {
            return Err(SigningError::InvalidQuery(
                "query component must not contain control characters.",
            ));
        }
        if contains_anchored_secret_prefix(&variant) {
            return Err(SigningError::EmbeddedCredential(
                "query component must not contain Paymos credential prefixes.",
            ));
        }
    }
    Ok(())
}

fn reject_active_secret_in_component(
    component: &str,
    api_secret: &str,
) -> Result<(), SigningError> {
    if component.is_empty() || api_secret.is_empty() {
        return Ok(());
    }
    let enc_upper = rfc3986_encode(api_secret);
    let enc_lower = enc_upper.to_ascii_lowercase();
    if component.contains(api_secret)
        || component.contains(&enc_upper)
        || component.contains(&enc_lower)
    {
        return Err(SigningError::EmbeddedCredential(
            "request path or query must not contain the active API signing secret.",
        ));
    }
    for variant in decode_escaped_variants(component) {
        if variant.contains(api_secret)
            || variant.contains(&enc_upper)
            || variant.contains(&enc_lower)
        {
            return Err(SigningError::EmbeddedCredential(
                "request path or query must not contain an encoded API signing secret.",
            ));
        }
    }
    Ok(())
}

fn decode_percent_utf8(raw: &str) -> Result<String, SigningError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(SigningError::InvalidQuery(
                    "query string contains a malformed percent escape.",
                ));
            }
            let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) else {
                return Err(SigningError::InvalidQuery(
                    "query string contains a malformed percent escape.",
                ));
            };
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        SigningError::InvalidQuery("query string contains invalid UTF-8 percent-encoding.")
    })
}

/// Builds a canonical Paymos query string using **RFC 3986 encode-before-sort** semantics:
/// 1. RFC 3986 percent-encodes every `(key, value)` pair BEFORE sorting.
/// 2. Sorts encoded pairs lexicographically by ASCII bytes (`encoded_key`, then `encoded_value`).
/// 3. Prepends `?` when non-empty, or returns `""` when empty.
///
/// # Errors
///
/// Returns [`SigningError`] if any key or value is empty, contains control characters, or
/// embeds Paymos credential prefixes.
pub fn build_canonical_query(pairs: &[(&str, &str)]) -> Result<String, SigningError> {
    if pairs.is_empty() {
        return Ok(String::new());
    }
    let mut encoded: Vec<(String, String)> = Vec::with_capacity(pairs.len());
    for &(k, v) in pairs {
        if k.is_empty() || contains_control_char(k) {
            return Err(SigningError::InvalidQuery(
                "query parameter keys must be non-empty without control characters.",
            ));
        }
        if v.is_empty() || contains_control_char(v) {
            return Err(SigningError::InvalidQuery(
                "query parameter values must be non-empty without control characters.",
            ));
        }
        reject_credential_in_query_component(k)?;
        reject_credential_in_query_component(v)?;
        encoded.push((rfc3986_encode(k), rfc3986_encode(v)));
    }
    encoded.sort_unstable();

    let mut out = String::from("?");
    for (idx, (k, v)) in encoded.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    Ok(out)
}

/// Validates and canonicalizes a raw query string (`""`, `"a=1"`, or `"?a=1&b=2"`)
/// using strict RFC 3986 encode-before-sort ordering.
///
/// # Errors
///
/// Returns [`SigningError`] for bare `"?"`, `"??"`, whitespace, `#`, `\`, empty segments,
/// malformed `%XX`, invalid UTF-8, or embedded credentials.
pub fn canonicalize_query(raw_query: &str) -> Result<String, SigningError> {
    if raw_query.is_empty() {
        return Ok(String::new());
    }
    if raw_query == "?" {
        return Err(SigningError::InvalidQuery(
            "query string must not be a bare '?'.",
        ));
    }
    if !raw_query.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || raw_query.contains('#')
        || raw_query.contains('\\')
    {
        return Err(SigningError::InvalidQuery(
            "query string must contain printable ASCII without whitespace, '#', or '\\'.",
        ));
    }
    let body = raw_query.strip_prefix('?').unwrap_or(raw_query);
    if body.is_empty() || body.contains('?') {
        return Err(SigningError::InvalidQuery(
            "query string must not contain extra '?' characters.",
        ));
    }
    if has_malformed_percent_escape(body) {
        return Err(SigningError::InvalidQuery(
            "query string contains a malformed percent escape.",
        ));
    }

    let mut pairs: Vec<(String, String)> = Vec::new();
    for segment in body.split('&') {
        if segment.is_empty() {
            return Err(SigningError::InvalidQuery(
                "query string contains an empty parameter segment.",
            ));
        }
        let Some((raw_key, raw_val)) = segment.split_once('=') else {
            return Err(SigningError::InvalidQuery(
                "query string parameters must be non-empty key=value pairs.",
            ));
        };
        if raw_key.is_empty() || raw_val.is_empty() {
            return Err(SigningError::InvalidQuery(
                "query string parameters must be non-empty key=value pairs.",
            ));
        }
        if raw_val.contains('=') {
            return Err(SigningError::InvalidQuery(
                "query string values must percent-encode '=' as '%3D'.",
            ));
        }
        let decoded_key = decode_percent_utf8(raw_key)?;
        let decoded_val = decode_percent_utf8(raw_val)?;
        if decoded_key.is_empty()
            || decoded_val.is_empty()
            || contains_control_char(&decoded_key)
            || contains_control_char(&decoded_val)
        {
            return Err(SigningError::InvalidQuery(
                "query parameters must decode to non-empty strings without control characters.",
            ));
        }
        reject_credential_in_query_component(raw_key)?;
        reject_credential_in_query_component(&decoded_key)?;
        reject_credential_in_query_component(raw_val)?;
        reject_credential_in_query_component(&decoded_val)?;
        pairs.push((rfc3986_encode(&decoded_key), rfc3986_encode(&decoded_val)));
    }

    pairs.sort_unstable();
    let mut out = String::from("?");
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    Ok(out)
}

/// Signed Paymos Merchant API v1 request metadata and canonical authentication headers.
///
/// `Debug` output redacts `authorization` and `signature`.
#[derive(Clone, Eq, PartialEq)]
pub struct SignedRequest {
    /// Uppercase HTTP method.
    pub method: String,
    /// Validated API path.
    pub path: String,
    /// Canonical query string (leading `?` when non-empty, `""` otherwise).
    pub query: String,
    /// Unix timestamp in seconds (`X-Request-Timestamp`).
    pub timestamp: String,
    /// Canonical body hash (lowercase hex SHA-256 or `""` for empty body).
    pub body_hash: String,
    /// Exact canonical string signed by HMAC-SHA256.
    pub string_to_sign: String,
    /// Standard Base64-encoded HMAC-SHA256 signature.
    pub signature: String,
    /// Full `Authorization` header value (`HMAC-SHA256 {api_key}:{signature}`).
    pub authorization: String,
}

impl fmt::Debug for SignedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedRequest")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("query", &self.query)
            .field("timestamp", &self.timestamp)
            .field("body_hash", &self.body_hash)
            .field("signature", &REDACTED)
            .field("authorization", &REDACTED)
            .finish()
    }
}

impl SignedRequest {
    /// Returns the canonical Paymos HTTP authentication headers for this request.
    #[must_use]
    pub fn auth_headers(&self) -> [(&'static str, String); 2] {
        [
            ("Authorization", self.authorization.clone()),
            (REQUEST_TIMESTAMP_HEADER, self.timestamp.clone()),
        ]
    }
}

/// Signs a Paymos Merchant API v1 request using canonical HMAC-SHA256.
///
/// # Errors
///
/// Returns [`SigningError`] if method, path, 6-pass route/role/environment checks, query,
/// embedded credentials, or timestamp bounds fail.
pub fn sign_request(
    creds: &ApiCredentials,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    timestamp_unix: u64,
) -> Result<SignedRequest, SigningError> {
    if method.is_empty() || method.len() > 32 || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(SigningError::InvalidMethod);
    }
    assert_key_scope_for_path(creds.info(), path)?;
    if timestamp_unix == 0 || timestamp_unix > MAX_REQUEST_TIMESTAMP_SECONDS {
        return Err(SigningError::InvalidTimestamp(
            "request timestamp must be between 1 and 999999999999 Unix seconds.",
        ));
    }

    let upper_method = method.to_ascii_uppercase();
    let norm_query = canonicalize_query(query)?;
    reject_active_secret_in_component(path, &creds.api_secret)?;
    reject_active_secret_in_component(&norm_query, &creds.api_secret)?;

    let ts_str = timestamp_unix.to_string();
    let body_hash = sha256_body_hash(body);
    let string_to_sign = format!("{ts_str}\n{upper_method}\n{path}\n{norm_query}\n{body_hash}");
    let signature = hmac_sha256_base64(creds.api_secret.as_bytes(), string_to_sign.as_bytes());
    let authorization = format!("{AUTH_SCHEME} {}:{signature}", creds.api_key);

    Ok(SignedRequest {
        method: upper_method,
        path: path.to_owned(),
        query: norm_query,
        timestamp: ts_str,
        body_hash,
        string_to_sign,
        signature,
        authorization,
    })
}

/// Returns the canonical unsigned headers for anonymous `GET /v1/time` requests.
#[must_use]
pub const fn unsigned_time_request_headers() -> [(&'static str, &'static str); 2] {
    [("Accept", "application/json"), ("User-Agent", USER_AGENT)]
}

fn parse_strict_port(raw: &str) -> Option<u16> {
    let bytes = raw.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 5
        || !(b'1'..=b'9').contains(&bytes[0])
        || !bytes.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    raw.parse::<u16>().ok().filter(|&p| p >= 1)
}

fn is_canonical_loopback_ipv4(host: &str) -> bool {
    let mut parts = host.split('.');
    let (Some(o0), Some(o1), Some(o2), Some(o3), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    if o0 != "127" {
        return false;
    }
    for octet in [o1, o2, o3] {
        let bytes = octet.as_bytes();
        if bytes.is_empty() || bytes.len() > 3 || !bytes.iter().all(u8::is_ascii_digit) {
            return false;
        }
        if bytes.len() > 1 && bytes[0] == b'0' {
            return false;
        }
        if octet.parse::<u8>().is_err() {
            return false;
        }
    }
    true
}

/// Validates a Paymos Merchant API base URL for server-side signing.
///
/// Locked strictly to `https://api.paymos.io` when `allow_loopback` is `false`.
/// When `allow_loopback` is `true` (for automated local mock HTTP tests ONLY), also
/// accepts canonical loopback origins:
/// - `http://localhost[:port]`
/// - `http://127.x.y.z[:port]` (strict dotted-quad without leading zeros, octal, hex, or integer IPs)
/// - `http://[::1][:port]` (rejecting IPv4-mapped IPv6 and non-canonical forms)
///
/// Rejects userinfo (`@`), leading-zero/zero/overflow ports, non-root paths, query strings,
/// fragments, percent-encoding, backslashes, whitespace, and control characters.
///
/// # Errors
///
/// Returns [`SigningError::InvalidBaseUrl`] if `url` violates canonical base URL rules.
pub fn validate_signer_base_url(url: &str, allow_loopback: bool) -> Result<String, SigningError> {
    if url.is_empty()
        || url.len() > MAX_URL_LENGTH
        || !url.bytes().all(|b| {
            (0x21..=0x7e).contains(&b) && !matches!(b, b'\\' | b'<' | b'>' | b'"' | b'\'' | b'`')
        })
        || url.contains('@')
        || url.contains('?')
        || url.contains('#')
        || url.contains('%')
    {
        return Err(SigningError::InvalidBaseUrl(
            "API base URL must be strictly locked to https://api.paymos.io.",
        ));
    }

    if url == API_BASE_URL || url == "https://api.paymos.io/" {
        return Ok(API_BASE_URL.to_owned());
    }

    if !allow_loopback {
        return Err(SigningError::InvalidBaseUrl(
            "API base URL must be strictly locked to https://api.paymos.io.",
        ));
    }

    let Some(rest) = url.strip_prefix("http://") else {
        return Err(SigningError::InvalidBaseUrl(
            "Loopback test base URL must use exact lowercase http:// scheme.",
        ));
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if !path.is_empty() && path != "/" {
        return Err(SigningError::InvalidBaseUrl(
            "Loopback test base URL must not contain a path suffix.",
        ));
    }

    if let Some(after_v6) = authority.strip_prefix("[::1]") {
        if after_v6.is_empty() {
            return Ok("http://[::1]".to_owned());
        }
        if let Some(port_raw) = after_v6.strip_prefix(':') {
            if let Some(port) = parse_strict_port(port_raw) {
                return Ok(format!("http://[::1]:{port}"));
            }
        }
        return Err(SigningError::InvalidBaseUrl(
            "Malformed IPv6 loopback authority or port.",
        ));
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(SigningError::InvalidBaseUrl(
            "Only canonical [::1] is permitted for IPv6 loopback URLs.",
        ));
    }

    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p_raw)) => {
            if p_raw.contains(':') {
                return Err(SigningError::InvalidBaseUrl(
                    "Malformed authority port separator.",
                ));
            }
            let Some(port) = parse_strict_port(p_raw) else {
                return Err(SigningError::InvalidBaseUrl(
                    "Port must be a canonical integer in 1..=65535 without leading zeros.",
                ));
            };
            (h, Some(port))
        }
        None => (authority, None),
    };

    if host == "localhost" || is_canonical_loopback_ipv4(host) {
        return Ok(match port_opt {
            Some(port) => format!("http://{host}:{port}"),
            None => format!("http://{host}"),
        });
    }

    Err(SigningError::InvalidBaseUrl(
        "Loopback test host must be localhost, canonical 127.x.y.z, or [::1].",
    ))
}

/// Parses and bounds-checks the JSON response returned by `GET /v1/time`:
/// `{"server_time": <int64>}`.
///
/// Enforces a 4 KiB response cap and rejects duplicate JSON keys or excessive nesting.
///
/// # Errors
///
/// Returns [`SigningError::InvalidServerTime`] if JSON is oversized, malformed, contains
/// duplicate keys, or `server_time` is out of bounds.
pub fn parse_server_time(raw_json: &str) -> Result<i64, SigningError> {
    if raw_json.is_empty() || raw_json.len() > MAX_SERVER_TIME_BODY_BYTES {
        return Err(SigningError::InvalidServerTime(
            "GET /v1/time response is empty or exceeds maximum supported size.",
        ));
    }
    if validate_strict_json_object(raw_json, 8, true).is_err() {
        return Err(SigningError::InvalidServerTime(
            "GET /v1/time response failed strict JSON validation.",
        ));
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(raw_json)
    else {
        return Err(SigningError::InvalidServerTime(
            "GET /v1/time response must be a JSON object.",
        ));
    };
    let Some(ts) = map.get("server_time").and_then(serde_json::Value::as_i64) else {
        return Err(SigningError::InvalidServerTime(
            "GET /v1/time response missing integer 'server_time'.",
        ));
    };
    if !(MIN_SERVER_TIME_SECONDS..=MAX_SERVER_TIME_SECONDS).contains(&ts) {
        return Err(SigningError::InvalidServerTime(
            "GET /v1/time 'server_time' is outside valid Unix timestamp bounds.",
        ));
    }
    Ok(ts)
}
