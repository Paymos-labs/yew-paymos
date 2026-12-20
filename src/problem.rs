//! Strict RFC 9457 `ProblemDetails` parser, builder, and display sanitizer.
//!
//! Every string field parsed or constructed by [`PaymosProblemDetails`] is passed through
//! [`crate::redactor::sanitize_for_display`] / [`crate::redactor::redact_and_truncate`] so
//! browser UIs, logs (`Debug`/`Display`), and HTTP responses never leak secrets or raw
//! ANSI/control sequences.

use core::fmt;
use std::collections::HashSet;

use serde::{Deserialize, Deserializer, Serialize};

use crate::catalog::{error_category_for_status, PROBLEM_TYPE_BASE};
use crate::redactor::{redact_and_truncate, sanitize_for_display};

/// Canonical RFC 9457 `Content-Type` header value.
pub const PROBLEM_CONTENT_TYPE: &str = "application/problem+json; charset=utf-8";

/// Default maximum diagnostic length in UTF-8 bytes for `detail` and field messages.
pub const DEFAULT_MAX_PROBLEM_LENGTH: usize = 512;

/// Maximum raw RFC 9457 JSON body size accepted by [`PaymosProblemDetails::parse`] (64 KiB).
pub const MAX_PROBLEM_BODY_BYTES: usize = 65_536;

/// Maximum JSON nesting depth accepted by [`PaymosProblemDetails::parse`].
pub const MAX_PROBLEM_JSON_DEPTH: usize = 32;

/// Maximum number of field-level errors retained when parsing or building a problem envelope.
pub const MAX_PROBLEM_ERRORS: usize = 50;

/// Returns the canonical HTTP headers for RFC 9457 `ProblemDetails` responses:
/// - `Content-Type: application/problem+json; charset=utf-8`
/// - `X-Content-Type-Options: nosniff`
/// - `Cache-Control: no-store`
#[must_use]
pub const fn problem_response_headers() -> [(&'static str, &'static str); 3] {
    [
        ("Content-Type", PROBLEM_CONTENT_TYPE),
        ("X-Content-Type-Options", "nosniff"),
        ("Cache-Control", "no-store"),
    ]
}

fn is_safe_problem_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 64
        && code.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

fn is_allowed_problem_type_uri(uri: &str) -> bool {
    if uri == "about:blank" {
        return true;
    }
    let Some(rest) = uri.strip_prefix("https://") else {
        return false;
    };
    let host = match rest.find(['/', '?', '#']) {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    !host.is_empty()
        && !uri.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'\\')
        && !host.contains('@')
}

fn normalize_problem_type_uri(raw: &str, max_len: usize, extra_secrets: &[&str]) -> String {
    let clean = redact_and_truncate(raw, max_len, extra_secrets);
    if is_allowed_problem_type_uri(&clean) {
        clean
    } else {
        "about:blank".to_owned()
    }
}

fn non_empty_opt(s: String) -> Option<String> {
    if s.trim().is_empty() {
        None
    } else {
        Some(s)
    }
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

// ---------------------------------------------------------------------------
// Shared strict depth-bounded, duplicate-key & prototype-key rejecting JSON validator
// ---------------------------------------------------------------------------

struct StrictJsonObjectValidator<'a> {
    bytes: &'a [u8],
    pos: usize,
    max_depth: usize,
    reject_proto_keys: bool,
}

impl<'a> StrictJsonObjectValidator<'a> {
    const fn new(raw: &'a str, max_depth: usize, reject_proto_keys: bool) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
            max_depth,
            reject_proto_keys,
        }
    }

    fn validate_root_object(&mut self) -> Result<(), &'static str> {
        self.skip_ws();
        if self.peek() != Some(b'{') {
            return Err("JSON payload root must be an object.");
        }
        self.parse_object(1)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("JSON payload contains trailing tokens.");
        }
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<(), &'static str> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(|_| ()),
            Some(b't') => self.consume_literal(b"true"),
            Some(b'f') => self.consume_literal(b"false"),
            Some(b'n') => self.consume_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err("payload is not valid JSON."),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<(), &'static str> {
        if depth > self.max_depth {
            return Err("JSON payload exceeds maximum nesting depth.");
        }
        self.pos += 1; // '{'
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        let mut seen = HashSet::new();
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("invalid JSON object key.");
            }
            let key = self.parse_string()?;
            if self.reject_proto_keys
                && matches!(key.as_str(), "__proto__" | "constructor" | "prototype")
            {
                return Err("JSON payload contains a forbidden object key.");
            }
            if !seen.insert(key) {
                return Err("JSON payload contains a duplicate object key.");
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("missing ':' in JSON object.");
            }
            self.pos += 1;
            self.parse_value(depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                Some(b',') => {
                    self.pos += 1;
                }
                _ => return Err("expected ',' or '}' in JSON object."),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<(), &'static str> {
        if depth > self.max_depth {
            return Err("JSON payload exceeds maximum nesting depth.");
        }
        self.pos += 1; // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.parse_value(depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                Some(b',') => {
                    self.pos += 1;
                }
                _ => return Err("expected ',' or ']' in JSON array."),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        let start = self.pos;
        self.pos += 1; // opening '"'
        while let Some(b) = self.peek() {
            if b == b'"' {
                self.pos += 1;
                let slice = core::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "invalid UTF-8 inside JSON string.")?;
                return serde_json::from_str::<String>(slice)
                    .map_err(|_| "invalid JSON string escape sequence.");
            }
            if b < 0x20 {
                return Err("unescaped control byte inside JSON string.");
            }
            if b == b'\\' {
                self.pos += 2;
                if self.pos > self.bytes.len() {
                    return Err("unterminated JSON escape sequence.");
                }
                continue;
            }
            self.pos += 1;
        }
        Err("unterminated JSON string.")
    }

    fn consume_literal(&mut self, expected: &[u8]) -> Result<(), &'static str> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err("invalid JSON literal.")
        }
    }

    fn parse_number(&mut self) -> Result<(), &'static str> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number."),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid JSON fraction.");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid JSON exponent.");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }
}

/// Validates that `raw` is a strict JSON object with nesting depth `<= max_depth`,
/// no duplicate keys, no trailing tokens, and (when enabled) no prototype-pollution keys.
pub(crate) fn validate_strict_json_object(
    raw: &str,
    max_depth: usize,
    reject_proto_keys: bool,
) -> Result<(), &'static str> {
    StrictJsonObjectValidator::new(raw, max_depth, reject_proto_keys).validate_root_object()
}

/// One field-level validation error inside an RFC 9457 [`PaymosProblemDetails`] document.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PaymosProblemFieldError {
    /// Machine-readable field error code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Field name associated with this error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Redacted, control-scrubbed human-readable message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Strict RFC 9457 `ProblemDetails` model safe for browser/WASM display and server responses.
///
/// Both `Display` and `Debug` format the sanitized representation so raw secrets or
/// ANSI/control characters on manually constructed instances are never emitted to logs.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PaymosProblemDetails {
    /// RFC 9457 problem type URI (`https://paymos.io/docs/errors/codes#<code>` or `about:blank`).
    #[serde(rename = "type")]
    pub type_uri: String,
    /// Short redacted summary of the problem type.
    pub title: String,
    /// HTTP status code (`400..=599` for HTTP responses, or `0` for client-side transport errors).
    pub status: u16,
    /// Redacted, control-scrubbed human-readable explanation.
    pub detail: String,
    /// Optional RFC 9457 `instance` URI identifying the specific occurrence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// Optional stable Paymos error code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Optional single offending field name (flat validation form).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Field-level validation errors (multi-error form). Iterate safely instead of unchecked indexing.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub errors: Vec<PaymosProblemFieldError>,
    /// Optional server trace identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
}

impl fmt::Debug for PaymosProblemDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let clean = self.sanitized(&[]);
        f.debug_struct("PaymosProblemDetails")
            .field("type_uri", &clean.type_uri)
            .field("title", &clean.title)
            .field("status", &clean.status)
            .field("detail", &clean.detail)
            .field("instance", &clean.instance)
            .field("code", &clean.code)
            .field("field", &clean.field)
            .field("errors", &clean.errors)
            .field("trace_id", &clean.trace_id)
            .finish()
    }
}

impl PaymosProblemDetails {
    /// Constructs a sanitized RFC 9457 [`PaymosProblemDetails`] with canonical Paymos `type` URI.
    #[must_use]
    pub fn new(
        code: &str,
        status: u16,
        title: &str,
        detail: &str,
        field: Option<&str>,
        instance: Option<&str>,
        extra_secrets: &[&str],
    ) -> Self {
        let normalized_status = if (400..=599).contains(&status) {
            status
        } else {
            500
        };
        let safe_code = if is_safe_problem_code(code) {
            code.to_owned()
        } else {
            "client_error".to_owned()
        };
        let clean_title = {
            let s = redact_and_truncate(title, 128, extra_secrets);
            if s.is_empty() {
                "Error".to_owned()
            } else {
                s
            }
        };
        let clean_detail = {
            let s = redact_and_truncate(detail, DEFAULT_MAX_PROBLEM_LENGTH, extra_secrets);
            if s.is_empty() {
                "Request failed.".to_owned()
            } else {
                s
            }
        };
        let clean_instance = instance.and_then(|inst| {
            let s = sanitize_for_display(inst, extra_secrets);
            if s.is_empty() || s.len() > 512 {
                None
            } else {
                Some(s)
            }
        });
        let clean_field =
            field.and_then(|f| non_empty_opt(redact_and_truncate(f, 128, extra_secrets)));

        Self {
            type_uri: format!("{PROBLEM_TYPE_BASE}{safe_code}"),
            title: clean_title,
            status: normalized_status,
            detail: clean_detail,
            instance: clean_instance,
            code: Some(safe_code),
            field: clean_field,
            errors: Vec::new(),
            trace_id: None,
        }
    }

    /// Returns the canonical Paymos error category for [`Self::status`], if defined in `contract.json`.
    #[must_use]
    pub const fn category(&self) -> Option<&'static str> {
        error_category_for_status(self.status)
    }

    fn fallback_problem(
        fallback_status: u16,
        detail: &str,
        effective_max: usize,
        short_limit: usize,
        extra_secrets: &[&str],
    ) -> Self {
        Self {
            type_uri: "about:blank".to_owned(),
            title: redact_and_truncate("HTTP Error", short_limit, extra_secrets),
            status: fallback_status,
            detail: redact_and_truncate(detail, effective_max, extra_secrets),
            instance: None,
            code: None,
            field: None,
            errors: Vec::new(),
            trace_id: None,
        }
    }

    /// Parses an RFC 9457 JSON response body (supporting both flat and multi-error forms
    /// from `contract.json`), enforcing a 64 KiB body cap, max nesting depth 32, duplicate-key
    /// rejection, strict `type_uri` allowlisting (`about:blank` or `https://...`), and
    /// secret/control sanitization on EVERY field before truncating within `max_len`.
    #[must_use]
    pub fn parse(
        raw_body: &str,
        fallback_status: u16,
        extra_secrets: &[&str],
        max_len: usize,
    ) -> Self {
        let effective_max = max_len.max(16);
        let short_limit = effective_max.min(128);
        let uri_limit = effective_max.min(256);

        if raw_body.len() > MAX_PROBLEM_BODY_BYTES {
            return Self::fallback_problem(
                fallback_status,
                "Error response exceeded maximum supported size.",
                effective_max,
                short_limit,
                extra_secrets,
            );
        }

        if raw_body.trim().is_empty() {
            return Self::fallback_problem(
                fallback_status,
                "Empty error response.",
                effective_max,
                short_limit,
                extra_secrets,
            );
        }

        if validate_strict_json_object(raw_body, MAX_PROBLEM_JSON_DEPTH, true).is_err() {
            return Self::fallback_problem(
                fallback_status,
                "Malformed or unsafe JSON error response.",
                effective_max,
                short_limit,
                extra_secrets,
            );
        }

        let Ok(serde_json::Value::Object(map)) =
            serde_json::from_str::<serde_json::Value>(raw_body)
        else {
            return Self::fallback_problem(
                fallback_status,
                "Non-JSON error response.",
                effective_max,
                short_limit,
                extra_secrets,
            );
        };

        let status = map
            .get("status")
            .and_then(serde_json::Value::as_u64)
            .and_then(|s| u16::try_from(s).ok())
            .filter(|&s| (400..=599).contains(&s))
            .unwrap_or(fallback_status);

        let type_uri = map
            .get("type")
            .and_then(serde_json::Value::as_str)
            .map_or_else(
                || "about:blank".to_owned(),
                |s| normalize_problem_type_uri(s, uri_limit, extra_secrets),
            );
        let title = map
            .get("title")
            .and_then(serde_json::Value::as_str)
            .map(|s| redact_and_truncate(s, short_limit, extra_secrets))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "HTTP Error".to_owned());
        let detail = map
            .get("detail")
            .and_then(serde_json::Value::as_str)
            .map_or_else(String::new, |s| {
                redact_and_truncate(s, effective_max, extra_secrets)
            });
        let instance = map
            .get("instance")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| {
                let clean = sanitize_for_display(s, extra_secrets);
                non_empty_opt(redact_and_truncate(&clean, uri_limit, extra_secrets))
            });
        let code = map
            .get("code")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| non_empty_opt(redact_and_truncate(s, short_limit, extra_secrets)));
        let field = map
            .get("field")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| non_empty_opt(redact_and_truncate(s, short_limit, extra_secrets)));
        let trace_id = map
            .get("trace_id")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| non_empty_opt(redact_and_truncate(s, short_limit, extra_secrets)));

        let mut errors = Vec::new();
        if let Some(serde_json::Value::Array(items)) = map.get("errors") {
            for item in items.iter().take(MAX_PROBLEM_ERRORS) {
                if let serde_json::Value::Object(entry) = item {
                    errors.push(PaymosProblemFieldError {
                        code: entry
                            .get("code")
                            .and_then(serde_json::Value::as_str)
                            .and_then(|s| {
                                non_empty_opt(redact_and_truncate(s, short_limit, extra_secrets))
                            }),
                        field: entry
                            .get("field")
                            .and_then(serde_json::Value::as_str)
                            .and_then(|s| {
                                non_empty_opt(redact_and_truncate(s, short_limit, extra_secrets))
                            }),
                        message: entry
                            .get("message")
                            .and_then(serde_json::Value::as_str)
                            .and_then(|s| {
                                non_empty_opt(redact_and_truncate(s, effective_max, extra_secrets))
                            }),
                    });
                }
            }
        }

        Self {
            type_uri,
            title,
            status,
            detail,
            instance,
            code,
            field,
            errors,
            trace_id,
        }
    }

    /// Returns a sanitized copy suitable for rendering in browser UIs even when fields
    /// were constructed manually outside [`Self::parse`] or [`Self::new`].
    #[must_use]
    pub fn sanitized(&self, extra_secrets: &[&str]) -> Self {
        let clean_type = normalize_problem_type_uri(&self.type_uri, 256, extra_secrets);
        let clean_title = {
            let s = sanitize_for_display(&self.title, extra_secrets);
            if s.trim().is_empty() {
                "HTTP Error".to_owned()
            } else {
                s
            }
        };
        Self {
            type_uri: clean_type,
            title: clean_title,
            status: self.status,
            detail: sanitize_for_display(&self.detail, extra_secrets),
            instance: self
                .instance
                .as_deref()
                .and_then(|s| non_empty_opt(sanitize_for_display(s, extra_secrets))),
            code: self
                .code
                .as_deref()
                .and_then(|s| non_empty_opt(sanitize_for_display(s, extra_secrets))),
            field: self
                .field
                .as_deref()
                .and_then(|s| non_empty_opt(sanitize_for_display(s, extra_secrets))),
            errors: self
                .errors
                .iter()
                .take(MAX_PROBLEM_ERRORS)
                .map(|item| PaymosProblemFieldError {
                    code: item
                        .code
                        .as_deref()
                        .and_then(|s| non_empty_opt(sanitize_for_display(s, extra_secrets))),
                    field: item
                        .field
                        .as_deref()
                        .and_then(|s| non_empty_opt(sanitize_for_display(s, extra_secrets))),
                    message: item
                        .message
                        .as_deref()
                        .and_then(|s| non_empty_opt(sanitize_for_display(s, extra_secrets))),
                })
                .collect(),
            trace_id: self
                .trace_id
                .as_deref()
                .and_then(|s| non_empty_opt(sanitize_for_display(s, extra_secrets))),
        }
    }

    /// Safely returns the first field-level validation error, if any, without unchecked indexing.
    #[must_use]
    pub fn first_field_error(&self) -> Option<&PaymosProblemFieldError> {
        self.errors.first()
    }

    /// Returns a single-line, secret-redacted human summary for display in browser UIs.
    #[must_use]
    pub fn display_summary(&self) -> String {
        let clean = self.sanitized(&[]);
        let mut out = format!("HTTP {} {}", clean.status, clean.title);
        if let Some(code) = &clean.code {
            if !code.is_empty() {
                out.push_str(" [");
                out.push_str(code);
                out.push(']');
            }
        }
        if !clean.detail.is_empty() {
            out.push_str(": ");
            out.push_str(&clean.detail);
        }
        out
    }
}

impl fmt::Display for PaymosProblemDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display_summary())
    }
}
