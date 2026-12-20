//! Strict browser-safe Paymos Hosted Checkout URL and API base URL validator and builders.
//!
//! Only two Hosted Checkout URL forms are accepted:
//! - `https://checkout.paymos.io/invoice/{id}`
//! - `https://pay.paymos.io/i/{id}`
//!
//! Every other scheme (`javascript:`, `data:`, `http://`, uppercase `HTTPS://`), host,
//! userinfo (`@`), explicit port (`:443`), trailing dot, query string (`?`), fragment (`#`),
//! percent-encoding (`%`), path traversal (`..`), backslash (`\`), control character, or
//! anchored credential prefix (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`) is rejected
//! unconditionally while allowing legitimate identifiers such as `inv_orders_live_1`,
//! `orders_live_1`, and `task_live_1`.

use core::fmt;

use crate::catalog::{
    API_BASE_URL, CHECKOUT_HOST, CHECKOUT_ORIGIN, SHORT_CHECKOUT_HOST, SHORT_CHECKOUT_ORIGIN,
};
use crate::redactor::contains_anchored_secret_prefix;

const MAX_URL_LEN: usize = 2_048;
const MIN_INVOICE_ID_LEN: usize = 1;
const MAX_INVOICE_ID_LEN: usize = 128;

/// Kind of canonical Paymos Hosted Checkout URL.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum CheckoutUrlKind {
    /// Canonical long URL (`https://checkout.paymos.io/invoice/{id}`).
    Canonical,
    /// Short URL (`https://pay.paymos.io/i/{id}`).
    Short,
}

impl CheckoutUrlKind {
    /// Returns the snake-case identifier (`"canonical"` or `"short"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Canonical => "canonical",
            Self::Short => "short",
        }
    }
}

/// Error returned when a Paymos invoice ID, Hosted Checkout URL, or API base URL is invalid.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckoutError {
    /// The input URL or invoice ID is empty or exceeds length bounds.
    InvalidLength(&'static str),
    /// The input contains whitespace, control characters, quotes, backslashes, or non-ASCII bytes.
    DisallowedCharacters(&'static str),
    /// The URL does not use the exact lowercase `https://` scheme.
    InvalidScheme,
    /// The URL authority contains userinfo (`@`), an explicit port (`:`), or an IPv6 literal.
    DisallowedAuthority(&'static str),
    /// The hostname is malformed (trailing dot, empty label, IP literal, or non-lowercase host).
    MalformedHost(&'static str),
    /// The hostname is not on the canonical Paymos allowlist.
    DisallowedHost(&'static str),
    /// The URL contains a query string (`?`), fragment (`#`), percent-encoding (`%`), or `..`.
    DisallowedUrlComponent(&'static str),
    /// The URL path does not match the canonical route for the host.
    InvalidPath(&'static str),
    /// The invoice identifier does not match `^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`.
    InvalidInvoiceId(&'static str),
    /// The input contains an anchored Paymos key or webhook secret prefix (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`).
    EmbeddedSecret,
}

impl CheckoutError {
    /// Returns a stable machine-readable error code suitable for UI attributes and RFC 9457.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidLength(_) => "invalid_length",
            Self::DisallowedCharacters(_) => "disallowed_characters",
            Self::InvalidScheme => "invalid_scheme",
            Self::DisallowedAuthority(_) => "disallowed_authority",
            Self::MalformedHost(_) => "malformed_host",
            Self::DisallowedHost(_) => "disallowed_host",
            Self::DisallowedUrlComponent(_) => "disallowed_url_component",
            Self::InvalidPath(_) => "invalid_path",
            Self::InvalidInvoiceId(_) => "invalid_invoice_id",
            Self::EmbeddedSecret => "embedded_secret_rejected",
        }
    }
}

impl fmt::Display for CheckoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength(msg)
            | Self::DisallowedCharacters(msg)
            | Self::DisallowedAuthority(msg)
            | Self::MalformedHost(msg)
            | Self::DisallowedHost(msg)
            | Self::DisallowedUrlComponent(msg)
            | Self::InvalidPath(msg)
            | Self::InvalidInvoiceId(msg) => f.write_str(msg),
            Self::InvalidScheme => f.write_str("URL must use the exact lowercase https:// scheme."),
            Self::EmbeddedSecret => f.write_str(
                "URL or invoice identifier must not contain Paymos credential prefixes.",
            ),
        }
    }
}

impl std::error::Error for CheckoutError {}

/// A strictly validated Paymos Hosted Checkout URL safe to bind to an `<a href>` attribute.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedCheckoutUrl {
    /// Exact validated HTTPS URL (`https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}`).
    pub url: String,
    /// Validated origin (`https://checkout.paymos.io` or `https://pay.paymos.io`).
    pub origin: &'static str,
    /// Lowercase validated hostname (`checkout.paymos.io` or `pay.paymos.io`).
    pub host: &'static str,
    /// Validated path (`/invoice/{id}` or `/i/{id}`).
    pub path: String,
    /// Extracted and validated Paymos invoice identifier (`1..=128` chars).
    pub invoice_id: String,
    /// Whether the validated URL is the canonical long URL or the short URL.
    pub kind: CheckoutUrlKind,
    /// Canonical `https://checkout.paymos.io/invoice/{id}` representation.
    pub canonical_url: String,
}

fn validate_strict_ascii_url_chars(url: &str) -> Result<(), CheckoutError> {
    if url.is_empty() || url.len() > MAX_URL_LEN {
        return Err(CheckoutError::InvalidLength(
            "URL must be between 1 and 2048 bytes.",
        ));
    }
    for &b in url.as_bytes() {
        if b <= 0x20 || b >= 0x7f || matches!(b, b'\\' | b'<' | b'>' | b'"' | b'\'' | b'`') {
            return Err(CheckoutError::DisallowedCharacters(
                "URL contains whitespace, control characters, quotes, backslashes, or non-ASCII bytes.",
            ));
        }
    }
    if url.contains('%') {
        return Err(CheckoutError::DisallowedUrlComponent(
            "Percent-encoding (%) is not allowed in Paymos checkout or base URLs.",
        ));
    }
    if url.contains("..") {
        return Err(CheckoutError::DisallowedUrlComponent(
            "Path traversal sequences (..) are not allowed in URLs.",
        ));
    }
    if url.contains('?') {
        return Err(CheckoutError::DisallowedUrlComponent(
            "Query strings (?) are not allowed in Paymos checkout or base URLs.",
        ));
    }
    if url.contains('#') {
        return Err(CheckoutError::DisallowedUrlComponent(
            "URL fragments (#) are not allowed in Paymos checkout or base URLs.",
        ));
    }
    Ok(())
}

fn parse_authority_and_path(url: &str) -> Result<(&str, &str), CheckoutError> {
    validate_strict_ascii_url_chars(url)?;
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(CheckoutError::InvalidScheme);
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    if authority.is_empty() {
        return Err(CheckoutError::MalformedHost("URL host must not be empty."));
    }
    if authority.contains('@') {
        return Err(CheckoutError::DisallowedAuthority(
            "Userinfo and embedded credentials (@) are not allowed in URLs.",
        ));
    }
    if authority.contains(':') || authority.contains('[') || authority.contains(']') {
        return Err(CheckoutError::DisallowedAuthority(
            "Explicit ports (including :443) and IPv6 literals are not allowed in URLs.",
        ));
    }
    if authority.len() > 253
        || authority.starts_with('.')
        || authority.ends_with('.')
        || authority.contains("..")
    {
        return Err(CheckoutError::MalformedHost(
            "Hostname must not start or end with a dot or contain empty labels.",
        ));
    }
    if authority.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(CheckoutError::MalformedHost(
            "Hostname must be exact lowercase ASCII.",
        ));
    }

    let mut all_numeric = true;
    for label in authority.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(CheckoutError::MalformedHost("Malformed hostname label."));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(CheckoutError::MalformedHost(
                "Hostname labels must start and end with ASCII alphanumeric characters.",
            ));
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(CheckoutError::MalformedHost(
                "Hostname contains disallowed characters.",
            ));
        }
        if !bytes.iter().all(u8::is_ascii_digit) {
            all_numeric = false;
        }
    }
    if all_numeric {
        return Err(CheckoutError::MalformedHost(
            "IP literal hostnames are not allowed.",
        ));
    }

    Ok((authority, path))
}

/// Validates a Paymos invoice identifier (`1..=128` ASCII matching `^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`).
///
/// Rejects anchored credential prefixes (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`)
/// while permitting legitimate merchant/invoice IDs such as `inv_orders_live_1`,
/// `orders_live_1`, and `task_live_1`.
///
/// # Errors
///
/// Returns [`CheckoutError`] if `invoice_id` violates length, character, or anchored
/// secret-prefix rules.
pub fn validate_invoice_id(invoice_id: &str) -> Result<&str, CheckoutError> {
    let bytes = invoice_id.as_bytes();
    if bytes.len() < MIN_INVOICE_ID_LEN || bytes.len() > MAX_INVOICE_ID_LEN {
        return Err(CheckoutError::InvalidInvoiceId(
            "invoice_id must be 1 to 128 ASCII characters.",
        ));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(CheckoutError::InvalidInvoiceId(
            "invoice_id must start with an ASCII letter or digit.",
        ));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(CheckoutError::InvalidInvoiceId(
            "invoice_id must contain only ASCII letters, digits, underscores, or hyphens.",
        ));
    }
    if contains_anchored_secret_prefix(invoice_id) {
        return Err(CheckoutError::EmbeddedSecret);
    }
    Ok(invoice_id)
}

/// Builds a canonical Hosted Checkout URL (`https://checkout.paymos.io/invoice/{invoice_id}`).
///
/// # Errors
///
/// Returns [`CheckoutError`] if `invoice_id` is invalid.
pub fn build_checkout_url(invoice_id: &str) -> Result<String, CheckoutError> {
    let valid = validate_invoice_id(invoice_id)?;
    Ok(format!("{CHECKOUT_ORIGIN}/invoice/{valid}"))
}

/// Builds a canonical short Hosted Checkout URL (`https://pay.paymos.io/i/{invoice_id}`).
///
/// # Errors
///
/// Returns [`CheckoutError`] if `invoice_id` is invalid.
pub fn build_short_checkout_url(invoice_id: &str) -> Result<String, CheckoutError> {
    let valid = validate_invoice_id(invoice_id)?;
    Ok(format!("{SHORT_CHECKOUT_ORIGIN}/i/{valid}"))
}

/// Strictly validates a Paymos Hosted Checkout URL.
///
/// Accepts ONLY:
/// - `https://checkout.paymos.io/invoice/{id}`
/// - `https://pay.paymos.io/i/{id}`
///
/// # Errors
///
/// Returns [`CheckoutError`] for any non-canonical host, scheme, port, userinfo,
/// trailing dot, query string, fragment, percent-encoding, traversal, embedded
/// credential prefix, or invalid invoice identifier.
pub fn validate_checkout_url(url: &str) -> Result<ValidatedCheckoutUrl, CheckoutError> {
    let (authority, path) = parse_authority_and_path(url)?;

    let (host, origin, kind, raw_id) = match authority {
        CHECKOUT_HOST => {
            let id = path
                .strip_prefix("/invoice/")
                .ok_or(CheckoutError::InvalidPath(
                    "checkout.paymos.io URLs must match /invoice/{invoice_id}.",
                ))?;
            (
                CHECKOUT_HOST,
                CHECKOUT_ORIGIN,
                CheckoutUrlKind::Canonical,
                id,
            )
        }
        SHORT_CHECKOUT_HOST => {
            let id = path.strip_prefix("/i/").ok_or(CheckoutError::InvalidPath(
                "pay.paymos.io URLs must match /i/{invoice_id}.",
            ))?;
            (
                SHORT_CHECKOUT_HOST,
                SHORT_CHECKOUT_ORIGIN,
                CheckoutUrlKind::Short,
                id,
            )
        }
        _ => {
            return Err(CheckoutError::DisallowedHost(
                "Hosted Checkout host must be checkout.paymos.io or pay.paymos.io.",
            ));
        }
    };

    if raw_id.contains('/') {
        return Err(CheckoutError::InvalidPath(
            "Hosted Checkout URL must not contain extra path segments or trailing slashes.",
        ));
    }

    let invoice_id = validate_invoice_id(raw_id)?;
    let canonical_url = format!("{CHECKOUT_ORIGIN}/invoice/{invoice_id}");

    Ok(ValidatedCheckoutUrl {
        url: url.to_owned(),
        origin,
        host,
        path: path.to_owned(),
        invoice_id: invoice_id.to_owned(),
        kind,
        canonical_url,
    })
}

/// Convenience boolean predicate for [`validate_checkout_url`].
#[must_use]
pub fn is_valid_checkout_url(url: &str) -> bool {
    validate_checkout_url(url).is_ok()
}

/// Validates that a Paymos Merchant API base URL is strictly `https://api.paymos.io`
/// (Production and Sandbox share this single host).
///
/// # Errors
///
/// Returns [`CheckoutError`] if the URL is not `https://api.paymos.io` (or `https://api.paymos.io/`).
pub fn validate_api_base_url(url: &str) -> Result<&'static str, CheckoutError> {
    let (authority, path) = parse_authority_and_path(url)?;
    if authority != "api.paymos.io" {
        return Err(CheckoutError::DisallowedHost(
            "Paymos Merchant API host must be https://api.paymos.io (Production and Sandbox share this host).",
        ));
    }
    if !path.is_empty() && path != "/" {
        return Err(CheckoutError::InvalidPath(
            "Paymos API base URL must not include a path suffix.",
        ));
    }
    Ok(API_BASE_URL)
}
