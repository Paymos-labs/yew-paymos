//! Browser-safe Yew 0.21+ WebAssembly components and client utilities for
//! [Paymos](https://paymos.io), plus optional server-side HMAC-SHA256 signing and
//! fail-closed `X-Webhook-Signature` verification behind the opt-in `ssr-verify` feature.
//!
//! # Browser / WebAssembly Security Boundary
//!
//! By default (`default = []`), `yew-paymos` compiles **ZERO** Paymos API secret signing or
//! webhook verification code into client WebAssembly bundles:
//! - Browser/WASM applications receive validated Hosted Checkout URLs
//!   (`https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}`) from
//!   their own backend and render [`PaymosCheckoutButton`], [`PaymosAssetBadge`],
//!   [`PaymosSupportedNetworks`], [`PaymosInvoiceStatusBadge`], and [`PaymosProblemAlert`].
//! - Server-side Rust backends or Yew SSR servers opt into `features = ["ssr-verify"]` to
//!   access [`signing`] and [`webhook`] (pure Rust stdlib SHA-256 / HMAC-SHA256 with zero
//!   C/OpenSSL dependencies).
//!
//! Paymos is a custodial crypto payment processor with unified double-entry merchant
//! balances per asset (kept separately in the Paymos ledger), supporting 4 stablecoins
//! (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimals) and gold-backed `XAUT` (6 decimals) across
//! 13 mainnet deposit networks (11 withdrawal and Payment Channel networks; `NEAR` and `SUI`
//! are deposit-only) with 45 ISO 4217 fiat invoicing currencies.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod catalog;
pub mod checkout;
pub mod components;
pub mod problem;
pub mod redactor;

#[cfg(feature = "ssr-verify")]
pub mod crypto;
#[cfg(feature = "ssr-verify")]
pub mod signing;
#[cfg(feature = "ssr-verify")]
pub mod webhook;

pub use catalog::{
    can_transition, validate_amount_decimal, AddressGroup, AmountError, AssetKind, CryptoAsset,
    FiatCurrency, InvoiceStatus, InvoiceStatusCategory, NetworkInfo, PaymosAmount,
    WebhookEventType, API_BASE_URL, CRYPTO_ASSETS, DEPOSIT_NETWORKS, DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES, GOLD_BACKED_ASSETS, NETWORKS, PAYMENT_CHANNEL_NETWORKS, STABLECOINS,
    WITHDRAWAL_NETWORKS,
};
pub use checkout::{
    build_checkout_url, build_short_checkout_url, is_valid_checkout_url, validate_api_base_url,
    validate_checkout_url, validate_invoice_id, CheckoutError, CheckoutUrlKind,
    ValidatedCheckoutUrl,
};
pub use components::{
    NetworkScope, PaymosAssetBadge, PaymosAssetBadgeProps, PaymosCheckoutButton,
    PaymosCheckoutButtonProps, PaymosInvoiceStatusBadge, PaymosInvoiceStatusBadgeProps,
    PaymosProblemAlert, PaymosProblemAlertProps, PaymosSupportedNetworks,
    PaymosSupportedNetworksProps,
};
pub use problem::{
    problem_response_headers, PaymosProblemDetails, PaymosProblemFieldError, PROBLEM_CONTENT_TYPE,
};
pub use redactor::{
    contains_anchored_secret_prefix, contains_control_char, mask_key, redact_and_truncate,
    redact_secrets, sanitize_for_display, scrub_control_chars, PaymosRedactor, REDACTED,
};

#[cfg(feature = "ssr-verify")]
pub use signing::{
    assert_key_scope_for_path, build_canonical_query, canonicalize_query, parse_server_time,
    sign_request, unsigned_time_request_headers, validate_api_key, validate_api_secret,
    validate_signer_base_url, ApiCredentials, ApiKeyInfo, KeyEnvironment, KeyRole, SignedRequest,
    SigningError,
};
#[cfg(feature = "ssr-verify")]
pub use webhook::{
    build_webhook_signature_header, decode_verified_webhook_event,
    extract_webhook_signature_header, parse_signature_header, sign_webhook_payload,
    verify_webhook_signature, ParsedSignatureHeader, PaymosWebhookEvent, VerifiedSignature,
    WebhookError, WebhookVerifier,
};
