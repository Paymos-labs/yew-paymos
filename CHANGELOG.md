# Changelog

All notable changes to `yew-paymos` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this crate adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- Browser-safe Yew 0.21+ components:
  - `<PaymosCheckoutButton />` with strict `checkout.paymos.io/invoice/{id}` and `pay.paymos.io/i/{id}` allowlist enforcement (`1..=128` chars, zero unvalidated `href` rendering).
  - `<PaymosAssetBadge />` separating the 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 dp) from gold-backed `XAUT` (6 dp).
  - `<PaymosSupportedNetworks />` covering all 13 mainnet deposit networks and the 11 withdrawal / Payment Channel networks (`NEAR` and `SUI` marked deposit-only).
  - `<PaymosInvoiceStatusBadge />` covering all 9 exact wire `InvoiceStatus` values with `is_terminal()` and monotonic `can_transition(from, to)`.
  - `<PaymosProblemAlert />` and `PaymosProblemDetails` for sanitized RFC 9457 error handling.
- `PaymosAmount` / `validate_amount_decimal` fixed-decimal validator covering all 45 ISO 4217 fiat currencies (`0`/`2`/`3` dp), 4 stablecoins (`2` dp), and gold-backed `XAUT` (`6` dp).
- `PaymosRedactor` strict `O(N)` fail-closed secret redactor and ECMA-48 ANSI/C1 scrubber with monotonic watermarks, Aho-Corasick explicit secret matching, and RFC 9110 `basic`/`bearer` challenge preservation.
- Opt-in `ssr-verify` feature with pure-Rust stdlib SHA-256 / HMAC-SHA256 canonical request signing and fail-closed `X-Webhook-Signature` verification passing 20/20 pinned `contract.json` conformance vectors.
