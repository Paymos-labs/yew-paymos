# yew-paymos

Browser-safe [Yew](https://yew.rs) 0.21+ WebAssembly components and client utilities for [Paymos](https://paymos.io), plus optional server-side HMAC-SHA256 API request signing and fail-closed `X-Webhook-Signature` verification behind the opt-in `ssr-verify` feature.

[Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger) and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up. Incoming processing fees are 1.0% standard per settled incoming transfer (configurable 0–100% payer pass-through; reduced down to 0.3% on request for high-volume merchants), with 0% Paymos withdrawal commission (disclosed subsidised network fee only).

## Browser / WebAssembly Security Architecture

Yew components run in untrusted user browsers (`wasm32-unknown-unknown`). **`yew-paymos` enforces a strict zero-secret client boundary by default:**

- **Default features (`default = []`):** compiles **ONLY** browser-safe components, Hosted Checkout URL allowlisting, asset/network/fiat catalogs, fixed-decimal amount validation, RFC 9457 `ProblemDetails` parsing/rendering, and the `O(N)` fail-closed secret redactor (`PaymosRedactor`). Zero Paymos API secrets (`pk_*`, `rk_*`, `sk_*`, `whsec_*`) or signing code are bundled into your WebAssembly binary.
- **Opt-in server feature (`features = ["ssr-verify"]`):** enables pure-Rust stdlib SHA-256 / HMAC-SHA256 request signing (`signing`) and fail-closed `X-Webhook-Signature` verification (`webhook`) for trusted Rust backends and Yew SSR servers. Zero C or OpenSSL dependencies.

## Features

- **`<PaymosCheckoutButton />`**: Accessible Hosted Checkout link (`target="_blank" rel="noopener noreferrer"`) that strictly enforces the Paymos Hosted Checkout URL allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`, `1..=128` chars). Rejects `javascript:`, `data:`, userinfo, explicit ports, query/fragment injection, traversal, and anchored credential prefixes (`pk_`/`rk_`/`sk_`/`rs_`/`whsec_`/`wgt_`), while permitting benign IDs like `inv_orders_live_1`, `orders_live_1`, and `task_live_1`. **Never renders an unvalidated `href`.**
- **`<PaymosAssetBadge />`**: Renders canonical asset badges distinguishing the **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimals) strictly separately from gold-backed **`XAUT`** (6 decimals).
- **`<PaymosSupportedNetworks />`**: Renders the **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and cleanly filters the **11 withdrawal and Payment Channel networks** (`NEAR` and `SUI` are marked deposit-only).
- **`<PaymosInvoiceStatusBadge />`**: Renders all **9 exact Paymos wire `InvoiceStatus` values** (`awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`, `paid`, `paid_over`, `underpaid`, `expired`, `cancelled`) with `is_terminal()` and monotonic `can_transition(from, to)`.
- **`<PaymosProblemAlert />` & `PaymosProblemDetails`**: Strict RFC 9457 `ProblemDetails` parser and alert component that sanitizes every displayed field against secret leaks and ANSI/control sequences.
- **`PaymosAmount` & `validate_amount_decimal`**: Fixed-decimal monetary string validator (never `f64`) covering all **45 ISO 4217 fiat currencies** (`0` dp: `JPY`, `KRW`, `VND`, `CLP`; `3` dp: `BHD`, `KWD`; `2` dp: remaining 39), 4 stablecoins (`2` dp), and gold-backed `XAUT` (`6` dp).
- **`PaymosRedactor`**: Strictly linear-time `O(N)` fail-closed redactor and ECMA-48 ANSI/control scrubber with monotonic watermarks, 7-bit/8-bit C1 coverage, Aho-Corasick explicit secret matching, and zero false positives on benign identifiers or `WWW-Authenticate` challenges.
- **Optional `ssr-verify`**: Pure-Rust canonical Paymos Merchant API v1 request signing (`https://api.paymos.io`, `Authorization: HMAC-SHA256 {api_key}:{base64}`, `X-Request-Timestamp`) and fail-closed constant-time `X-Webhook-Signature` verification passing **20/20** Paymos SDK conformance vectors.

## Installation

### Browser / WebAssembly Frontend (Default, Zero Secrets)

```toml
[dependencies]
yew = { version = "0.21", features = ["csr"] }
yew-paymos = { version = "1.0.0", features = ["csr"] }
```

### Rust Backend / Yew SSR Server (Opt-in Signing & Webhook Verification)

```toml
[dependencies]
yew = { version = "0.21", features = ["ssr"] }
yew-paymos = { version = "1.0.0", features = ["ssr", "ssr-verify"] }
```

## Quick Start (Browser / WASM Yew App)

Your backend creates a Paymos invoice on `https://api.paymos.io` and returns only the `payment_url`, `status`, and fixed-decimal `amount`/`currency` to your Yew frontend:

```rust
use yew::prelude::*;
use yew_paymos::{
    InvoiceStatus, NetworkScope, PaymosAssetBadge, PaymosCheckoutButton,
    PaymosInvoiceStatusBadge, PaymosSupportedNetworks,
};

#[function_component(CheckoutPanel)]
pub fn checkout_panel() -> Html {
    html! {
        <section class="checkout-panel">
            <PaymosInvoiceStatusBadge
                status={InvoiceStatus::AwaitingPayment}
                show_terminal_indicator={true}
            />

            <PaymosCheckoutButton
                checkout_url="https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX"
                amount="47.00"
                currency="USD"
                label="Pay with Paymos"
            />

            <div class="accepted-assets">
                <PaymosAssetBadge asset="USDT" show_decimals={true} />
                <PaymosAssetBadge asset="USDC" show_decimals={true} />
                <PaymosAssetBadge asset="USD1" show_decimals={true} />
                <PaymosAssetBadge asset="DAI" show_decimals={true} />
                <PaymosAssetBadge asset="XAUT" show_decimals={true} />
            </div>

            <PaymosSupportedNetworks scope={NetworkScope::Deposit} />
        </section>
    }
}
```

## Server-Side Request Signing & Webhook Verification (`ssr-verify`)

Keep `pk_*`, `rk_*`, `sk_*`, and `whsec_*` strictly on your server. Production and Sandbox share the single API host `https://api.paymos.io` (selected solely by key prefix):

```rust
#[cfg(feature = "ssr-verify")]
fn server_example() -> Result<(), Box<dyn std::error::Error>> {
    use yew_paymos::signing::{sign_request, ApiCredentials};
    use yew_paymos::webhook::WebhookVerifier;

    let creds = ApiCredentials::new("pk_test_key", "sk_test_secret")?;
    let body = br#"{"amount":"47.00","currency":"USD","project_id":"prj_1"}"#;
    let signed = sign_request(&creds, "POST", "/v1/invoices", "", body, 1_700_000_000)?;
    let _headers = signed.auth_headers(); // Authorization + X-Request-Timestamp

    let verifier = WebhookVerifier::new("whsec_primary_secret")?
        .with_previous_secret("whsec_rotated_secret")?
        .with_tolerance_seconds(300)?;

    let incoming_headers = [
        ("Content-Encoding", "identity"),
        ("X-Webhook-Signature", "t=1700000000,v1=..."),
    ];
    let _ = verifier.parse_event_from_headers_at(incoming_headers, body, 1_700_000_000, true);
    Ok(())
}
```

## Documentation & Resources

- [Paymos API Overview](https://paymos.io/docs/overview)
- [Server SDKs & Request Signing](https://paymos.io/docs/server-sdks)
- [Webhooks & Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Assets, Networks & Fiat Currencies](https://paymos.io/docs/supported-currencies)
- [Error Codes (RFC 9457 ProblemDetails)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
