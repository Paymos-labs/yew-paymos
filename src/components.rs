//! Browser-safe Yew 0.21+ components for Paymos Hosted Checkout, supported crypto assets,
//! mainnet networks, invoice lifecycle statuses, and RFC 9457 `ProblemDetails` alerts.
//!
//! # Security Architecture
//!
//! Every component in this module runs safely inside WebAssembly (`wasm32-unknown-unknown`)
//! and Yew SSR with **ZERO** Paymos API credentials (`pk_*`, `rk_*`, `sk_*`, `whsec_*`):
//! - [`PaymosCheckoutButton`] strictly enforces the Paymos Hosted Checkout URL allowlist
//!   (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`) and
//!   **NEVER** renders an unvalidated `href` attribute.
//! - [`PaymosAssetBadge`] distinguishes the 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`,
//!   2 decimals) strictly separately from gold-backed `XAUT` (6 decimals).
//! - [`PaymosSupportedNetworks`] renders the 13 mainnet deposit networks and clearly
//!   identifies the 11 withdrawal/Payment Channel networks (`NEAR` and `SUI` deposit-only).
//! - [`PaymosInvoiceStatusBadge`] renders all 9 exact wire [`InvoiceStatus`] values.
//! - [`PaymosProblemAlert`] renders sanitized RFC 9457 [`PaymosProblemDetails`] without
//!   leaking secrets or raw control characters.

use yew::prelude::*;

use crate::catalog::{crypto_asset, validate_amount_decimal, AssetKind, InvoiceStatus, NETWORKS};
use crate::checkout::{validate_checkout_url, CheckoutError};
use crate::problem::PaymosProblemDetails;
use crate::redactor::{contains_anchored_secret_prefix, sanitize_for_display, REDACTED};

/// Sanitizes caller-provided CSS classes so embedded secrets and ANSI/control sequences never
/// leak into SSR HTML or browser DOM attributes.
fn sanitize_classes(classes: &Classes) -> Classes {
    let joined = classes.to_string();
    if joined.is_empty() {
        return Classes::new();
    }
    let clean = sanitize_for_display(&joined, &[]);
    let mut out = Classes::new();
    for token in clean.split_ascii_whitespace() {
        if token.is_empty() || token.contains(REDACTED) || contains_anchored_secret_prefix(token) {
            continue;
        }
        out.push(token.to_owned());
    }
    out
}

/// Sanitizes an optional DOM `id` attribute so embedded secrets, ANSI/control sequences, or
/// whitespace never leak into SSR HTML or browser DOM attributes.
fn sanitize_dom_id(id: Option<&str>) -> Option<String> {
    let raw = id?;
    let clean = sanitize_for_display(raw, &[]);
    let trimmed = clean.trim();
    if trimmed.is_empty()
        || trimmed.contains(REDACTED)
        || contains_anchored_secret_prefix(trimmed)
        || trimmed.chars().any(char::is_whitespace)
    {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Properties for [`PaymosCheckoutButton`].
#[derive(Properties, PartialEq, Clone, Debug)]
pub struct PaymosCheckoutButtonProps {
    /// Paymos Hosted Checkout URL returned by your backend (`https://checkout.paymos.io/invoice/{id}`
    /// or `https://pay.paymos.io/i/{id}`).
    pub checkout_url: AttrValue,
    /// Visible button label (sanitized before display). Defaults to `"Pay with Paymos"`.
    #[prop_or(AttrValue::from("Pay with Paymos"))]
    pub label: AttrValue,
    /// Fallback label rendered on the disabled `<button>` when `checkout_url` (or optional
    /// amount/currency) fails strict validation.
    #[prop_or(AttrValue::from("Checkout link unavailable"))]
    pub invalid_label: AttrValue,
    /// Explicitly disables the checkout action even when `checkout_url` is valid.
    #[prop_or_default]
    pub disabled: bool,
    /// Optional fixed-decimal amount string (MUST be paired with `currency` and pass
    /// [`validate_amount_decimal`]; never `f64`).
    #[prop_or_default]
    pub amount: Option<AttrValue>,
    /// Optional canonical uppercase Paymos currency code (45 ISO 4217 fiats + 4 stablecoins + `XAUT`).
    #[prop_or_default]
    pub currency: Option<AttrValue>,
    /// Optional CSS classes appended to `paymos-checkout-button`.
    #[prop_or_default]
    pub class: Classes,
    /// Optional DOM `id` attribute.
    #[prop_or_default]
    pub id: Option<AttrValue>,
    /// Optional accessible `aria-label` (sanitized before display).
    #[prop_or_default]
    pub aria_label: Option<AttrValue>,
    /// Optional callback notified via [`use_effect_with`] whenever `checkout_url` fails strict
    /// validation (executes on mount and prop changes in browser CSR/hydration; no-op in SSR).
    #[prop_or_default]
    pub on_invalid: Option<Callback<CheckoutError>>,
}

/// Safe, accessible Paymos Hosted Checkout link component.
///
/// Renders `<a href={validated_url} target="_blank" rel="noopener noreferrer">` **ONLY** when
/// `checkout_url` passes [`validate_checkout_url`], optional `amount`/`currency` pass
/// [`validate_amount_decimal`], and `disabled` is `false`.
///
/// When validation fails or the button is disabled, renders a disabled `<button type="button">`
/// and **NEVER** emits an unvalidated `href`.
#[function_component(PaymosCheckoutButton)]
pub fn paymos_checkout_button(props: &PaymosCheckoutButtonProps) -> Html {
    let clean_label = sanitize_for_display(&props.label, &[]);
    let display_label = if clean_label.is_empty() {
        "Pay with Paymos".to_owned()
    } else {
        clean_label
    };
    let clean_invalid_label = sanitize_for_display(&props.invalid_label, &[]);
    let display_invalid = if clean_invalid_label.is_empty() {
        "Checkout link unavailable".to_owned()
    } else {
        clean_invalid_label
    };
    let clean_aria = props.aria_label.as_deref().and_then(|s| {
        let sanitized = sanitize_for_display(s, &[]);
        if sanitized.is_empty() {
            None
        } else {
            Some(sanitized)
        }
    });
    let clean_class = sanitize_classes(&props.class);
    let clean_id = sanitize_dom_id(props.id.as_deref());

    let validated_amount = match (&props.amount, &props.currency) {
        (Some(amt), Some(cur)) => match validate_amount_decimal(amt, cur) {
            Ok(valid) => Ok(Some(valid)),
            Err(err) => Err(err.code()),
        },
        (None, None) => Ok(None),
        _ => Err("incomplete_amount_currency"),
    };

    let url_result = validate_checkout_url(&props.checkout_url);
    let invalid_url_err = url_result.as_ref().err().cloned();

    use_effect_with(
        (invalid_url_err, props.on_invalid.clone()),
        |(err, on_invalid)| {
            if let (Some(url_err), Some(cb)) = (err, on_invalid) {
                cb.emit(url_err.clone());
            }
        },
    );

    match (url_result, validated_amount) {
        (Ok(validated), Ok(opt_amount)) if !props.disabled => {
            let amount_attr = opt_amount.as_ref().map(|a| a.amount().to_owned());
            let currency_attr = opt_amount.as_ref().map(|a| a.currency().to_owned());
            html! {
                <a
                    id={clean_id}
                    class={classes!("paymos-checkout-button", clean_class)}
                    href={validated.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    aria-label={clean_aria}
                    data-paymos-invoice-id={validated.invoice_id}
                    data-paymos-host={validated.host}
                    data-paymos-checkout-kind={validated.kind.as_str()}
                    data-paymos-amount={amount_attr}
                    data-paymos-currency={currency_attr}
                >
                    <span class="paymos-checkout-button__label">{ display_label }</span>
                    if let Some(amt) = opt_amount {
                        <span class="paymos-checkout-button__amount">{ format!(" ({amt})") }</span>
                    }
                </a>
            }
        }
        (Ok(_), Ok(opt_amount)) => {
            let amount_attr = opt_amount.as_ref().map(|a| a.amount().to_owned());
            let currency_attr = opt_amount.as_ref().map(|a| a.currency().to_owned());
            html! {
                <button
                    type="button"
                    id={clean_id}
                    class={classes!(
                        "paymos-checkout-button",
                        "paymos-checkout-button--disabled",
                        clean_class
                    )}
                    disabled={true}
                    aria-disabled="true"
                    aria-label={clean_aria}
                    data-paymos-amount={amount_attr}
                    data-paymos-currency={currency_attr}
                >
                    <span class="paymos-checkout-button__label">{ display_label }</span>
                    if let Some(amt) = opt_amount {
                        <span class="paymos-checkout-button__amount">{ format!(" ({amt})") }</span>
                    }
                </button>
            }
        }
        (Err(url_err), _) => {
            let err_code = url_err.code();
            html! {
                <button
                    type="button"
                    id={clean_id}
                    class={classes!(
                        "paymos-checkout-button",
                        "paymos-checkout-button--invalid",
                        clean_class
                    )}
                    disabled={true}
                    aria-disabled="true"
                    aria-label={clean_aria}
                    data-paymos-error-code={err_code}
                >
                    { display_invalid }
                </button>
            }
        }
        (Ok(_), Err(amount_err_code)) => {
            html! {
                <button
                    type="button"
                    id={clean_id}
                    class={classes!(
                        "paymos-checkout-button",
                        "paymos-checkout-button--invalid",
                        clean_class
                    )}
                    disabled={true}
                    aria-disabled="true"
                    aria-label={clean_aria}
                    data-paymos-error-code={amount_err_code}
                >
                    { display_invalid }
                </button>
            }
        }
    }
}

/// Properties for [`PaymosAssetBadge`].
#[derive(Properties, PartialEq, Clone, Debug)]
pub struct PaymosAssetBadgeProps {
    /// Canonical Paymos crypto settlement asset code (`USDT`, `USDC`, `USD1`, `DAI`, or `XAUT`).
    pub asset: AttrValue,
    /// When `true`, displays the asset's canonical invoice decimal scale (`2 dp` for stablecoins,
    /// `6 dp` for gold-backed `XAUT`).
    #[prop_or_default]
    pub show_decimals: bool,
    /// Optional CSS classes appended to `paymos-asset-badge`.
    #[prop_or_default]
    pub class: Classes,
}

/// Renders a canonical Paymos crypto asset badge strictly separating the 4 stablecoins
/// (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimals) from gold-backed `XAUT` (6 decimals).
#[function_component(PaymosAssetBadge)]
pub fn paymos_asset_badge(props: &PaymosAssetBadgeProps) -> Html {
    let clean_class = sanitize_classes(&props.class);
    if let Some(info) = crypto_asset(&props.asset) {
        let kind_class = match info.kind {
            AssetKind::Stablecoin => "paymos-asset-badge--stablecoin",
            AssetKind::GoldBacked => "paymos-asset-badge--gold-backed",
        };
        html! {
            <span
                class={classes!("paymos-asset-badge", kind_class, clean_class)}
                data-paymos-asset={info.code}
                data-paymos-asset-kind={info.kind.as_str()}
                data-paymos-decimals={info.invoice_decimals.to_string()}
            >
                <span class="paymos-asset-badge__code">{ info.code }</span>
                <span class="paymos-asset-badge__kind">{ info.kind.label() }</span>
                if props.show_decimals {
                    <span class="paymos-asset-badge__decimals">
                        { format!("{} dp", info.invoice_decimals) }
                    </span>
                }
            </span>
        }
    } else {
        html! {
            <span
                class={classes!("paymos-asset-badge", "paymos-asset-badge--unsupported", clean_class)}
                data-paymos-asset-kind="unsupported"
            >
                { "Unsupported asset" }
            </span>
        }
    }
}

/// Capability filter for [`PaymosSupportedNetworks`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum NetworkScope {
    /// All 13 mainnet networks supported for invoice deposits (`NEAR` and `SUI` marked deposit-only).
    #[default]
    Deposit,
    /// The 11 mainnet networks supported for merchant withdrawals (`NEAR` and `SUI` excluded).
    Withdrawal,
    /// The 11 mainnet networks supported for Payment Channels (`NEAR` and `SUI` excluded).
    PaymentChannel,
}

impl NetworkScope {
    /// Returns the snake-case scope identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deposit => "deposit",
            Self::Withdrawal => "withdrawal",
            Self::PaymentChannel => "payment_channel",
        }
    }
}

/// Properties for [`PaymosSupportedNetworks`].
#[derive(Properties, PartialEq, Clone, Debug)]
pub struct PaymosSupportedNetworksProps {
    /// Which canonical network set to render (`Deposit` = 13, `Withdrawal` = 11, `PaymentChannel` = 11).
    #[prop_or_default]
    pub scope: NetworkScope,
    /// Optional Paymos crypto asset code filter (e.g. `"USDT"`, `"USDC"`, `"XAUT"`).
    #[prop_or_default]
    pub asset_filter: Option<AttrValue>,
    /// Whether to display a `"Deposit only"` badge next to deposit-only networks (`NEAR`, `SUI`).
    #[prop_or(true)]
    pub show_deposit_only_badge: bool,
    /// Optional CSS classes appended to `paymos-supported-networks`.
    #[prop_or_default]
    pub class: Classes,
}

/// Renders an accessible list of canonical Paymos mainnet networks, accurately distinguishing
/// the 13 mainnet deposit networks from the 11 withdrawal / Payment Channel networks
/// (`NEAR` and `SUI` are deposit-only).
#[function_component(PaymosSupportedNetworks)]
pub fn paymos_supported_networks(props: &PaymosSupportedNetworksProps) -> Html {
    let clean_class = sanitize_classes(&props.class);
    let filter_asset = props.asset_filter.as_deref();
    let matching: Vec<_> = NETWORKS
        .iter()
        .copied()
        .filter(|net| match props.scope {
            NetworkScope::Deposit => net.supports_deposit,
            NetworkScope::Withdrawal => net.supports_withdrawal,
            NetworkScope::PaymentChannel => net.supports_payment_channel,
        })
        .filter(|net| match filter_asset {
            Some(code) => net.supports_asset(code),
            None => true,
        })
        .collect();

    html! {
        <ul
            class={classes!("paymos-supported-networks", clean_class)}
            data-paymos-network-scope={props.scope.as_str()}
            data-paymos-network-count={matching.len().to_string()}
        >
            { for matching.into_iter().map(|net| {
                let deposit_only = net.is_deposit_only();
                html! {
                    <li
                        key={net.code}
                        class={classes!(
                            "paymos-supported-networks__item",
                            deposit_only.then_some("paymos-supported-networks__item--deposit-only")
                        )}
                        data-paymos-network={net.code}
                        data-paymos-address-group={net.address_group.as_str()}
                        data-paymos-withdrawal-supported={net.supports_withdrawal.to_string()}
                        data-paymos-payment-channel-supported={net.supports_payment_channel.to_string()}
                    >
                        <span class="paymos-supported-networks__code">{ net.code }</span>
                        <span class="paymos-supported-networks__name">{ net.name }</span>
                        if deposit_only && props.show_deposit_only_badge {
                            <span class="paymos-supported-networks__badge paymos-supported-networks__badge--deposit-only">
                                { "Deposit only" }
                            </span>
                        }
                    </li>
                }
            }) }
        </ul>
    }
}

/// Properties for [`PaymosInvoiceStatusBadge`].
#[derive(Properties, PartialEq, Clone, Debug)]
pub struct PaymosInvoiceStatusBadgeProps {
    /// Exact Paymos wire [`InvoiceStatus`].
    pub status: InvoiceStatus,
    /// When `true`, appends a `"Final"` marker on terminal invoice statuses.
    #[prop_or_default]
    pub show_terminal_indicator: bool,
    /// Optional CSS classes appended to `paymos-invoice-status`.
    #[prop_or_default]
    pub class: Classes,
}

/// Renders an accessible status badge for all 9 exact Paymos wire [`InvoiceStatus`] values.
#[function_component(PaymosInvoiceStatusBadge)]
pub fn paymos_invoice_status_badge(props: &PaymosInvoiceStatusBadgeProps) -> Html {
    let clean_class = sanitize_classes(&props.class);
    let status = props.status;
    let status_class = format!("paymos-invoice-status--{}", status.as_str());
    let category_class = format!(
        "paymos-invoice-status--category-{}",
        status.category().as_str()
    );
    html! {
        <span
            role="status"
            class={classes!("paymos-invoice-status", status_class, category_class, clean_class)}
            data-paymos-status={status.as_str()}
            data-paymos-terminal={status.is_terminal().to_string()}
            data-paymos-category={status.category().as_str()}
        >
            <span class="paymos-invoice-status__label">{ status.label() }</span>
            if props.show_terminal_indicator && status.is_terminal() {
                <span class="paymos-invoice-status__terminal">{ "Final" }</span>
            }
        </span>
    }
}

/// Properties for [`PaymosProblemAlert`].
#[derive(Properties, PartialEq, Clone, Debug)]
pub struct PaymosProblemAlertProps {
    /// RFC 9457 [`PaymosProblemDetails`] payload to display safely.
    pub problem: PaymosProblemDetails,
    /// Optional CSS classes appended to `paymos-problem-alert`.
    #[prop_or_default]
    pub class: Classes,
}

/// Renders an accessible RFC 9457 `ProblemDetails` alert with automatic secret redaction
/// and ANSI/control stripping across every displayed field.
#[function_component(PaymosProblemAlert)]
pub fn paymos_problem_alert(props: &PaymosProblemAlertProps) -> Html {
    let clean = props.problem.sanitized(&[]);
    let clean_class = sanitize_classes(&props.class);
    let code_attr = clean
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let trace_attr = clean
        .trace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let field_display = clean
        .field
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let rendered_errors: Vec<(Option<String>, String)> = clean
        .errors
        .iter()
        .filter_map(|item| {
            let field_part = item
                .field
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let msg_part = item
                .message
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let err_code = item
                .code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if field_part.is_none() && msg_part.is_none() && err_code.is_none() {
                return None;
            }
            let message = msg_part.unwrap_or("Validation error.");
            let line = match field_part {
                Some(field) => format!("{field}: {message}"),
                None => message.to_owned(),
            };
            Some((err_code, line))
        })
        .collect();

    html! {
        <div
            role="alert"
            class={classes!("paymos-problem-alert", clean_class)}
            data-paymos-status={clean.status.to_string()}
            data-paymos-code={code_attr}
            data-paymos-trace-id={trace_attr}
        >
            <div class="paymos-problem-alert__title">{ clean.title }</div>
            if !clean.detail.is_empty() {
                <p class="paymos-problem-alert__detail">{ clean.detail }</p>
            }
            if let Some(field) = field_display {
                <div class="paymos-problem-alert__field">{ format!("Field: {field}") }</div>
            }
            if !rendered_errors.is_empty() {
                <ul class="paymos-problem-alert__errors">
                    { for rendered_errors.into_iter().enumerate().map(|(idx, (err_code, line))| {
                        html! {
                            <li key={idx} class="paymos-problem-alert__error-item" data-paymos-error-code={err_code}>
                                { line }
                            </li>
                        }
                    }) }
                </ul>
            }
        </div>
    }
}
