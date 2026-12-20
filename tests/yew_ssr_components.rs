use yew::prelude::*;
use yew::{LocalServerRenderer, ServerRenderer};

use yew_paymos::{
    InvoiceStatus, NetworkScope, PaymosAssetBadge, PaymosAssetBadgeProps, PaymosCheckoutButton,
    PaymosCheckoutButtonProps, PaymosInvoiceStatusBadge, PaymosInvoiceStatusBadgeProps,
    PaymosProblemAlert, PaymosProblemAlertProps, PaymosProblemDetails, PaymosProblemFieldError,
    PaymosSupportedNetworks, PaymosSupportedNetworksProps, DEPOSIT_NETWORKS, REDACTED,
};

async fn render_local<C>(props: C::Properties) -> String
where
    C: BaseComponent,
{
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move { LocalServerRenderer::<C>::with_props(props).render().await })
        .await
}

#[tokio::test]
async fn checkout_button_renders_validated_anchor_via_local_and_send_ssr() {
    let make_props = || PaymosCheckoutButtonProps {
        checkout_url: AttrValue::from(
            "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
        ),
        label: AttrValue::from("Pay invoice"),
        invalid_label: AttrValue::from("Checkout link unavailable"),
        disabled: false,
        amount: Some(AttrValue::from("47.00")),
        currency: Some(AttrValue::from("USD")),
        class: classes!("btn-primary"),
        id: Some(AttrValue::from("paymos-btn")),
        aria_label: Some(AttrValue::from("Open Paymos Hosted Checkout")),
        on_invalid: None,
    };

    let html_local = render_local::<PaymosCheckoutButton>(make_props()).await;
    let html_send = ServerRenderer::<PaymosCheckoutButton>::with_props(make_props)
        .render()
        .await;

    for html in [&html_local, &html_send] {
        assert!(html.contains("<a "), "expected <a> element, got: {html}");
        assert!(
            html.contains("href=\"https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX\""),
            "missing validated href: {html}"
        );
        assert!(html.contains("target=\"_blank\""));
        assert!(html.contains("rel=\"noopener noreferrer\""));
        assert!(html.contains("data-paymos-invoice-id=\"inv_74BPZFhr9qy9Uz2fbRkdJX\""));
        assert!(html.contains("data-paymos-host=\"checkout.paymos.io\""));
        assert!(html.contains("data-paymos-checkout-kind=\"canonical\""));
        assert!(html.contains("data-paymos-amount=\"47.00\""));
        assert!(html.contains("data-paymos-currency=\"USD\""));
        assert!(html.contains("Pay invoice"));
        assert!(html.contains("(47.00 USD)"));
    }
}

#[tokio::test]
async fn checkout_button_accepts_short_url_and_benign_live_like_ids() {
    let valid_urls = [
        ("https://pay.paymos.io/i/inv_prod_1", "inv_prod_1", "short"),
        (
            "https://checkout.paymos.io/invoice/inv_orders_live_1",
            "inv_orders_live_1",
            "canonical",
        ),
        (
            "https://pay.paymos.io/i/orders_live_1",
            "orders_live_1",
            "short",
        ),
        (
            "https://checkout.paymos.io/invoice/task_live_1",
            "task_live_1",
            "canonical",
        ),
    ];

    for (url, expected_id, expected_kind) in valid_urls {
        let props = PaymosCheckoutButtonProps {
            checkout_url: AttrValue::from(url),
            label: AttrValue::from("Pay with Paymos"),
            invalid_label: AttrValue::from("Checkout link unavailable"),
            disabled: false,
            amount: None,
            currency: None,
            class: Classes::new(),
            id: None,
            aria_label: None,
            on_invalid: None,
        };
        let html = render_local::<PaymosCheckoutButton>(props).await;
        assert!(html.contains("<a "), "expected <a> for {url}: {html}");
        assert!(html.contains(&format!("href=\"{url}\"")));
        assert!(html.contains(&format!("data-paymos-invoice-id=\"{expected_id}\"")));
        assert!(html.contains(&format!("data-paymos-checkout-kind=\"{expected_kind}\"")));
    }
}

#[tokio::test]
async fn checkout_button_never_renders_unvalidated_href() {
    let invalid_urls = [
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "http://checkout.paymos.io/invoice/inv_1",
        "HTTPS://checkout.paymos.io/invoice/inv_1",
        "https://user:pass@checkout.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io:443/invoice/inv_1",
        "https://checkout.paymos.io./invoice/inv_1",
        "https://checkout.paymos.io/invoice/inv_1?redirect=https://evil.example",
        "https://checkout.paymos.io/invoice/inv_1#section",
        "https://checkout.paymos.io/invoice/inv_1%2f..",
        "https://checkout.paymos.io/i/inv_1",
        "https://pay.paymos.io/invoice/inv_1",
        "https://evil.example.com/invoice/inv_1",
        "https://checkout.paymos.io/invoice/pk_test_1234",
        "https://checkout.paymos.io/invoice/rk_live_1234",
        "https://checkout.paymos.io/invoice/sk_test_1234",
        "https://checkout.paymos.io/invoice/rs_test_1234",
        "https://checkout.paymos.io/invoice/whsec_1234",
        "https://checkout.paymos.io/invoice/wgt_1234",
        "https://checkout.paymos.io/invoice/foo_pk_test_1",
        "",
    ];

    for bad_url in invalid_urls {
        let props = PaymosCheckoutButtonProps {
            checkout_url: AttrValue::from(bad_url),
            label: AttrValue::from("Pay now"),
            invalid_label: AttrValue::from("Invalid checkout link"),
            disabled: false,
            amount: None,
            currency: None,
            class: Classes::new(),
            id: None,
            aria_label: None,
            on_invalid: None,
        };
        let html = render_local::<PaymosCheckoutButton>(props).await;
        assert!(
            !html.contains("href="),
            "SECURITY VIOLATION: rendered href for {bad_url}: {html}"
        );
        assert!(
            !html.contains("<a "),
            "SECURITY VIOLATION: rendered <a> for {bad_url}: {html}"
        );
        assert!(
            html.contains("<button "),
            "expected fallback <button>: {html}"
        );
        assert!(html.contains("disabled"));
        assert!(html.contains("data-paymos-error-code="));
        assert!(html.contains("Invalid checkout link"));
    }

    // Invalid fixed-decimal amount/currency also fails closed without rendering href.
    let bad_amount_props = PaymosCheckoutButtonProps {
        checkout_url: AttrValue::from("https://checkout.paymos.io/invoice/inv_valid_1"),
        label: AttrValue::from("Pay"),
        invalid_label: AttrValue::from("Unavailable"),
        disabled: false,
        amount: Some(AttrValue::from("100.5")),
        currency: Some(AttrValue::from("JPY")),
        class: Classes::new(),
        id: None,
        aria_label: None,
        on_invalid: None,
    };
    let html = render_local::<PaymosCheckoutButton>(bad_amount_props).await;
    assert!(!html.contains("href="));
    assert!(html.contains("data-paymos-error-code=\"amount_precision_exceeded\""));

    // Disabled valid checkout button renders <button disabled> with no href.
    let disabled_props = PaymosCheckoutButtonProps {
        checkout_url: AttrValue::from("https://checkout.paymos.io/invoice/inv_valid_1"),
        label: AttrValue::from("Pay"),
        invalid_label: AttrValue::from("Unavailable"),
        disabled: true,
        amount: None,
        currency: None,
        class: Classes::new(),
        id: None,
        aria_label: None,
        on_invalid: None,
    };
    let html_disabled = render_local::<PaymosCheckoutButton>(disabled_props).await;
    assert!(!html_disabled.contains("href="));
    assert!(html_disabled.contains("paymos-checkout-button--disabled"));

    // Label containing an accidental secret and ANSI CSI sequence is sanitized in DOM.
    let leaky_label_props = PaymosCheckoutButtonProps {
        checkout_url: AttrValue::from("https://checkout.paymos.io/invoice/inv_valid_1"),
        label: AttrValue::from("Pay \x1b[31msk_test_SECRET99\x1b[0m"),
        invalid_label: AttrValue::from("Unavailable"),
        disabled: false,
        amount: None,
        currency: None,
        class: Classes::new(),
        id: None,
        aria_label: None,
        on_invalid: None,
    };
    let html_clean = render_local::<PaymosCheckoutButton>(leaky_label_props).await;
    assert!(!html_clean.contains("SECRET99"));
    assert!(!html_clean.contains('\x1b'));
    assert!(html_clean.contains(REDACTED));
}

#[tokio::test]
async fn asset_badge_strictly_separates_stablecoins_and_gold_backed_xaut() {
    for stablecoin in ["USDT", "USDC", "USD1", "DAI"] {
        let html = render_local::<PaymosAssetBadge>(PaymosAssetBadgeProps {
            asset: AttrValue::from(stablecoin),
            show_decimals: true,
            class: Classes::new(),
        })
        .await;
        assert!(html.contains(&format!("data-paymos-asset=\"{stablecoin}\"")));
        assert!(html.contains("data-paymos-asset-kind=\"stablecoin\""));
        assert!(html.contains("data-paymos-decimals=\"2\""));
        assert!(html.contains("Stablecoin"));
        assert!(html.contains("2 dp"));
    }

    let xaut_html = render_local::<PaymosAssetBadge>(PaymosAssetBadgeProps {
        asset: AttrValue::from("XAUT"),
        show_decimals: true,
        class: Classes::new(),
    })
    .await;
    assert!(xaut_html.contains("data-paymos-asset=\"XAUT\""));
    assert!(xaut_html.contains("data-paymos-asset-kind=\"gold_backed\""));
    assert!(xaut_html.contains("data-paymos-decimals=\"6\""));
    assert!(xaut_html.contains("Gold-backed"));
    assert!(xaut_html.contains("6 dp"));
    assert!(
        !xaut_html.to_ascii_lowercase().contains("stablecoin"),
        "XAUT must NEVER be labelled as a stablecoin: {xaut_html}"
    );

    let unknown_html = render_local::<PaymosAssetBadge>(PaymosAssetBadgeProps {
        asset: AttrValue::from("BTC"),
        show_decimals: true,
        class: Classes::new(),
    })
    .await;
    assert!(unknown_html.contains("data-paymos-asset-kind=\"unsupported\""));
    assert!(unknown_html.contains("Unsupported asset"));
}

#[tokio::test]
async fn supported_networks_renders_13_deposit_and_11_withdrawal_payment_channel_networks() {
    let deposit_html = render_local::<PaymosSupportedNetworks>(PaymosSupportedNetworksProps {
        scope: NetworkScope::Deposit,
        asset_filter: None,
        show_deposit_only_badge: true,
        class: Classes::new(),
    })
    .await;
    assert!(deposit_html.contains("data-paymos-network-scope=\"deposit\""));
    assert!(deposit_html.contains("data-paymos-network-count=\"13\""));
    for net in DEPOSIT_NETWORKS {
        assert!(
            deposit_html.contains(&format!("data-paymos-network=\"{net}\"")),
            "missing deposit network {net}: {deposit_html}"
        );
    }
    assert!(deposit_html.contains("Deposit only"));
    assert!(deposit_html.contains("data-paymos-withdrawal-supported=\"false\""));

    let withdrawal_html = render_local::<PaymosSupportedNetworks>(PaymosSupportedNetworksProps {
        scope: NetworkScope::Withdrawal,
        asset_filter: None,
        show_deposit_only_badge: true,
        class: Classes::new(),
    })
    .await;
    assert!(withdrawal_html.contains("data-paymos-network-scope=\"withdrawal\""));
    assert!(withdrawal_html.contains("data-paymos-network-count=\"11\""));
    assert!(!withdrawal_html.contains("data-paymos-network=\"NEAR\""));
    assert!(!withdrawal_html.contains("data-paymos-network=\"SUI\""));
    assert!(withdrawal_html.contains("data-paymos-network=\"PLASMA\""));

    let channel_html = render_local::<PaymosSupportedNetworks>(PaymosSupportedNetworksProps {
        scope: NetworkScope::PaymentChannel,
        asset_filter: None,
        show_deposit_only_badge: true,
        class: Classes::new(),
    })
    .await;
    assert!(channel_html.contains("data-paymos-network-scope=\"payment_channel\""));
    assert!(channel_html.contains("data-paymos-network-count=\"11\""));
    assert!(!channel_html.contains("data-paymos-network=\"NEAR\""));
    assert!(!channel_html.contains("data-paymos-network=\"SUI\""));

    // XAUT is accepted exclusively on ERC20.
    let xaut_nets_html = render_local::<PaymosSupportedNetworks>(PaymosSupportedNetworksProps {
        scope: NetworkScope::Deposit,
        asset_filter: Some(AttrValue::from("XAUT")),
        show_deposit_only_badge: true,
        class: Classes::new(),
    })
    .await;
    assert!(xaut_nets_html.contains("data-paymos-network-count=\"1\""));
    assert!(xaut_nets_html.contains("data-paymos-network=\"ERC20\""));
}

#[tokio::test]
async fn invoice_status_badge_renders_all_nine_wire_statuses() {
    assert_eq!(InvoiceStatus::ALL.len(), 9);
    for status in InvoiceStatus::ALL {
        let html = render_local::<PaymosInvoiceStatusBadge>(PaymosInvoiceStatusBadgeProps {
            status,
            show_terminal_indicator: true,
            class: Classes::new(),
        })
        .await;
        assert!(html.contains("role=\"status\""));
        assert!(html.contains(&format!("data-paymos-status=\"{}\"", status.as_str())));
        assert!(html.contains(&format!(
            "data-paymos-terminal=\"{}\"",
            status.is_terminal()
        )));
        assert!(html.contains(&format!(
            "data-paymos-category=\"{}\"",
            status.category().as_str()
        )));
        assert!(html.contains(status.label()));
        if status.is_terminal() {
            assert!(html.contains("Final"));
        } else {
            assert!(!html.contains("Final"));
        }
    }
}

#[tokio::test]
async fn problem_alert_renders_sanitized_rfc9457_fields_and_errors() {
    let raw_problem = PaymosProblemDetails {
        type_uri: "https://paymos.io/docs/errors/codes#validation_failed".to_owned(),
        title: "Bad Request \x1b[31msk_test_TITLE99\x1b[0m".to_owned(),
        status: 400,
        detail: "Validation failed for whsec_DETAIL99".to_owned(),
        instance: Some("/v1/invoices".to_owned()),
        code: Some("validation_failed".to_owned()),
        field: Some("amount".to_owned()),
        errors: vec![PaymosProblemFieldError {
            code: Some("field_required".to_owned()),
            field: Some("address".to_owned()),
            message: Some("Required (leaked pk_test_ITEM99)".to_owned()),
        }],
        trace_id: Some("trc_12345".to_owned()),
    };

    let html = render_local::<PaymosProblemAlert>(PaymosProblemAlertProps {
        problem: raw_problem,
        class: classes!("my-alert"),
    })
    .await;

    assert!(html.contains("role=\"alert\""));
    assert!(html.contains("data-paymos-status=\"400\""));
    assert!(html.contains("data-paymos-code=\"validation_failed\""));
    assert!(html.contains("data-paymos-trace-id=\"trc_12345\""));
    assert!(html.contains("Field: amount"));
    assert!(html.contains("address: Required (leaked [REDACTED])"));
    assert!(!html.contains("TITLE99"));
    assert!(!html.contains("DETAIL99"));
    assert!(!html.contains("ITEM99"));
    assert!(!html.contains('\x1b'));
}

#[tokio::test]
async fn round1_audit_high06_sanitizes_class_and_id_across_all_5_components() {
    let bearer = ["Bear", "er"].concat();
    let dirty_class = classes!(
        "safe-class",
        "\x1b[31msk_test_CLASSLEAK99\x1b[0m",
        bearer,
        "eyJhbGciOiJIUzI1NiJ9.payload.SIGLEAK99"
    );

    // 1. PaymosCheckoutButton (class + id).
    let btn_html = render_local::<PaymosCheckoutButton>(PaymosCheckoutButtonProps {
        checkout_url: AttrValue::from("https://checkout.paymos.io/invoice/inv_safe_1"),
        label: AttrValue::from("Pay"),
        invalid_label: AttrValue::from("Unavailable"),
        disabled: false,
        amount: None,
        currency: None,
        class: dirty_class.clone(),
        id: Some(AttrValue::from("btn \x1b[31mwhsec_IDLEAK99\x1b[0m")),
        aria_label: None,
        on_invalid: None,
    })
    .await;
    assert!(btn_html.contains("safe-class"));
    assert!(!btn_html.contains("CLASSLEAK99"));
    assert!(!btn_html.contains("SIGLEAK99"));
    assert!(!btn_html.contains("IDLEAK99"));
    assert!(!btn_html.contains('\x1b'));
    assert!(!btn_html.contains(" id=\""));

    // ANSI-only id is stripped cleanly while keeping valid DOM id.
    let clean_id_html = render_local::<PaymosCheckoutButton>(PaymosCheckoutButtonProps {
        checkout_url: AttrValue::from("https://checkout.paymos.io/invoice/inv_safe_1"),
        label: AttrValue::from("Pay"),
        invalid_label: AttrValue::from("Unavailable"),
        disabled: false,
        amount: None,
        currency: None,
        class: Classes::new(),
        id: Some(AttrValue::from("paymos-btn\x1b[31m")),
        aria_label: None,
        on_invalid: None,
    })
    .await;
    assert!(clean_id_html.contains("id=\"paymos-btn\""));
    assert!(!clean_id_html.contains('\x1b'));

    // 2. PaymosAssetBadge
    let asset_html = render_local::<PaymosAssetBadge>(PaymosAssetBadgeProps {
        asset: AttrValue::from("USDT"),
        show_decimals: false,
        class: dirty_class.clone(),
    })
    .await;
    assert!(asset_html.contains("safe-class"));
    assert!(!asset_html.contains("CLASSLEAK99"));
    assert!(!asset_html.contains("SIGLEAK99"));
    assert!(!asset_html.contains('\x1b'));

    // 3. PaymosSupportedNetworks
    let nets_html = render_local::<PaymosSupportedNetworks>(PaymosSupportedNetworksProps {
        scope: NetworkScope::Withdrawal,
        asset_filter: None,
        show_deposit_only_badge: true,
        class: dirty_class.clone(),
    })
    .await;
    assert!(nets_html.contains("safe-class"));
    assert!(!nets_html.contains("CLASSLEAK99"));
    assert!(!nets_html.contains("SIGLEAK99"));
    assert!(!nets_html.contains('\x1b'));

    // 4. PaymosInvoiceStatusBadge
    let status_html = render_local::<PaymosInvoiceStatusBadge>(PaymosInvoiceStatusBadgeProps {
        status: InvoiceStatus::Paid,
        show_terminal_indicator: true,
        class: dirty_class.clone(),
    })
    .await;
    assert!(status_html.contains("safe-class"));
    assert!(!status_html.contains("CLASSLEAK99"));
    assert!(!status_html.contains("SIGLEAK99"));
    assert!(!status_html.contains('\x1b'));

    // 5. PaymosProblemAlert
    let alert_html = render_local::<PaymosProblemAlert>(PaymosProblemAlertProps {
        problem: PaymosProblemDetails::new("conflict", 409, "Conflict", "Detail", None, None, &[]),
        class: dirty_class,
    })
    .await;
    assert!(alert_html.contains("safe-class"));
    assert!(!alert_html.contains("CLASSLEAK99"));
    assert!(!alert_html.contains("SIGLEAK99"));
    assert!(!alert_html.contains('\x1b'));
}

#[tokio::test]
async fn round1_audit_med04_med05_low02_low05_problem_and_checkout_edge_cases() {
    // MED-04: 64 KiB cap, nesting depth > 32, duplicate keys, type_uri allowlist, empty title,
    // empty optional fields, and "errors": null (in both parse and serde_json::from_str).
    let huge = format!(
        "{{\"title\":\"Err\",\"detail\":\"{}\"}}",
        "x".repeat(70_000)
    );
    let parsed_huge = PaymosProblemDetails::parse(&huge, 502, &[], 256);
    assert_eq!(parsed_huge.status, 502);
    assert_eq!(parsed_huge.type_uri, "about:blank");
    assert_eq!(parsed_huge.title, "HTTP Error");

    let deep = format!("{}1{}", "{\"a\":".repeat(35), "}".repeat(35));
    let parsed_deep = PaymosProblemDetails::parse(&deep, 400, &[], 256);
    assert_eq!(parsed_deep.type_uri, "about:blank");
    assert_eq!(parsed_deep.title, "HTTP Error");

    let dup = r#"{"title":"First","title":"Second","status":400,"detail":"d"}"#;
    let parsed_dup = PaymosProblemDetails::parse(dup, 422, &[], 256);
    assert_eq!(parsed_dup.status, 422);
    assert_eq!(parsed_dup.title, "HTTP Error");

    let bad_type_and_null_errors = r#"{
        "type": "javascript:alert(1)",
        "title": "   ",
        "status": 400,
        "detail": "ok",
        "instance": "  ",
        "code": "",
        "field": "\u001b[31m\u001b[0m",
        "trace_id": "   ",
        "errors": null
    }"#;
    let parsed = PaymosProblemDetails::parse(bad_type_and_null_errors, 500, &[], 256);
    assert_eq!(parsed.type_uri, "about:blank");
    assert_eq!(parsed.title, "HTTP Error");
    assert_eq!(parsed.status, 400);
    assert!(parsed.instance.is_none());
    assert!(parsed.code.is_none());
    assert!(parsed.field.is_none());
    assert!(parsed.trace_id.is_none());
    assert!(parsed.errors.is_empty());

    let http_type = PaymosProblemDetails::parse(
        r#"{"type":"http://insecure.example/err","title":"Bad","status":400}"#,
        500,
        &[],
        256,
    );
    assert_eq!(http_type.type_uri, "about:blank");

    let deser_null_errors: PaymosProblemDetails = serde_json::from_str(
        r#"{"type":"about:blank","title":"Bad","status":400,"detail":"x","errors":null}"#,
    )
    .expect("serde_json accepts errors: null");
    assert!(deser_null_errors.errors.is_empty());

    // LOW-02: Custom Debug on PaymosProblemDetails redacts secrets & strips ANSI controls.
    let secret_problem = PaymosProblemDetails {
        type_uri: "javascript:alert(1)".to_owned(),
        title: "Err \x1b[31msk_test_DBG99\x1b[0m".to_owned(),
        status: 400,
        detail: "Detail whsec_DBG88".to_owned(),
        instance: Some("  ".to_owned()),
        code: Some("".to_owned()),
        field: None,
        errors: vec![PaymosProblemFieldError {
            code: Some("".to_owned()),
            field: Some("".to_owned()),
            message: Some("   ".to_owned()),
        }],
        trace_id: Some("   ".to_owned()),
    };
    let dbg_str = format!("{secret_problem:?}");
    assert!(!dbg_str.contains("DBG99"));
    assert!(!dbg_str.contains("DBG88"));
    assert!(!dbg_str.contains("javascript:"));
    assert!(!dbg_str.contains('\x1b'));
    assert!(dbg_str.contains(REDACTED));

    // MED-04: PaymosProblemAlert filters empty code, trace_id, and blank error items.
    let alert_html = render_local::<PaymosProblemAlert>(PaymosProblemAlertProps {
        problem: secret_problem,
        class: Classes::new(),
    })
    .await;
    assert!(!alert_html.contains("data-paymos-code="));
    assert!(!alert_html.contains("data-paymos-trace-id="));
    assert!(!alert_html.contains("paymos-problem-alert__errors"));

    // MED-05: PaymosCheckoutButton with invalid URL + on_invalid renders safely in SSR.
    let invalid_with_cb = render_local::<PaymosCheckoutButton>(PaymosCheckoutButtonProps {
        checkout_url: AttrValue::from("javascript:alert(1)"),
        label: AttrValue::from("Pay"),
        invalid_label: AttrValue::from("Invalid URL"),
        disabled: false,
        amount: None,
        currency: None,
        class: Classes::new(),
        id: None,
        aria_label: None,
        on_invalid: Some(Callback::from(|_err| {})),
    })
    .await;
    assert!(!invalid_with_cb.contains("href="));
    assert!(invalid_with_cb.contains("disabled"));
    assert!(invalid_with_cb.contains("data-paymos-error-code="));

    // LOW-05: Disabled PaymosCheckoutButton still displays validated amount & data attributes.
    let disabled_with_amount = render_local::<PaymosCheckoutButton>(PaymosCheckoutButtonProps {
        checkout_url: AttrValue::from("https://checkout.paymos.io/invoice/inv_valid_1"),
        label: AttrValue::from("Pay invoice"),
        invalid_label: AttrValue::from("Unavailable"),
        disabled: true,
        amount: Some(AttrValue::from("47.00")),
        currency: Some(AttrValue::from("USD")),
        class: Classes::new(),
        id: None,
        aria_label: None,
        on_invalid: None,
    })
    .await;
    assert!(!disabled_with_amount.contains("href="));
    assert!(disabled_with_amount.contains("paymos-checkout-button--disabled"));
    assert!(disabled_with_amount.contains("data-paymos-amount=\"47.00\""));
    assert!(disabled_with_amount.contains("data-paymos-currency=\"USD\""));
    assert!(disabled_with_amount.contains("(47.00 USD)"));
}
