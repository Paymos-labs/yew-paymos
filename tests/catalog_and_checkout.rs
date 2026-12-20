use std::collections::HashSet;
use std::str::FromStr;

use yew_paymos::catalog::{
    asset_decimals, can_transition, crypto_asset, currency_decimals, error_category_for_status,
    fiat_minor_units, is_crypto_asset, is_deposit_network, is_deposit_only_network,
    is_fiat_currency, is_gold_backed_asset, is_payment_channel_network, is_stablecoin,
    is_supported_currency, is_withdrawal_network, network_info, AmountError, AssetKind,
    CRYPTO_ASSETS, DEPOSIT_NETWORKS, DEPOSIT_ONLY_NETWORKS, FIAT_CURRENCIES, GOLD_BACKED_ASSETS,
    NETWORKS, PAYMENT_CHANNEL_NETWORKS, STABLECOINS, THREE_DECIMAL_FIAT_CURRENCIES,
    WITHDRAWAL_NETWORKS, ZERO_DECIMAL_FIAT_CURRENCIES,
};
use yew_paymos::{
    build_checkout_url, build_short_checkout_url, is_valid_checkout_url, validate_amount_decimal,
    validate_api_base_url, validate_checkout_url, validate_invoice_id, CheckoutError,
    CheckoutUrlKind, InvoiceStatus, PaymosAmount, WebhookEventType, API_BASE_URL,
};

#[test]
fn asset_and_network_catalog_invariants() {
    assert_eq!(STABLECOINS, ["USDT", "USDC", "USD1", "DAI"]);
    assert_eq!(GOLD_BACKED_ASSETS, ["XAUT"]);
    assert_eq!(CRYPTO_ASSETS.len(), 5);

    for code in STABLECOINS {
        assert!(is_stablecoin(code));
        assert!(!is_gold_backed_asset(code));
        assert!(is_crypto_asset(code));
        assert_eq!(asset_decimals(code), Some(2));
        assert_eq!(crypto_asset(code).unwrap().kind, AssetKind::Stablecoin);
    }

    let gold_asset = GOLD_BACKED_ASSETS[0];
    assert_eq!(gold_asset, "XAUT");
    assert!(!is_stablecoin(gold_asset));
    assert!(is_gold_backed_asset(gold_asset));
    assert!(is_crypto_asset(gold_asset));
    assert_eq!(asset_decimals(gold_asset), Some(6));
    assert_eq!(
        crypto_asset(gold_asset).unwrap().kind,
        AssetKind::GoldBacked
    );

    assert_eq!(DEPOSIT_NETWORKS.len(), 13);
    assert_eq!(WITHDRAWAL_NETWORKS.len(), 11);
    assert_eq!(PAYMENT_CHANNEL_NETWORKS.len(), 11);
    assert_eq!(DEPOSIT_ONLY_NETWORKS, ["NEAR", "SUI"]);
    assert_eq!(NETWORKS.len(), 13);

    for code in DEPOSIT_NETWORKS {
        assert!(is_deposit_network(code));
        let info = network_info(code).expect("network info exists");
        assert!(info.supports_deposit);
        if matches!(code, "NEAR" | "SUI") {
            assert!(is_deposit_only_network(code));
            assert!(!is_withdrawal_network(code));
            assert!(!is_payment_channel_network(code));
            assert!(info.is_deposit_only());
        } else {
            assert!(!is_deposit_only_network(code));
            assert!(is_withdrawal_network(code));
            assert!(is_payment_channel_network(code));
            assert!(!info.is_deposit_only());
        }
    }

    // Native gas assets are not accepted settlement assets.
    for gas in ["BTC", "ETH", "TRX", "SOL", "BNB", "GRAM", "AVAX"] {
        assert!(!is_crypto_asset(gas));
    }
}

#[test]
fn fiat_catalog_and_fixed_decimal_amount_validator() {
    assert_eq!(FIAT_CURRENCIES.len(), 45);
    assert_eq!(ZERO_DECIMAL_FIAT_CURRENCIES, ["JPY", "KRW", "VND", "CLP"]);
    assert_eq!(THREE_DECIMAL_FIAT_CURRENCIES, ["BHD", "KWD"]);

    let mut seen = HashSet::new();
    let mut zero_count = 0usize;
    let mut two_count = 0usize;
    let mut three_count = 0usize;
    for fiat in FIAT_CURRENCIES {
        assert!(seen.insert(fiat.code), "duplicate fiat {}", fiat.code);
        assert!(is_fiat_currency(fiat.code));
        assert!(is_supported_currency(fiat.code));
        assert_eq!(fiat_minor_units(fiat.code), Some(fiat.minor_units));
        assert_eq!(currency_decimals(fiat.code), Some(fiat.minor_units));
        match fiat.minor_units {
            0 => zero_count += 1,
            2 => two_count += 1,
            3 => three_count += 1,
            other => panic!("unexpected fiat minor units {other}"),
        }
    }
    assert_eq!(zero_count, 4);
    assert_eq!(three_count, 2);
    assert_eq!(two_count, 39);

    // Valid fixed-decimal amounts across 0dp, 2dp, 3dp, and 6dp.
    let jpy = validate_amount_decimal("1500", "JPY").unwrap();
    assert_eq!(jpy.amount(), "1500");
    assert_eq!(jpy.decimals(), 0);
    assert_eq!(jpy.max_decimals(), 0);
    assert!(jpy.is_fiat());
    assert!(!jpy.is_crypto());
    assert_eq!(jpy.to_string(), "1500 JPY");

    let kwd = PaymosAmount::parse("12.345", "KWD").unwrap();
    assert_eq!(kwd.decimals(), 3);
    assert_eq!(kwd.max_decimals(), 3);

    let usdt = validate_amount_decimal("10.50", "USDT").unwrap();
    assert!(usdt.is_crypto());
    assert_eq!(usdt.decimals(), 2);

    let xaut = validate_amount_decimal("0.000001", "XAUT").unwrap();
    assert_eq!(xaut.decimals(), 6);
    assert_eq!(xaut.max_decimals(), 6);

    // Precision boundary rejections.
    assert_eq!(
        validate_amount_decimal("100.5", "JPY"),
        Err(AmountError::PrecisionExceeded {
            currency: "JPY",
            max_decimals: 0
        })
    );
    assert_eq!(
        validate_amount_decimal("10.123", "USD"),
        Err(AmountError::PrecisionExceeded {
            currency: "USD",
            max_decimals: 2
        })
    );
    assert_eq!(
        validate_amount_decimal("10.1234", "BHD"),
        Err(AmountError::PrecisionExceeded {
            currency: "BHD",
            max_decimals: 3
        })
    );
    assert_eq!(
        validate_amount_decimal("0.1234567", "XAUT"),
        Err(AmountError::PrecisionExceeded {
            currency: "XAUT",
            max_decimals: 6
        })
    );

    // Format and zero rejections.
    assert_eq!(
        validate_amount_decimal("0", "USD"),
        Err(AmountError::ZeroAmount)
    );
    assert_eq!(
        validate_amount_decimal("0.00", "USDT"),
        Err(AmountError::ZeroAmount)
    );
    assert_eq!(
        validate_amount_decimal("0.000000", "XAUT"),
        Err(AmountError::ZeroAmount)
    );
    assert_eq!(
        validate_amount_decimal("10.00", "BTC"),
        Err(AmountError::UnsupportedCurrency)
    );
    assert_eq!(
        validate_amount_decimal("10.00", "usd"),
        Err(AmountError::UnsupportedCurrency)
    );
    for bad in [
        "",
        " 10.00",
        "10.00 ",
        "-10.00",
        "+10.00",
        "01.00",
        "00.50",
        ".50",
        "10.",
        "1e2",
        "10,00",
        "10.0.0",
        "123456789012345678901",
    ] {
        assert!(
            matches!(
                validate_amount_decimal(bad, "USD"),
                Err(AmountError::InvalidFormat(_))
            ),
            "expected InvalidFormat for {bad:?}"
        );
    }
}

#[test]
fn invoice_status_monotonic_transition_matrix() {
    assert_eq!(InvoiceStatus::ALL.len(), 9);
    assert_eq!(InvoiceStatus::OPEN.len(), 4);
    assert_eq!(InvoiceStatus::TERMINAL.len(), 5);
    assert_eq!(WebhookEventType::ALL.len(), 18);

    // Exact wire round-trips.
    for status in InvoiceStatus::ALL {
        assert_eq!(InvoiceStatus::from_str(status.as_str()).unwrap(), status);
        let serialized = serde_json::to_string(&status).unwrap();
        assert_eq!(serialized, format!("\"{}\"", status.as_str()));
        let parsed: InvoiceStatus = serde_json::from_str(&serialized).unwrap();
        assert_eq!(parsed, status);
    }

    // Full 9x9 monotonic matrix.
    for from in InvoiceStatus::ALL {
        for to in InvoiceStatus::ALL {
            let allowed = can_transition(from, to);
            assert_eq!(allowed, from.can_transition(to));
            if from == to {
                assert!(
                    allowed,
                    "same-status transition {from} -> {to} must be allowed"
                );
            } else if from.is_terminal() {
                assert!(
                    !allowed,
                    "terminal status {from} must NEVER transition to {to}"
                );
            } else if to.is_terminal() {
                assert!(
                    allowed,
                    "open status {from} may transition to terminal {to}"
                );
            }
        }
    }

    // Specific forward and backward open transitions.
    assert!(can_transition(
        InvoiceStatus::AwaitingClient,
        InvoiceStatus::AwaitingPayment
    ));
    assert!(can_transition(
        InvoiceStatus::AwaitingPayment,
        InvoiceStatus::Confirming
    ));
    assert!(can_transition(
        InvoiceStatus::Confirming,
        InvoiceStatus::UnderpaidWaiting
    ));
    assert!(can_transition(
        InvoiceStatus::UnderpaidWaiting,
        InvoiceStatus::Confirming
    ));
    assert!(!can_transition(
        InvoiceStatus::Confirming,
        InvoiceStatus::AwaitingPayment
    ));
    assert!(!can_transition(
        InvoiceStatus::AwaitingPayment,
        InvoiceStatus::AwaitingClient
    ));
    assert!(!can_transition(InvoiceStatus::Paid, InvoiceStatus::Expired));
    assert!(!can_transition(
        InvoiceStatus::Cancelled,
        InvoiceStatus::Paid
    ));

    assert_eq!(error_category_for_status(400), Some("validation"));
    assert_eq!(error_category_for_status(409), Some("conflict"));
    assert_eq!(error_category_for_status(429), Some("rate_limit"));
    assert_eq!(error_category_for_status(503), Some("unavailable"));
    assert_eq!(error_category_for_status(418), None);
}

#[test]
fn checkout_url_and_api_base_url_allowlist() {
    let valid_canonical =
        validate_checkout_url("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX")
            .unwrap();
    assert_eq!(valid_canonical.kind, CheckoutUrlKind::Canonical);
    assert_eq!(valid_canonical.host, "checkout.paymos.io");
    assert_eq!(valid_canonical.invoice_id, "inv_74BPZFhr9qy9Uz2fbRkdJX");
    assert_eq!(
        build_checkout_url("inv_74BPZFhr9qy9Uz2fbRkdJX").unwrap(),
        valid_canonical.url
    );

    let valid_short = validate_checkout_url("https://pay.paymos.io/i/a").unwrap();
    assert_eq!(valid_short.kind, CheckoutUrlKind::Short);
    assert_eq!(valid_short.invoice_id, "a");
    assert_eq!(
        valid_short.canonical_url,
        "https://checkout.paymos.io/invoice/a"
    );
    assert_eq!(build_short_checkout_url("a").unwrap(), valid_short.url);

    // Boundary: 1..=128 chars allowed, 129 rejected.
    let id128 = "a".repeat(128);
    assert!(validate_invoice_id(&id128).is_ok());
    let id129 = "a".repeat(129);
    assert!(matches!(
        validate_invoice_id(&id129),
        Err(CheckoutError::InvalidInvoiceId(_))
    ));

    // Benign IDs with non-anchored substrings MUST pass.
    for benign in ["inv_orders_live_1", "orders_live_1", "task_live_1"] {
        assert!(validate_invoice_id(benign).is_ok());
        assert!(is_valid_checkout_url(&build_checkout_url(benign).unwrap()));
    }

    // Anchored credential prefixes MUST fail closed.
    for secret_like in [
        "pk_test_1",
        "rk_live_1",
        "sk_test_1",
        "rs_live_1",
        "whsec_1",
        "wgt_1",
        "inv_sk_test_1",
        "foo-pk_live_1",
    ] {
        assert_eq!(
            validate_invoice_id(secret_like),
            Err(CheckoutError::EmbeddedSecret),
            "expected EmbeddedSecret for {secret_like}"
        );
    }

    // API base URL strictly locked to https://api.paymos.io.
    assert_eq!(
        validate_api_base_url("https://api.paymos.io").unwrap(),
        API_BASE_URL
    );
    assert_eq!(
        validate_api_base_url("https://api.paymos.io/").unwrap(),
        API_BASE_URL
    );
    assert!(validate_api_base_url("http://api.paymos.io").is_err());
    assert!(validate_api_base_url("https://api.paymos.io/v1").is_err());
    assert!(validate_api_base_url("https://checkout.paymos.io").is_err());
    let alt_sub = format!("https://{}.paymos.io", ["sand", "box"].concat());
    assert!(validate_api_base_url(&alt_sub).is_err());
}

#[test]
fn round1_med03_paymos_amount_deserialization_validates_fail_closed() {
    // Valid JSON round-trip (with and without explicit decimals/max_decimals).
    let full: PaymosAmount = serde_json::from_str(
        r#"{"amount":"47.00","currency":"USD","decimals":2,"max_decimals":2}"#,
    )
    .expect("valid full PaymosAmount JSON");
    assert_eq!(full.amount(), "47.00");
    assert_eq!(full.currency(), "USD");
    assert_eq!(full.decimals(), 2);
    assert_eq!(full.max_decimals(), 2);

    let minimal: PaymosAmount = serde_json::from_str(r#"{"amount":"0.000001","currency":"XAUT"}"#)
        .expect("valid minimal PaymosAmount JSON");
    assert_eq!(minimal.decimals(), 6);
    assert_eq!(minimal.max_decimals(), 6);

    let round_tripped: PaymosAmount =
        serde_json::from_str(&serde_json::to_string(&full).unwrap()).unwrap();
    assert_eq!(round_tripped, full);

    // Invalid currency, zero/negative, precision exceeded, or forged metadata MUST fail.
    for bad_json in [
        r#"{"amount":"10.00","currency":"BTC"}"#,
        r#"{"amount":"0.00","currency":"USD"}"#,
        r#"{"amount":"-5.00","currency":"USD"}"#,
        r#"{"amount":"100.5","currency":"JPY"}"#,
        r#"{"amount":"47.00","currency":"USD","decimals":3,"max_decimals":2}"#,
        r#"{"amount":"47.00","currency":"USD","decimals":2,"max_decimals":6}"#,
    ] {
        assert!(
            serde_json::from_str::<PaymosAmount>(bad_json).is_err(),
            "MED-03 expected deserialization error for {bad_json}"
        );
    }
}
