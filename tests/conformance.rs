use std::str::FromStr;

use yew_paymos::{
    validate_amount_decimal, validate_checkout_url, InvoiceStatus, PaymosProblemDetails,
};

const CONTRACT_BYTES: &[u8] = include_bytes!("fixtures/contract.json");
#[cfg(feature = "ssr-verify")]
const EXPECTED_CONTRACT_SHA256: &str =
    "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975";

fn load_contract() -> serde_json::Value {
    serde_json::from_slice(CONTRACT_BYTES).expect("valid pinned contract.json")
}

#[test]
fn browser_safe_contract_problem_details_and_invoice_fixtures() {
    let contract = load_contract();
    assert_eq!(contract["base_url"].as_str(), Some("https://api.paymos.io"));
    assert_eq!(
        contract["request_signing"]["timestamp_header"].as_str(),
        Some("X-Request-Timestamp")
    );
    assert_eq!(
        contract["request_signing"]["algorithm"].as_str(),
        Some("HMAC-SHA256")
    );

    // Problem details: flat & multi forms (without unchecked indexing!).
    let flat_raw = serde_json::to_string(&contract["vectors"]["problem_details"]["flat"]).unwrap();
    let flat = PaymosProblemDetails::parse(&flat_raw, 500, &[], 512);
    assert_eq!(flat.status, 409);
    assert_eq!(flat.title, "Conflict");
    assert_eq!(flat.code.as_deref(), Some("conflict"));
    assert_eq!(flat.field.as_deref(), Some("client_request_id"));
    assert_eq!(flat.category(), Some("conflict"));
    assert!(flat.first_field_error().is_none());

    let multi_raw =
        serde_json::to_string(&contract["vectors"]["problem_details"]["multi"]).unwrap();
    let multi = PaymosProblemDetails::parse(&multi_raw, 500, &[], 512);
    assert_eq!(multi.status, 400);
    assert_eq!(multi.code.as_deref(), Some("validation_failed"));
    let first = multi
        .first_field_error()
        .expect("multi problem has first field error");
    assert_eq!(first.code.as_deref(), Some("field_required"));
    assert_eq!(first.field.as_deref(), Some("address"));
    assert_eq!(first.message.as_deref(), Some("Required."));

    // All invoice fixture responses validate cleanly with browser-safe validators.
    for case in [
        "create_single_product",
        "create_multi_product",
        "legacy_without_products",
        "null_products",
    ] {
        let resp = &contract["vectors"]["invoices"][case]["response"];
        let url = resp["payment_url"].as_str().unwrap();
        let validated = validate_checkout_url(url).expect("canonical contract payment_url");
        assert_eq!(validated.invoice_id, resp["invoice_id"].as_str().unwrap());
        let status = InvoiceStatus::from_str(resp["status"].as_str().unwrap()).unwrap();
        assert_eq!(status, InvoiceStatus::AwaitingClient);
        let amount = resp["order"]["amount"].as_str().unwrap();
        let currency = resp["order"]["currency"].as_str().unwrap();
        let parsed_amount = validate_amount_decimal(amount, currency).unwrap();
        assert_eq!(parsed_amount.amount(), amount);
        assert_eq!(parsed_amount.currency(), currency);
    }
}

#[cfg(feature = "ssr-verify")]
mod ssr_verify_conformance {
    use super::*;
    use yew_paymos::crypto::{sha256_body_hash, sha256_hex};
    use yew_paymos::signing::{
        build_canonical_query, parse_server_time, sign_request, unsigned_time_request_headers,
        validate_signer_base_url, ApiCredentials, KeyEnvironment, KeyRole, SigningError,
    };
    use yew_paymos::webhook::{
        build_webhook_signature_header, decode_verified_webhook_event,
        extract_webhook_signature_header, verify_webhook_signature, WebhookError, WebhookVerifier,
        MAX_UNIX_TIMESTAMP_SECONDS, MAX_WEBHOOK_BODY_BYTES,
    };

    #[test]
    fn pinned_contract_json_matches_exact_sha256() {
        let normalized = std::str::from_utf8(CONTRACT_BYTES)
            .expect("valid utf-8 contract.json")
            .replace("\r\n", "\n");
        assert_eq!(sha256_hex(normalized.as_bytes()), EXPECTED_CONTRACT_SHA256);
    }

    #[test]
    fn passes_all_20_contract_signing_and_webhook_vectors() {
        let contract = load_contract();
        let mut passed = 0usize;

        // 1. post_signing
        let v1 = &contract["vectors"]["post_signing"];
        let creds1 = ApiCredentials::new(
            v1["api_key"].as_str().unwrap(),
            v1["api_secret"].as_str().unwrap(),
        )
        .unwrap();
        let body1 = v1["body"].as_str().unwrap().as_bytes();
        assert_eq!(sha256_body_hash(body1), v1["body_sha256"].as_str().unwrap());
        let signed1 = sign_request(
            &creds1,
            v1["method"].as_str().unwrap(),
            v1["path"].as_str().unwrap(),
            v1["query"].as_str().unwrap(),
            body1,
            v1["timestamp"].as_str().unwrap().parse().unwrap(),
        )
        .unwrap();
        assert_eq!(
            signed1.signature,
            "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
        );
        assert_eq!(signed1.signature, v1["signature"].as_str().unwrap());
        assert_eq!(signed1.authorization, v1["authorization"].as_str().unwrap());
        assert_eq!(signed1.auth_headers()[0].0, "Authorization");
        assert_eq!(signed1.auth_headers()[1].0, "X-Request-Timestamp");
        passed += 1;

        // 2. post_empty_body_signing (empty body MUST hash to "", never sha256(""))
        let v2 = &contract["vectors"]["post_empty_body_signing"];
        let creds2 = ApiCredentials::new(
            v2["api_key"].as_str().unwrap(),
            v2["api_secret"].as_str().unwrap(),
        )
        .unwrap();
        let signed2 = sign_request(
            &creds2,
            v2["method"].as_str().unwrap(),
            v2["path"].as_str().unwrap(),
            v2["query"].as_str().unwrap(),
            v2["body"].as_str().unwrap().as_bytes(),
            v2["timestamp"].as_str().unwrap().parse().unwrap(),
        )
        .unwrap();
        assert_eq!(signed2.body_hash, "");
        assert_eq!(
            signed2.signature,
            "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
        );
        assert_eq!(signed2.signature, v2["signature"].as_str().unwrap());
        assert_eq!(signed2.authorization, v2["authorization"].as_str().unwrap());
        passed += 1;

        // 3. get_query_signing (RFC 3986 encode-before-sort)
        let v3 = &contract["vectors"]["get_query_signing"];
        let canonical_q = build_canonical_query(&[
            ("status", "paid_over"),
            ("project_id", "prj/a"),
            ("limit", "50"),
            ("status", "paid"),
        ])
        .unwrap();
        assert_eq!(canonical_q, v3["query"].as_str().unwrap());
        let creds3 = ApiCredentials::new(
            v3["api_key"].as_str().unwrap(),
            v3["api_secret"].as_str().unwrap(),
        )
        .unwrap();
        let signed3 = sign_request(
            &creds3,
            v3["method"].as_str().unwrap(),
            v3["path"].as_str().unwrap(),
            &canonical_q,
            b"",
            v3["timestamp"].as_str().unwrap().parse().unwrap(),
        )
        .unwrap();
        assert_eq!(
            signed3.signature,
            "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
        );
        assert_eq!(signed3.signature, v3["signature"].as_str().unwrap());
        passed += 1;

        // 4. Primary webhook vector (multi-v1 header with invalid first sig, valid second sig)
        let wh = &contract["vectors"]["webhook"];
        assert_eq!(
            wh["signature"].as_str().unwrap(),
            "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
        );
        let verifier = WebhookVerifier::new(wh["secret"].as_str().unwrap())
            .unwrap()
            .with_tolerance_seconds(wh["tolerance_seconds"].as_u64().unwrap())
            .unwrap();
        let (verified, event) = verifier
            .parse_event_at(
                wh["header"].as_str().unwrap(),
                wh["raw_body"].as_str().unwrap().as_bytes(),
                wh["now"].as_i64().unwrap(),
                true,
            )
            .unwrap();
        assert_eq!(verified.timestamp, wh["timestamp"].as_i64().unwrap());
        assert_eq!(verified.matched_signature_index, 1);
        assert_eq!(verified.matched_secret_index, 0);
        assert_eq!(verified.signature_count, 2);
        assert_eq!(event.event_id, "evt_123");
        assert_eq!(event.event_type, "invoice.paid");
        passed += 1;

        // 5..=20. All 16 TON webhook vectors (raw, friendly, v1, v2)
        let ton = &contract["vectors"]["ton_webhooks"];
        let ton_verifier = WebhookVerifier::new(ton["secret"].as_str().unwrap()).unwrap();
        let ton_now = ton["now"].as_i64().unwrap();
        let ton_vectors = ton["vectors"].as_array().unwrap();
        assert_eq!(ton_vectors.len(), 16);

        for vec_item in ton_vectors {
            let name = vec_item["name"].as_str().unwrap();
            let header = vec_item["header"].as_str().unwrap();
            let raw_body = vec_item["raw_body"].as_str().unwrap().as_bytes();
            let (_, ev) = ton_verifier
                .parse_event_at(header, raw_body, ton_now, true)
                .unwrap_or_else(|e| panic!("TON vector {name} failed: {e}"));
            assert_eq!(ev.event_id, vec_item["event_id"].as_str().unwrap());
            assert_eq!(ev.event_type, vec_item["event_type"].as_str().unwrap());
            assert_eq!(u64::from(ev.version), vec_item["version"].as_u64().unwrap());

            for assertion in vec_item["expect"].as_array().unwrap() {
                let mut cur = &ev.data;
                for key in assertion["path"].as_array().unwrap() {
                    cur = cur
                        .get(key.as_str().unwrap())
                        .unwrap_or_else(|| panic!("missing key {key} in vector {name}"));
                }
                assert_eq!(cur, &assertion["value"], "mismatch in vector {name}");
            }
            passed += 1;
        }

        assert_eq!(passed, 20, "expected all 20/20 contract.json vectors");
    }

    #[test]
    fn signing_enforces_6pass_paths_key_roles_env_and_redacted_debug() {
        let pay_live = ApiCredentials::new("pk_live_demo1", "sk_live_demo1").unwrap();
        let pay_test = ApiCredentials::new("pk_test_demo1", "sk_test_demo1").unwrap();
        let payout_live = ApiCredentials::new("rk_live_demo1", "sk_live_demo1").unwrap();
        let payout_test = ApiCredentials::new("rk_test_demo1", "sk_test_demo1").unwrap();

        assert_eq!(pay_live.role(), KeyRole::Payment);
        assert_eq!(pay_live.environment(), KeyEnvironment::Live);
        assert_eq!(payout_test.role(), KeyRole::Payout);
        assert_eq!(payout_test.environment(), KeyEnvironment::Test);

        // Redacted Debug.
        let dbg_creds = format!("{pay_live:?}");
        assert!(!dbg_creds.contains("demo1"));
        assert!(dbg_creds.contains("[REDACTED]"));

        // Mismatched environment & widget token rejected.
        assert_eq!(
            ApiCredentials::new("pk_live_demo1", "sk_test_demo1"),
            Err(SigningError::EnvironmentMismatch)
        );
        assert!(matches!(
            ApiCredentials::new("wgt_demo1", "sk_test_demo1"),
            Err(SigningError::InvalidApiKey(_))
        ));

        // /v1/time is unsigned — raw and percent-encoded variants rejected!
        assert_eq!(
            sign_request(&pay_test, "GET", "/v1/time", "", b"", 1_700_000_000),
            Err(SigningError::UnsignedEndpointViolation)
        );
        assert_eq!(
            sign_request(&pay_test, "GET", "/v1/%74%69%6d%65", "", b"", 1_700_000_000),
            Err(SigningError::UnsignedEndpointViolation)
        );
        assert!(matches!(
            sign_request(
                &pay_test,
                "GET",
                "/%76%31/%74%69%6d%65",
                "",
                b"",
                1_700_000_000
            ),
            Err(SigningError::InvalidPath(_))
        ));
        // Percent-encoded /v1/balances and /v1/sandbox routes still enforce role & env!
        assert!(matches!(
            sign_request(
                &pay_live,
                "GET",
                "/v1/%62%61%6c%61%6e%63%65%73",
                "",
                b"",
                1_700_000_000
            ),
            Err(SigningError::InvalidKeyRole {
                expected: KeyRole::Payout,
                actual: KeyRole::Payment
            })
        ));
        assert_eq!(
            sign_request(
                &pay_live,
                "POST",
                "/v1/%73%61%6e%64%62%6f%78/invoices/inv_1/simulate-payment",
                "",
                b"{}",
                1_700_000_000
            ),
            Err(SigningError::SandboxRequiresTestKey)
        );

        // Role & sandbox isolation.
        assert!(matches!(
            sign_request(&pay_live, "GET", "/v1/balances", "", b"", 1_700_000_000),
            Err(SigningError::InvalidKeyRole {
                expected: KeyRole::Payout,
                actual: KeyRole::Payment
            })
        ));
        assert!(matches!(
            sign_request(
                &payout_live,
                "POST",
                "/v1/invoices",
                "",
                b"{}",
                1_700_000_000
            ),
            Err(SigningError::InvalidKeyRole {
                expected: KeyRole::Payment,
                actual: KeyRole::Payout
            })
        ));
        assert_eq!(
            sign_request(
                &pay_live,
                "POST",
                "/v1/sandbox/invoices/inv_1/simulate-payment",
                "",
                b"{}",
                1_700_000_000
            ),
            Err(SigningError::SandboxRequiresTestKey)
        );
        assert!(matches!(
            sign_request(
                &pay_test,
                "POST",
                "/v1/sandbox/withdrawals/wdr_1/simulate-completion",
                "",
                b"{}",
                1_700_000_000
            ),
            Err(SigningError::InvalidKeyRole {
                expected: KeyRole::Payout,
                actual: KeyRole::Payment
            })
        ));
        assert!(sign_request(
            &payout_test,
            "POST",
            "/v1/sandbox/withdrawals/wdr_1/simulate-completion",
            "",
            b"{}",
            1_700_000_000
        )
        .is_ok());

        // Path traversal, matrix params, and active secret in query rejected.
        for bad_path in [
            "/v1/invoices/../balances",
            "/v1/invoices//list",
            "/v1/invoices;foo=1",
            "/v1/invoices/%2e%2e/balances",
            "/v2/invoices",
        ] {
            assert!(
                matches!(
                    sign_request(&pay_test, "GET", bad_path, "", b"", 1_700_000_000),
                    Err(SigningError::InvalidPath(_))
                ),
                "expected InvalidPath for {bad_path}"
            );
        }

        assert!(matches!(
            sign_request(
                &pay_test,
                "GET",
                "/v1/invoices",
                "?secret=sk_test_demo1",
                b"",
                1_700_000_000
            ),
            Err(SigningError::EmbeddedCredential(_))
        ));

        // Unsigned time headers and response bounds.
        let hdrs = unsigned_time_request_headers();
        assert_eq!(hdrs[0], ("Accept", "application/json"));
        assert!(hdrs[1].1.starts_with("paymos-"));
        assert_eq!(
            parse_server_time("{\"server_time\":1700000000}").unwrap(),
            1_700_000_000
        );
        assert!(parse_server_time("{\"server_time\":0}").is_err());
    }

    #[test]
    fn webhook_enforces_content_encoding_415_body_cap_413_tolerance_0_rotation_and_dummy_hmac() {
        let primary = "whsec_primary_secret_1";
        let rotated = "whsec_rotated_secret_2";
        let body = br#"{"event_id":"evt_rot_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}"#;
        let ts = 1_700_000_000i64;
        let header = build_webhook_signature_header(rotated, ts, body, None).unwrap();

        let verifier = WebhookVerifier::new(primary)
            .unwrap()
            .with_previous_secret(rotated)
            .unwrap()
            .with_tolerance_seconds(0)
            .unwrap();

        // Redacted Debug.
        let dbg = format!("{verifier:?}");
        assert!(!dbg.contains("primary_secret_1"));
        assert!(!dbg.contains("rotated_secret_2"));

        // Tolerance 0 allows exact timestamp and rejects 1s skew!
        let verified = verifier.verify_at(&header, body, ts).unwrap();
        assert_eq!(verified.matched_secret_index, 1);
        assert_eq!(verified.skew_seconds, 0);
        assert!(matches!(
            verifier.verify_at(&header, body, ts + 1),
            Err(WebhookError::TimestampOutsideTolerance {
                skew_seconds: 1,
                ..
            })
        ));

        // Tolerance bounds: 86400 allowed, 86401 rejected.
        assert!(WebhookVerifier::new(primary)
            .unwrap()
            .with_tolerance_seconds(86_400)
            .is_ok());
        assert!(WebhookVerifier::new(primary)
            .unwrap()
            .with_tolerance_seconds(86_401)
            .is_err());

        // Content-Encoding: identity allowed, gzip rejected with HTTP 415!
        assert!(verifier
            .verify_headers_at(
                [
                    ("Content-Encoding", "identity"),
                    ("X-Webhook-Signature", header.as_str()),
                ],
                body,
                ts,
            )
            .is_ok());
        let gzip_err = verifier
            .verify_headers_at(
                [
                    ("Content-Encoding", "gzip"),
                    ("X-Webhook-Signature", header.as_str()),
                ],
                body,
                ts,
            )
            .unwrap_err();
        assert_eq!(gzip_err, WebhookError::UnsupportedContentEncoding);
        assert_eq!(gzip_err.http_status(), 415);
        assert_eq!(gzip_err.to_problem_details(Some("/webhooks")).status, 415);

        // Forbidden legacy signature alias rejected even alongside canonical header!
        let alias = ["X-", "Paymos", "-Signature"].concat();
        let alias_err = extract_webhook_signature_header([
            (alias.as_str(), header.as_str()),
            ("X-Webhook-Signature", header.as_str()),
        ])
        .unwrap_err();
        assert_eq!(alias_err, WebhookError::ForbiddenLegacyHeader);

        // 1 MiB body cap: 1_048_577 bytes rejected with HTTP 413!
        let oversized = vec![b'a'; MAX_WEBHOOK_BODY_BYTES + 1];
        let cap_err = verifier.verify_at(&header, &oversized, ts).unwrap_err();
        assert_eq!(cap_err, WebhookError::PayloadTooLarge);
        assert_eq!(cap_err.http_status(), 413);

        // Missing/invalid secret list runs constant-work non-prefixed dummy HMAC -> uniform SignatureMismatch.
        assert_eq!(
            verify_webhook_signature(&[], &header, body, ts, 300, MAX_WEBHOOK_BODY_BYTES),
            Err(WebhookError::SignatureMismatch)
        );
        assert_eq!(
            verify_webhook_signature(
                &["not_a_whsec"],
                &header,
                body,
                ts,
                300,
                MAX_WEBHOOK_BODY_BYTES
            ),
            Err(WebhookError::SignatureMismatch)
        );

        // Duplicate JSON keys rejected even if signed with valid secret.
        let dup_body = br#"{"event_id":"evt_1","event_id":"evt_2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}"#;
        let dup_header = build_webhook_signature_header(primary, ts, dup_body, None).unwrap();
        assert!(matches!(
            verifier.parse_event_at(&dup_header, dup_body, ts, false),
            Err(WebhookError::InvalidPayload(_))
        ));
    }

    #[test]
    fn round1_audit_webhook_regressions_crit02_high05_med01_med06() {
        let primary = "whsec_primary_audit_1";
        let rotated = "whsec_rotated_audit_2";
        let body = br#"{"event_id":"evt_audit_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}"#;
        let ts = 1_700_000_000i64;
        let body_len_str = body.len().to_string();
        let sig_primary = build_webhook_signature_header(primary, ts, body, None).unwrap();
        let sig_rotated = build_webhook_signature_header(rotated, ts, body, None).unwrap();
        let verifier = WebhookVerifier::new(primary).unwrap();

        // CRIT-02: CL + TE smuggling -> 400 InvalidFraming.
        let cl_te = verifier
            .verify_headers_at(
                [
                    ("Content-Length", body_len_str.as_str()),
                    ("Transfer-Encoding", "chunked"),
                    ("X-Webhook-Signature", sig_primary.as_str()),
                ],
                body,
                ts,
            )
            .unwrap_err();
        assert!(matches!(cl_te, WebhookError::InvalidFraming(_)));
        assert_eq!(cl_te.http_status(), 400);

        // CRIT-02: Duplicate/comma/non-chunked Transfer-Encoding -> 400 InvalidFraming.
        assert!(matches!(
            verifier.verify_headers_at(
                [
                    ("Transfer-Encoding", "chunked"),
                    ("Transfer-Encoding", "chunked"),
                    ("X-Webhook-Signature", sig_primary.as_str()),
                ],
                body,
                ts,
            ),
            Err(WebhookError::InvalidFraming(_))
        ));
        for bad_te in ["gzip, chunked", "identity", "gzip", ""] {
            assert!(
                matches!(
                    verifier.verify_headers_at(
                        [
                            ("Transfer-Encoding", bad_te),
                            ("X-Webhook-Signature", sig_primary.as_str()),
                        ],
                        body,
                        ts,
                    ),
                    Err(WebhookError::InvalidFraming(_))
                ),
                "expected InvalidFraming for Transfer-Encoding: {bad_te:?}"
            );
        }
        // Exact single "chunked" TE accepted.
        assert!(verifier
            .verify_headers_at(
                [
                    ("Transfer-Encoding", "chunked"),
                    ("X-Webhook-Signature", sig_primary.as_str()),
                ],
                body,
                ts,
            )
            .is_ok());

        // CRIT-02: Duplicate/non-canonical/mismatching Content-Length -> 400 InvalidFraming.
        assert!(matches!(
            verifier.verify_headers_at(
                [
                    ("Content-Length", body_len_str.as_str()),
                    ("Content-Length", body_len_str.as_str()),
                    ("X-Webhook-Signature", sig_primary.as_str()),
                ],
                body,
                ts,
            ),
            Err(WebhookError::InvalidFraming(_))
        ));
        for bad_cl in ["010", "10, 10", "-1", "+10", "abc", "", "999"] {
            assert!(
                matches!(
                    verifier.verify_headers_at(
                        [
                            ("Content-Length", bad_cl),
                            ("X-Webhook-Signature", sig_primary.as_str()),
                        ],
                        body,
                        ts,
                    ),
                    Err(WebhookError::InvalidFraming(_))
                ),
                "expected InvalidFraming for Content-Length: {bad_cl:?}"
            );
        }
        // Matching canonical Content-Length accepted.
        assert!(verifier
            .verify_headers_at(
                [
                    ("Content-Length", body_len_str.as_str()),
                    ("X-Webhook-Signature", sig_primary.as_str()),
                ],
                body,
                ts,
            )
            .is_ok());

        // CRIT-02: Declared Content-Length > max_body_bytes returns 413 PayloadTooLarge BEFORE 415/signature!
        let oversized_cl = (MAX_WEBHOOK_BODY_BYTES + 1).to_string();
        let err_413 = verifier
            .verify_headers_at(
                [
                    ("Content-Length", oversized_cl.as_str()),
                    ("Content-Encoding", "gzip"),
                    ("X-Webhook-Signature", "bad\x01"),
                ],
                body,
                ts,
            )
            .unwrap_err();
        assert_eq!(err_413, WebhookError::PayloadTooLarge);
        assert_eq!(err_413.http_status(), 413);

        // HIGH-05: Plural forbidden aliases rejected.
        for plural in ["X-Webhook-Signatures", "Webhook-Signatures"] {
            assert_eq!(
                extract_webhook_signature_header([
                    (plural, sig_primary.as_str()),
                    ("X-Webhook-Signature", sig_primary.as_str()),
                ]),
                Err(WebhookError::ForbiddenLegacyHeader)
            );
        }

        // HIGH-05: Content-Encoding checked BEFORE signature/other header values & rejects empty/dup.
        assert_eq!(
            verifier.verify_headers_at(
                [
                    ("Content-Encoding", "gzip"),
                    ("X-Webhook-Signature", "bad\x01"),
                ],
                body,
                ts,
            ),
            Err(WebhookError::UnsupportedContentEncoding)
        );
        for bad_ce in ["", "   ", "identity, identity"] {
            assert_eq!(
                verifier.verify_headers_at(
                    [
                        ("Content-Encoding", bad_ce),
                        ("X-Webhook-Signature", sig_primary.as_str()),
                    ],
                    body,
                    ts,
                ),
                Err(WebhookError::UnsupportedContentEncoding)
            );
        }
        assert_eq!(
            verifier.verify_headers_at(
                [
                    ("Content-Encoding", "identity"),
                    ("Content-Encoding", "identity"),
                    ("X-Webhook-Signature", sig_primary.as_str()),
                ],
                body,
                ts,
            ),
            Err(WebhookError::UnsupportedContentEncoding)
        );

        // MED-01: WebhookVerifier::from_optional fails closed uniformly with 401 SignatureMismatch.
        let v_missing_primary = WebhookVerifier::from_optional(None, Some(rotated));
        assert_eq!(
            v_missing_primary.verify_at(&sig_rotated, body, ts),
            Err(WebhookError::SignatureMismatch)
        );
        assert_eq!(
            v_missing_primary.verify_headers_at(
                [
                    ("Content-Encoding", "gzip"),
                    ("X-Webhook-Signature", sig_rotated.as_str()),
                ],
                body,
                ts,
            ),
            Err(WebhookError::UnsupportedContentEncoding)
        );
        assert!(v_missing_primary
            .clone()
            .with_previous_secret(rotated)
            .is_err());

        let v_bad_primary = WebhookVerifier::from_optional(Some("not_whsec"), Some(rotated));
        assert_eq!(
            v_bad_primary.verify_at(&sig_rotated, body, ts),
            Err(WebhookError::SignatureMismatch)
        );

        let v_bad_prev = WebhookVerifier::from_optional(Some(primary), Some("not_whsec"));
        assert_eq!(
            v_bad_prev.verify_at(&sig_primary, body, ts),
            Err(WebhookError::SignatureMismatch)
        );

        let v_both = WebhookVerifier::from_optional(Some(primary), Some(rotated));
        assert_eq!(
            v_both
                .verify_at(&sig_primary, body, ts)
                .unwrap()
                .matched_secret_index,
            0
        );
        assert_eq!(
            v_both
                .verify_at(&sig_rotated, body, ts)
                .unwrap()
                .matched_secret_index,
            1
        );

        // MED-06: Standalone decode_verified_webhook_event enforces 1 MiB cap, trimmed/control-free
        // event_id/event_type (including U+2028/U+2029), and occurred_at <= MAX_UNIX_TIMESTAMP_SECONDS.
        let big = vec![b' '; MAX_WEBHOOK_BODY_BYTES + 1];
        assert_eq!(
            decode_verified_webhook_event(&big, false),
            Err(WebhookError::PayloadTooLarge)
        );
        for bad_envelope in [
            br#"{"event_id":" evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}"#.to_vec(),
            br#"{"event_id":"evt_1 ","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}"#.to_vec(),
            "{\"event_id\":\"evt\\u20281\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{}}".as_bytes().to_vec(),
            "{\"event_id\":\"evt_1\",\"event_type\":\"invoice\\u2029paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{}}".as_bytes().to_vec(),
            format!(
                "{{\"event_id\":\"evt_1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":{},\"data\":{{}}}}",
                MAX_UNIX_TIMESTAMP_SECONDS + 1
            ).into_bytes(),
        ] {
            assert!(
                matches!(
                    decode_verified_webhook_event(&bad_envelope, false),
                    Err(WebhookError::InvalidPayload(_))
                ),
                "MED-06 expected InvalidPayload for {:?}",
                String::from_utf8_lossy(&bad_envelope)
            );
        }
    }

    #[test]
    fn round1_audit_signing_regressions_high04_low03() {
        let pay_test = ApiCredentials::new("pk_test_demo1", "sk_test_demo1").unwrap();
        let sk_live = ["sk_", "live_"].concat();

        // HIGH-04: Embedded credential prefixes in raw and percent-encoded paths rejected.
        let cred_paths = [
            format!("/v1/invoices/{sk_live}foreign99"),
            "/v1/invoices/whsec_leaked99".to_owned(),
            "/v1/invoices/wgt_token99".to_owned(),
            "/v1/invoices/%73%6b%5f%6c%69%76%65%5f%31".to_owned(),
        ];
        for bad_path in &cred_paths {
            assert!(
                matches!(
                    sign_request(&pay_test, "GET", bad_path, "", b"", 1_700_000_000),
                    Err(SigningError::EmbeddedCredential(_))
                ),
                "HIGH-04 expected EmbeddedCredential for {bad_path}"
            );
        }

        // Benign invoice IDs still sign cleanly.
        for ok_path in [
            "/v1/invoices/inv_orders_live_1",
            "/v1/invoices/orders_live_1",
            "/v1/invoices/task_live_1",
        ] {
            assert!(
                sign_request(&pay_test, "GET", ok_path, "", b"", 1_700_000_000).is_ok(),
                "HIGH-04 false positive on {ok_path}"
            );
        }

        // HIGH-04: /v1/time* and /v1/sandbox/time* rejected as UnsignedEndpointViolation.
        for time_path in [
            "/v1/time",
            "/v1/time/now",
            "/v1/time-sync",
            "/v1/sandbox/time",
            "/v1/sandbox/time/now",
            "/v1/%73%61%6e%64%62%6f%78/%74%69%6d%65",
        ] {
            assert_eq!(
                sign_request(&pay_test, "GET", time_path, "", b"", 1_700_000_000),
                Err(SigningError::UnsignedEndpointViolation),
                "HIGH-04 expected UnsignedEndpointViolation for {time_path}"
            );
        }

        // HIGH-04: validate_signer_base_url strict canonical host & loopback rules.
        assert_eq!(
            validate_signer_base_url("https://api.paymos.io", false).unwrap(),
            "https://api.paymos.io"
        );
        assert_eq!(
            validate_signer_base_url("https://api.paymos.io/", false).unwrap(),
            "https://api.paymos.io"
        );
        assert!(validate_signer_base_url("http://localhost:8080", false).is_err());
        assert!(validate_signer_base_url("http://127.0.0.1:8080", false).is_err());
        assert!(validate_signer_base_url("http://[::1]:8080", false).is_err());

        for (raw, expected) in [
            ("https://api.paymos.io", "https://api.paymos.io"),
            ("http://localhost", "http://localhost"),
            ("http://localhost:8080", "http://localhost:8080"),
            ("http://127.0.0.1", "http://127.0.0.1"),
            ("http://127.0.0.1:9000/", "http://127.0.0.1:9000"),
            ("http://127.255.0.1:8080", "http://127.255.0.1:8080"),
            ("http://[::1]", "http://[::1]"),
            ("http://[::1]:8080/", "http://[::1]:8080"),
        ] {
            assert_eq!(
                validate_signer_base_url(raw, true).unwrap(),
                expected,
                "expected valid loopback base URL for {raw}"
            );
        }

        for bad_url in [
            "http://127.0.0.01",
            "http://0177.0.0.1",
            "http://0x7f.0.0.1",
            "http://2130706433",
            "http://[::ffff:127.0.0.1]",
            "http://[0:0:0:0:0:0:0:1]",
            "http://user:pass@localhost:8080",
            "http://localhost:0",
            "http://localhost:08080",
            "http://localhost:65536",
            "http://localhost:8080?x=1",
            "http://localhost:8080#frag",
            "http://localhost:8080/v1",
            "https://localhost:8080",
            "https://api.paymos.io:443",
        ] {
            assert!(
                matches!(
                    validate_signer_base_url(bad_url, true),
                    Err(SigningError::InvalidBaseUrl(_))
                ),
                "HIGH-04 expected InvalidBaseUrl for {bad_url}"
            );
        }

        // LOW-03: parse_server_time size cap + duplicate-key rejection.
        assert!(
            parse_server_time(r#"{"server_time":1700000000,"server_time":1700000001}"#).is_err()
        );
        let oversized_time = format!(
            "{{\"server_time\":1700000000,\"pad\":\"{}\"}}",
            "a".repeat(5000)
        );
        assert!(parse_server_time(&oversized_time).is_err());
    }
}
