use std::time::Instant;

use yew_paymos::redactor::{
    contains_anchored_secret_prefix, contains_control_char, mask_key, redact_and_truncate,
    redact_secrets, sanitize_for_display, scrub_control_chars, PaymosRedactor,
    CHALLENGE_PARAM_NAMES, REDACTED,
};

#[test]
fn redacts_credentials_auth_headers_and_v1_hex_idempotently_without_false_positives() {
    let bearer = ["Bear", "er"].concat();
    let live_prefix = ["sk_", "live_"].concat();

    let cases: Vec<(String, Vec<&str>)> = vec![
        (
            format!("{bearer} eyJhbGciOiJIUzI1NiJ9.payload.sig99"),
            vec!["eyJhbGci"],
        ),
        (
            format!("{bearer}:eyJhbGciOiJIUzI1NiJ9.payload.sig99"),
            vec!["eyJhbGci"],
        ),
        (
            "Basic dXNlcjpwYXNzMTIz...".to_owned(),
            vec!["dXNlcjpwYXNzMTIz"],
        ),
        (
            "Token secret_tok_987654".to_owned(),
            vec!["secret_tok_987654"],
        ),
        (
            "HMAC-SHA256 pk_test_demo:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=".to_owned(),
            vec!["AS+pbf8"],
        ),
        (format!("{live_prefix}demo99!@#$ ok"), vec!["demo99"]),
        (
            "pk_test_demo123 rk_test_demo456 rs_test_demo789 whsec_demo000 wgt_demo111".to_owned(),
            vec!["demo123", "demo456", "demo789", "demo000", "demo111"],
        ),
        (format!("v1={}z", "c".repeat(64)), vec!["cccccccccccccccc"]),
    ];

    for (raw, needles) in cases {
        let out = redact_secrets(&raw, &[]);
        for needle in needles {
            assert!(!out.contains(needle), "leaked {needle} in {raw} -> {out}");
        }
        assert!(out.contains(REDACTED));
        assert_eq!(redact_secrets(&out, &[]), out, "not idempotent: {out}");
    }

    let benign = [
        "pk_test_****",
        "task_live_1",
        "orders_live_1",
        "inv_orders_live_1",
        "WWW-Authenticate: Basic realm=\"Paymos\"",
        "Basic realm=\"Paymos\", charset=\"UTF-8\"",
        "Basic realm=Paymos",
        &format!("{bearer} realm=\"Paymos\", error=\"invalid_token\""),
    ];
    for safe in benign {
        assert_eq!(redact_secrets(safe, &[]), safe, "false positive on: {safe}");
    }

    assert!(!contains_anchored_secret_prefix("task_live_1"));
    assert!(!contains_anchored_secret_prefix("orders_live_1"));
    assert!(!contains_anchored_secret_prefix("inv_orders_live_1"));
    assert!(contains_anchored_secret_prefix("foo_pk_test_1"));
    assert_eq!(mask_key("pk_test_abcdef"), "pk_test_****");
    assert_eq!(mask_key("ab\x00cd"), "(invalid)");
}

#[test]
fn wave51b_51c_quote_parity_contractions_backslash_depths_and_basic_bearer_challenges() {
    assert!(CHALLENGE_PARAM_NAMES.contains(&"realm"));
    let auth_hdr = ["Auth", "orization"].concat();
    let bearer = ["Bear", "er"].concat();

    let dbl_charset = serde_json::to_string("{\"h\":\"Basic charset=\"}").unwrap();
    let dbl_charset_inner = &dbl_charset[1..dbl_charset.len() - 1];

    let must_redact: Vec<(String, &str)> = vec![
        // Strict 1-2 letter English contractions: b'Basic realm='x' MUST redact!
        ("b'Basic realm='x'".to_owned(), "realm="),
        ("r'Basic realm='x'".to_owned(), "realm="),
        ("x'Basic realm='x'".to_owned(), "realm="),
        ("foo'Basic realm='x'".to_owned(), "realm="),
        // Quote-parity without requiring an outer unescaped quote
        (r#"log: a=\"Basic realm=\"ok\""#.to_owned(), "realm="),
        (r#"log: a=\\\"Basic realm=\\\"ok\\\""#.to_owned(), "realm="),
        // Single-'=' Base64 tokens inside quoted strings
        (format!("{{\"{auth_hdr}\":\"Basic charset=\"}}"), "charset="),
        (format!("{{\"{auth_hdr}\":\"Basic realm=\"}}"), "realm="),
        (format!("{{\"{auth_hdr}\":\"{bearer} error=\"}}"), "error="),
        ("msg=\"prefix Basic realm=\"next\"".to_owned(), "realm="),
        ("msg='don't leak Basic scope='next'".to_owned(), "scope="),
        (
            format!("{{\"{auth_hdr}\":\"Basic realm=\\\"unclosed\"}}"),
            "realm=",
        ),
        // Escaped \n inside JSON string MUST NOT reset quote parity
        ("{\"msg\":\"open\\nBasic charset=\"}".to_owned(), "charset="),
        // Double-JSON-escaped unclosed and single-'=' tokens
        (
            r#"{\"h\":\"Basic realm=\\\"unclosed\"}"#.to_owned(),
            "realm=",
        ),
        (dbl_charset_inner.to_owned(), "charset="),
        // Basic/bearer-only challenge preservation: NEVER exempt hmac or token!
        ("HMAC-SHA256 realm=\"secret:value\"".to_owned(), "realm="),
        (
            "HMAC-SHA256 realm=secret:sig123".to_owned(),
            "secret:sig123",
        ),
        ("Token realm=\"secret123\"".to_owned(), "realm="),
        ("Token realm=secret123".to_owned(), "secret123"),
        // Strict RFC 9110 tchar for unquoted challenge values (reject ':', '/', '=')
        ("Basic realm=user:pass123".to_owned(), "user:pass123"),
        ("Basic realm=abc/def123".to_owned(), "abc/def123"),
        ("Basic realm=YWJj=".to_owned(), "YWJj="),
    ];

    for (raw, needle) in must_redact {
        let out = redact_secrets(&raw, &[]);
        assert!(!out.contains(needle), "leaked {needle} in {raw} -> {out}");
        assert!(out.contains(REDACTED), "missing marker for {raw} -> {out}");
        assert_eq!(redact_secrets(&out, &[]), out, "not idempotent: {out}");
    }

    // Legitimate challenges, 1-2 letter contractions, plural possessives, double/triple JSON,
    // independent dquote/squote, and raw-newline-separated lines MUST be preserved.
    let lvl1 =
        serde_json::to_string(&serde_json::json!({ "h": "Basic realm=\"Paymos\"" })).unwrap();
    let dbl_raw = serde_json::to_string(&lvl1).unwrap();
    let dbl_challenge = &dbl_raw[1..dbl_raw.len() - 1];
    let tri_raw = serde_json::to_string(dbl_challenge).unwrap();
    let tri_challenge = &tri_raw[1..tri_raw.len() - 1];

    let must_preserve = [
        "WWW-Authenticate: Basic realm=\"Paymos\"",
        "Basic realm=\"Paymos\", charset=\"UTF-8\"",
        "Basic realm=Paymos",
        "Don't fail: Basic realm='Paymos'",
        "I'm ready: Basic realm='Paymos'",
        "we're here: Basic realm='Paymos'",
        "users' auth: Basic realm='Paymos'",
        "'single open: Basic realm=\"Paymos\"'",
        "{\"h\":\"Basic realm=\\\"Paymos\\\"\"}",
        dbl_challenge,
        tri_challenge,
        r#"path=\"C:\\\\\" Basic realm=\"Paymos\""#,
        "WARN: unclosed quote \"hello\nWWW-Authenticate: Basic realm=\"Paymos\"",
    ];

    for safe in must_preserve {
        assert_eq!(
            redact_secrets(safe, &[]),
            safe,
            "over-redacted valid text: {safe}"
        );
    }
}

#[test]
fn wave51b_51c_ansi_c1_bare_control_strip_2byte_esc_false_and_span_gap() {
    let bearer = ["Bear", "er"].concat();
    let splice_cases: Vec<(String, &str)> = vec![
        // 7-bit CSI, OSC (BEL & ST), nF ESC, 2-byte ESC
        ("err sk\x1b[31m_test_csi99 ok".to_owned(), "csi99"),
        (
            "err sk\x1b]0;title\x07_test_osc_bel99 ok".to_owned(),
            "osc_bel99",
        ),
        (
            "err sk\x1b]0;title\x1b\\_test_osc_st99 ok".to_owned(),
            "osc_st99",
        ),
        ("err sk_test_PART1\x1b(BPART2 ok".to_owned(), "PART2"),
        ("err sk\x1b=_test_twobyte99 ok".to_owned(), "twobyte99"),
        ("err sk\x1b>_test_twobyteGT99 ok".to_owned(), "twobyteGT99"),
        ("err sk\x1b7_test_twobyte799 ok".to_owned(), "twobyte799"),
        ("err sk\x1bc_test_twobyteC99 ok".to_owned(), "twobyteC99"),
        ("err sk\x1bM_test_twobyteM99 ok".to_owned(), "twobyteM99"),
        // strip_2byte_esc=false view catches bare ESC + CSI combined splice!
        ("s\x1bk\x1b[0m_test_SECRET99".to_owned(), "SECRET99"),
        ("err s\x1bk_test_bare_esc99 ok".to_owned(), "bare_esc99"),
        (
            "err \x1b]0;s\x1bk\x1b[0m_test_in_osc_combo99\x07 end".to_owned(),
            "in_osc_combo99",
        ),
        // 7-bit DCS / SOS / PM / APC
        ("err sk\x1bPfoo\x1b\\_test_dcs99 ok".to_owned(), "dcs99"),
        ("err sk\x1bXfoo\x1b\\_test_sos99 ok".to_owned(), "sos99"),
        ("err sk\x1b^foo\x1b\\_test_pm99 ok".to_owned(), "pm99"),
        ("err sk\x1b_foo\x1b\\_test_apc99 ok".to_owned(), "apc99"),
        // 8-bit C1 CSI (\u{009b}), OSC (\u{009d}), DCS (\u{0090}), SOS (\u{0098}), PM (\u{009e}), APC (\u{009f})
        ("err sk\u{009b}0m_test_c1csi99 ok".to_owned(), "c1csi99"),
        (
            "err sk\u{009d}0;title\u{009c}_test_c1osc99 ok".to_owned(),
            "c1osc99",
        ),
        (
            "err sk\u{0090}foo\u{009c}_test_c1dcs99 ok".to_owned(),
            "c1dcs99",
        ),
        (
            "err sk\u{0098}foo\u{009c}_test_c1sos99 ok".to_owned(),
            "c1sos99",
        ),
        (
            "err sk\u{009e}foo\u{009c}_test_c1pm99 ok".to_owned(),
            "c1pm99",
        ),
        (
            "err sk\u{009f}foo\u{009c}_test_c1apc99 ok".to_owned(),
            "c1apc99",
        ),
        // Bare-control view catches control/CSI-spliced secrets INSIDE terminated OSC/DCS/SOS/PM/APC!
        (
            "err \x1b]0;sk\x00_test_in_osc99\x07 end".to_owned(),
            "in_osc99",
        ),
        (
            "err \x1b]0;sk\x1b[31m_test_in_osc_csi99\x07 end".to_owned(),
            "in_osc_csi99",
        ),
        (
            "err \x1bPsk\x00_test_in_dcs99\x1b\\ end".to_owned(),
            "in_dcs99",
        ),
        (
            "err \x1bXsk\x00_test_in_sos99\x1b\\ end".to_owned(),
            "in_sos99",
        ),
        (
            "err \x1b^sk\x00_test_in_pm99\x1b\\ end".to_owned(),
            "in_pm99",
        ),
        (
            "err \x1b_sk\x00_test_in_apc99\x1b\\ end".to_owned(),
            "in_apc99",
        ),
        (
            "err \u{009d}0;sk\x00_test_in_c1osc99\u{009c} end".to_owned(),
            "in_c1osc99",
        ),
        (
            "err \u{0090}sk\x00_test_in_c1dcs99\u{009c} end".to_owned(),
            "in_c1dcs99",
        ),
        // Combined prefix-gluing + mid-token splice via stripped-span gap orig_start[i] > orig_end[i-1]
        (
            "key\x00sk\x1b[31m_test_COMBO99\x1b[0m".to_owned(),
            "COMBO99",
        ),
        (
            "err1\u{009b}31msk\x00_test_C1COMBO99\u{009b}0m".to_owned(),
            "C1COMBO99",
        ),
        (
            format!("auth\x1b[31m{bearer} eyJhbGciOiJIUzI1NiJ9.\x00payload.sig99\x1b[0m"),
            "eyJhbGci",
        ),
        // Unterminated OSC must never swallow trailing secrets
        (
            "\x1b]0;unterminated sk_test_UNTERM99 tail".to_owned(),
            "UNTERM99",
        ),
    ];

    for (raw, needle) in splice_cases {
        let red = redact_secrets(&raw, &[]);
        assert!(
            !red.contains(needle),
            "redact_secrets leaked {needle} in {raw:?} -> {red:?}"
        );
        assert!(red.contains(REDACTED));

        let disp = sanitize_for_display(&raw, &[]);
        assert!(
            !disp.contains(needle),
            "sanitize_for_display leaked {needle} in {raw:?} -> {disp:?}"
        );
        assert!(!contains_control_char(&disp));
    }

    // Deep >6 escape nesting fails closed to [REDACTED].
    let nested7 = format!("%25{}73k_test_deep", "25".repeat(6));
    assert_eq!(redact_secrets(&nested7, &[]), REDACTED);

    // redact_and_truncate never splits [REDACTED] or multi-byte UTF-8.
    let trunc = redact_and_truncate("prefix sk_test_secret!@# suffix", 14, &[]);
    assert!(trunc.len() <= 14);
    assert!(!trunc.contains("secret"));
    assert!(!trunc.contains("[REDAC") || trunc.contains(REDACTED));

    let utf8_trunc = redact_and_truncate("Привет мир 🚀 checkout", 15, &[]);
    assert!(utf8_trunc.len() <= 15);
    assert!(utf8_trunc.ends_with("..."));
}

#[test]
fn wave51b_51c_strict_linear_watermarks_and_aho_corasick_explicit_variants() {
    let dos_payloads = [
        "\x1b]".repeat(25_000),
        format!("{}\x07", "\x1b]".repeat(25_000)),
        format!("{}\x1b\\", "\x1b]".repeat(25_000)),
        "\u{009d}".repeat(25_000),
        format!("{}\u{009c}", "\u{009d}".repeat(25_000)),
        "\x1bP".repeat(25_000),
        format!("{}\u{009c}", "\u{0090}".repeat(25_000)),
        format!("{}=\"", "Basic+foo!+".repeat(8_000)),
    ];

    for payload in &dos_payloads {
        let t0 = Instant::now();
        let _ = scrub_control_chars(payload);
        let dt_scrub = t0.elapsed();
        assert!(
            dt_scrub.as_millis() < 100,
            "scrub_control_chars took {:?} (>= 100ms)",
            dt_scrub
        );

        let t1 = Instant::now();
        let _ = redact_secrets(payload, &[]);
        let dt_redact = t1.elapsed();
        assert!(
            dt_redact.as_millis() < 100,
            "redact_secrets took {:?} (>= 100ms)",
            dt_redact
        );
    }

    // Explicit secret newline & whitespace variants (\r, \r\n, \n, 1-space, 2-space).
    let multiline_lf = "secret_lineA\nsecret_lineB";
    let multiline_crlf = "secret_lineC\r\nsecret_lineD";
    let multiline_cr = "secret_lineE\rsecret_lineF";
    assert_eq!(
        redact_secrets("log secret_lineA\r\nsecret_lineB end", &[multiline_lf]),
        "log [REDACTED] end"
    );
    assert_eq!(
        redact_secrets("log secret_lineA\rsecret_lineB end", &[multiline_lf]),
        "log [REDACTED] end"
    );
    assert_eq!(
        redact_secrets("log secret_lineA secret_lineB end", &[multiline_lf]),
        "log [REDACTED] end"
    );
    assert_eq!(
        redact_secrets("log secret_lineA  secret_lineB end", &[multiline_lf]),
        "log [REDACTED] end"
    );
    assert_eq!(
        redact_secrets("log secret_lineC\nsecret_lineD end", &[multiline_crlf]),
        "log [REDACTED] end"
    );
    assert_eq!(
        redact_secrets("log secret_lineE\nsecret_lineF end", &[multiline_cr]),
        "log [REDACTED] end"
    );
    assert_eq!(
        sanitize_for_display("log secret_lineC\r\nsecret_lineD end", &[multiline_crlf]),
        "log [REDACTED] end"
    );

    // Reusable PaymosRedactor O(N) performance with 200 distinct explicit secrets.
    let owned_secrets: Vec<String> = (0..200)
        .map(|i| format!("explicit_secret_token_{i:04}"))
        .collect();
    let secret_refs: Vec<&str> = owned_secrets.iter().map(String::as_str).collect();
    let redactor = PaymosRedactor::with_secrets(&secret_refs);
    let haystack = format!(
        "{} {} tail",
        "log line ok ".repeat(2_000),
        owned_secrets[199]
    );

    let t2 = Instant::now();
    let out = redactor.redact(&haystack);
    let dt = t2.elapsed();
    assert!(!out.contains(&owned_secrets[199]));
    assert!(out.contains(REDACTED));
    assert!(dt.as_millis() < 100, "Aho-Corasick took {:?}", dt);
}

#[test]
fn round1_audit_regressions_crit01_high01_high02_high03_med02_low04() {
    // CRIT-01: Bare \x1b + terminated OSC/DCS/SOS/PM/APC (7-bit, 8-bit C1, and percent-encoded).
    let crit01_cases = [
        ("s\x1bk\x1b]0;hi\x07_test_BAREOSC99", "BAREOSC99"),
        ("s\x1bk\x1b]0;hi\x1b\\_test_BAREOSCST99", "BAREOSCST99"),
        ("s\x1bk\u{009d}0;hi\u{009c}_test_BAREC1OSC99", "BAREC1OSC99"),
        ("s\x1bk\x1bPfoo\x1b\\_test_BAREDCS99", "BAREDCS99"),
        ("s\x1bk\u{0090}foo\u{009c}_test_BAREC1DCS99", "BAREC1DCS99"),
        ("s\x1bk\x1bXfoo\x1b\\_test_BARESOS99", "BARESOS99"),
        ("s\x1bk\x1b^foo\x1b\\_test_BAREPM99", "BAREPM99"),
        ("s\x1bk\x1b_foo\x1b\\_test_BAREAPC99", "BAREAPC99"),
        ("s%1bk%C2%9D0;hi%C2%9C_test_BAREENC99", "BAREENC99"),
    ];
    for (raw, needle) in crit01_cases {
        let red = redact_secrets(raw, &[]);
        assert!(
            !red.contains(needle),
            "CRIT-01 redact_secrets leaked {needle} in {raw:?} -> {red:?}"
        );
        assert!(red.contains(REDACTED));

        let disp = sanitize_for_display(raw, &[]);
        assert!(
            !disp.contains(needle),
            "CRIT-01 sanitize_for_display leaked {needle} in {raw:?} -> {disp:?}"
        );
        assert!(!contains_control_char(&disp));
    }

    // HIGH-01: Scoped quote-nesting stack in QuoteParityTracker (all 6 PoCs).
    for (raw, needle) in [
        ("{\"note\":\"5'\"} msg='Basic realm='x'", "realm="),
        ("msg='5\"' \"Auth: Basic realm=\"ok\" \"x\"", "realm="),
        ("msg=\"a'Basic realm='x'\"", "realm="),
    ] {
        let out = redact_secrets(raw, &[]);
        assert!(
            !out.contains(needle),
            "HIGH-01 leaked {needle} in {raw} -> {out}"
        );
        assert!(out.contains(REDACTED));
        assert_eq!(redact_secrets(&out, &[]), out);
    }
    for safe in [
        "{\"note\":\"5'\"} Basic realm='Paymos'",
        "msg='5\"' Basic realm=\"Paymos\"",
        "'single open: Basic realm=\"Paymos\"'",
    ] {
        assert_eq!(
            redact_secrets(safe, &[]),
            safe,
            "HIGH-01 over-redacted {safe}"
        );
    }

    // HIGH-02: Strict mid-word English contraction suffixes only.
    for (raw, needle) in [
        ("msg'ok Basic realm='x'", "realm="),
        ("sql'id Basic realm='x'", "realm="),
        ("a'm Basic realm='x'", "realm="),
    ] {
        let out = redact_secrets(raw, &[]);
        assert!(
            !out.contains(needle),
            "HIGH-02 leaked {needle} in {raw} -> {out}"
        );
        assert!(out.contains(REDACTED));
    }
    for safe in [
        "o'clock: Basic realm='Paymos'",
        "I'll check: Basic realm='Paymos'",
        "we've verified: Basic realm='Paymos'",
        "they'd see: Basic realm='Paymos'",
    ] {
        assert_eq!(
            redact_secrets(safe, &[]),
            safe,
            "HIGH-02 over-redacted {safe}"
        );
    }

    // HIGH-03: redact_and_truncate post-concatenation re-redaction (all 3 PoCs).
    let p1 = redact_and_truncate("token1234567890", 11, &["token123..."]);
    assert_ne!(p1, "token123...");
    assert!(p1.len() <= 11);
    assert_eq!(p1, REDACTED);

    let p1_small = redact_and_truncate("token1234567890", 9, &["token1..."]);
    assert_ne!(p1_small, "token1...");
    assert!(p1_small.len() <= 9);
    assert_eq!(p1_small, "");

    let p2 = redact_and_truncate("pk_test_   hello world", 11, &[]);
    assert!(!p2.contains("pk_test_"));
    assert!(p2.len() <= 11);
    assert_eq!(redact_secrets(&p2, &[]), p2);

    let p3_15 = redact_and_truncate("Basic realm=\"Paymos\" more", 15, &[]);
    assert!(p3_15.len() <= 15);
    assert_eq!(redact_secrets(&p3_15, &[]), p3_15);

    let p3_16 = redact_and_truncate("Basic realm=\"Paymos\" more", 16, &[]);
    assert!(p3_16.len() <= 16);
    assert_eq!(redact_secrets(&p3_16, &[]), p3_16);

    // MED-02: Bare 3-char credential prefixes caught by contains_anchored_secret_prefix.
    for bare in ["pk_", "rk_", "sk_", "rs_", "foo_pk_", "bar-sk_"] {
        assert!(
            contains_anchored_secret_prefix(bare),
            "MED-02 missed bare prefix {bare:?}"
        );
    }
    assert!(!contains_anchored_secret_prefix("task_"));
    assert!(!contains_anchored_secret_prefix("orders_live_1"));
    assert!(!contains_anchored_secret_prefix("inv_orders_live_1"));

    // LOW-04: Odd backslash runs > 3 close matching double-escaped quote frame.
    let deep_bs = r#"path=\\\"C:\\\\\\\\\\\" Basic realm=\\\"Paymos\\\""#;
    assert_eq!(redact_secrets(deep_bs, &[]), deep_bs);
}
