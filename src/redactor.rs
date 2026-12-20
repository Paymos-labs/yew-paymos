//! Strictly `O(N)` fail-closed secret redactor, key masker, and ECMA-48 ANSI/control
//! scrubber (`PaymosRedactor`).
//!
//! Security invariants:
//! - Strictly linear-time `O(N)` scanners with zero regex backtracking.
//! - Monotonic `MonotonicTermScanner` watermarks guarantee `O(N)` performance on
//!   adversarial 7-bit and 8-bit C1 CSI, OSC, DCS/SOS/PM/APC, nF ESC, and 2-byte ESC floods.
//! - Six control-stripped views per escape-decoded pass:
//!   1. ANSI-only stripped (preserves C0/newlines for control-bearing explicit secrets)
//!   2. Full control stripped (`strip_2byte_esc = true`, ANSI + C0/DEL/C1 + `U+2028`/`U+2029`)
//!   3. Full control stripped (`strip_2byte_esc = false`, strips terminated OSC/DCS/SOS/PM/APC
//!      and CSI while preserving characters after bare `\x1b`, catching `s\x1bk\x1b]0;hi\x07_test_*`)
//!   4. Bare-control view (`strip_2byte_esc = true`): strips CSI/nF/2-byte ESC and
//!      control-string introducers & ST WITHOUT swallowing terminated OSC/DCS/SOS/PM/APC bodies
//!   5. Bare-control view (`strip_2byte_esc = false`): strips CSI/nF/control-string
//!      introducers & ST and bare ESC without consuming the following character, catching
//!      splices such as `s\x1bk\x1b[0m_test_SECRET99`
//!   6. Single-char control view (strips only lone C0/DEL/C1 controls)
//! - Stripped-span gap `orig_starts[i] > orig_ends[i - 1]` catches combined prefix-gluing
//!   and mid-token splices without false positives on `task_live_1`, `orders_live_1`, or
//!   `inv_orders_live_1`.
//! - Independent `open_dquote` / `open_squote` parity tracking keyed by exact raw escape
//!   span length without requiring an outer unescaped quote, strict 1–2 letter English
//!   contractions + plural possessives (`b'Basic realm='x'` redacts), odd/even backslash
//!   run depths (`\"` vs `\\\"` vs `\\\\\\\"`), raw-only newline reset, and RFC 9110
//!   challenge-parameter preservation restricted strictly to `basic` and `bearer`.
//! - `O(N)` Aho-Corasick explicit secret matcher expanding `\r`, `\r\n`, `\n`, 1-space,
//!   2-space, JSON-escaped, `\/`, percent-encoded, and control-scrubbed variants.
//! - Fails closed to `"[REDACTED]"` on deeply nested escape evasion (`> 6` passes) or any
//!   residual sensitive span on post-redaction verification.

use std::collections::{HashMap, HashSet, VecDeque};

/// Canonical replacement sentinel emitted for redacted secrets.
pub const REDACTED: &str = "[REDACTED]";

/// Minimum length of a caller-supplied explicit secret accepted by [`PaymosRedactor`].
pub const MIN_EXPLICIT_SECRET_LENGTH: usize = 6;

/// Maximum multi-pass escape decoding depth before failing closed to [`REDACTED`].
pub const MAX_DECODE_PASSES: usize = 6;

/// Canonical Paymos credential prefixes redacted automatically.
pub const CREDENTIAL_PREFIXES: [&str; 10] = [
    "pk_live_", "pk_test_", "rk_live_", "rk_test_", "sk_live_", "sk_test_", "rs_live_", "rs_test_",
    "whsec_", "wgt_",
];

const SHORT_ANCHORED_PREFIXES: [&str; 6] = ["pk_", "rk_", "sk_", "rs_", "whsec_", "wgt_"];

/// RFC 9110 challenge parameter names eligible for preservation under `basic` / `bearer`.
pub const CHALLENGE_PARAM_NAMES: [&str; 6] = [
    "realm",
    "charset",
    "error",
    "error_description",
    "error_uri",
    "scope",
];

const MAX_CHALLENGE_PARAM_LEN: usize = 17;
const MAX_CHALLENGE_VALUE_LEN: usize = 128;
const MAX_CONTROL_STRING_LEN: usize = 4_096;
const MAX_ESC_NF_INTERMEDIATES: usize = 16;

const AUTH_PROSE_STOPWORDS: [&str; 39] = [
    "authentication",
    "authorization",
    "basic",
    "bearer",
    "credentials",
    "credential",
    "token",
    "tokens",
    "header",
    "headers",
    "scheme",
    "signature",
    "signing",
    "secret",
    "verification",
    "digest",
    "validation",
    "setup",
    "mode",
    "access",
    "auth",
    "request",
    "payload",
    "mismatch",
    "missing",
    "invalid",
    "required",
    "failed",
    "error",
    "paymos",
    "expired",
    "revoked",
    "refreshed",
    "format",
    "type",
    "prefix",
    "length",
    "status",
    "redacted",
];

const REDACTED_CHARS: [char; 10] = ['[', 'R', 'E', 'D', 'A', 'C', 'T', 'E', 'D', ']'];

#[derive(Clone, Debug)]
struct MappedView {
    chars: Vec<char>,
    orig_starts: Vec<usize>,
    orig_ends: Vec<usize>,
}

impl MappedView {
    fn from_str(input: &str) -> Self {
        let mut chars = Vec::with_capacity(input.len());
        let mut orig_starts = Vec::with_capacity(input.len());
        let mut orig_ends = Vec::with_capacity(input.len());
        for (byte_idx, ch) in input.char_indices() {
            chars.push(ch);
            orig_starts.push(byte_idx);
            orig_ends.push(byte_idx + ch.len_utf8());
        }
        Self {
            chars,
            orig_starts,
            orig_ends,
        }
    }

    fn as_string(&self) -> String {
        self.chars.iter().collect()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Span {
    start: usize,
    end: usize,
}

/// Strictly `O(N)` monotonic watermark scanner for bounded OSC (BEL / 7-bit ST / C1 ST)
/// and DCS/SOS/PM/APC (7-bit ST / C1 ST) control strings.
struct MonotonicTermScanner {
    allow_bel: bool,
    found_start: Option<usize>,
    found_end: usize,
    abort_at: Option<usize>,
    scanned_until: usize,
}

impl MonotonicTermScanner {
    const fn new(allow_bel: bool) -> Self {
        Self {
            allow_bel,
            found_start: None,
            found_end: 0,
            abort_at: None,
            scanned_until: 0,
        }
    }

    fn find_end(&mut self, chars: &[char], content_start: usize) -> Option<usize> {
        let len = chars.len();
        if let Some(fs) = self.found_start {
            if fs >= content_start {
                return if fs - content_start <= MAX_CONTROL_STRING_LEN {
                    Some(self.found_end)
                } else {
                    None
                };
            }
        }
        if let Some(ab) = self.abort_at {
            if content_start < ab {
                return None;
            }
        }

        let limit = len.min(content_start.saturating_add(MAX_CONTROL_STRING_LEN));
        let mut j = content_start.max(self.scanned_until);
        while j < limit {
            let code = chars[j] as u32;
            if code == 0x9c || (self.allow_bel && code == 0x07) {
                self.found_start = Some(j);
                self.found_end = j + 1;
                self.scanned_until = self.found_end;
                return Some(self.found_end);
            }
            if code == 0x1b {
                if j + 1 < len && chars[j + 1] == '\\' {
                    self.found_start = Some(j);
                    self.found_end = j + 2;
                    self.scanned_until = self.found_end;
                    return Some(self.found_end);
                }
                self.abort_at = Some(j);
                self.scanned_until = j + 1;
                return None;
            }
            if code == 0x0a || code == 0x0d || code == 0x9b || is_c1_control_string_introducer(code)
            {
                self.abort_at = Some(j);
                self.scanned_until = j + 1;
                return None;
            }
            j += 1;
        }

        if j == len {
            self.abort_at = Some(len);
            self.scanned_until = len;
        } else {
            self.scanned_until = j;
        }
        None
    }
}

const fn hex_value_char(ch: char) -> Option<u32> {
    match ch {
        '0'..='9' => Some((ch as u32) - ('0' as u32)),
        'A'..='F' => Some((ch as u32) - ('A' as u32) + 10),
        'a'..='f' => Some((ch as u32) - ('a' as u32) + 10),
        _ => None,
    }
}

const fn is_hex_char(ch: char) -> bool {
    hex_value_char(ch).is_some()
}

const fn is_ascii_space_char(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c')
}

const fn is_auth_separator(ch: char) -> bool {
    is_ascii_space_char(ch) || ch == '+'
}

const fn is_credential_delimiter(ch: char) -> bool {
    matches!(
        ch,
        '"' | '\'' | '`' | '<' | '>' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '\\' | '&'
    )
}

const fn is_credential_body_char(ch: char) -> bool {
    let code = ch as u32;
    code > 0x20 && code < 0x7f && !is_credential_delimiter(ch)
}

const fn is_basic_token_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=' | ':' | '-' | '_')
}

const fn is_rfc9110_tchar(ch: char) -> bool {
    ch.is_ascii_alphanumeric()
        || matches!(
            ch,
            '!' | '#'
                | '$'
                | '%'
                | '&'
                | '\''
                | '*'
                | '+'
                | '-'
                | '.'
                | '^'
                | '_'
                | '`'
                | '|'
                | '~'
        )
}

const fn is_disallowed_control_code(code: u32) -> bool {
    code <= 0x1f || (code >= 0x7f && code <= 0x9f) || code == 0x2028 || code == 0x2029
}

const fn is_c1_control_string_introducer(code: u32) -> bool {
    matches!(code, 0x90 | 0x98 | 0x9d | 0x9e | 0x9f)
}

const fn is_ansi_introducer_code(code: u32) -> bool {
    code == 0x1b || code == 0x9b || is_c1_control_string_introducer(code)
}

const fn is_7bit_st_control_string_char(ch: char) -> bool {
    matches!(ch, 'P' | 'X' | '^' | '_')
}

const fn is_challenge_value_bad_start(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '\t'
            | '\n'
            | '\r'
            | ','
            | ';'
            | ':'
            | '}'
            | ']'
            | ')'
            | '"'
            | '\''
            | '\\'
            | '<'
            | '>'
            | '&'
    )
}

const fn is_challenge_after_close_ok(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '\t' | '\n' | '\r' | ',' | ';' | ')' | ']' | '}' | '"' | '\'' | '<'
    )
}

const fn is_after_string_closing_char(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '\t' | '\n' | '\r' | ',' | ';' | ':' | ')' | ']' | '}' | '>'
    )
}

fn starts_with_ascii_ci_chars(chars: &[char], offset: usize, target_lower: &str) -> bool {
    let t_bytes = target_lower.as_bytes();
    if offset + t_bytes.len() > chars.len() {
        return false;
    }
    for (k, &tb) in t_bytes.iter().enumerate() {
        let ch = chars[offset + k];
        if !ch.is_ascii() || (ch as u8).to_ascii_lowercase() != tb {
            return false;
        }
    }
    true
}

fn starts_with_redacted_chars(chars: &[char], offset: usize) -> bool {
    offset + REDACTED_CHARS.len() <= chars.len()
        && chars[offset..offset + REDACTED_CHARS.len()] == REDACTED_CHARS
}

fn has_ansi_introducer(chars: &[char]) -> bool {
    chars.iter().any(|&ch| is_ansi_introducer_code(ch as u32))
}

fn needs_control_scrub(chars: &[char]) -> bool {
    chars
        .iter()
        .any(|&ch| is_disallowed_control_code(ch as u32))
}

/// Returns `true` if `value` contains any C0 control (`0x00..=0x1F`), DEL (`0x7F`),
/// C1 control (`U+0080..=U+009F`), or Unicode line/paragraph separator (`U+2028`/`U+2029`).
#[must_use]
pub fn contains_control_char(value: &str) -> bool {
    value
        .chars()
        .any(|ch| is_disallowed_control_code(ch as u32))
}

/// Returns `true` if `value` contains a separator-anchored Paymos credential prefix
/// (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`), while allowing benign identifiers
/// such as `task_live_1`, `orders_live_1`, and `inv_orders_live_1`.
#[must_use]
pub fn contains_anchored_secret_prefix(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 3 {
        return false;
    }
    for i in 0..bytes.len() {
        if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
            continue;
        }
        let b0 = bytes[i].to_ascii_lowercase();
        if !matches!(b0, b'p' | b'r' | b's' | b'w') {
            continue;
        }
        for prefix in SHORT_ANCHORED_PREFIXES {
            let pbytes = prefix.as_bytes();
            if i + pbytes.len() <= bytes.len()
                && bytes[i..i + pbytes.len()].eq_ignore_ascii_case(pbytes)
            {
                return true;
            }
        }
    }
    false
}

/// Returns a log-safe masked representation of a Paymos key (e.g. `pk_test_****`).
#[must_use]
pub fn mask_key(key: &str) -> String {
    if key.trim().is_empty() {
        return "(not configured)".to_owned();
    }
    if contains_control_char(key) {
        return "(invalid)".to_owned();
    }
    let scrubbed = scrub_control_chars(key);
    let trimmed = scrubbed.trim();
    if trimmed.is_empty() {
        return "(not configured)".to_owned();
    }
    for prefix in CREDENTIAL_PREFIXES {
        if trimmed.len() >= prefix.len()
            && trimmed.is_char_boundary(prefix.len())
            && trimmed[..prefix.len()].eq_ignore_ascii_case(prefix)
        {
            return format!("{}****", &trimmed[..prefix.len()]);
        }
    }
    let prefix_chars: String = trimmed.chars().take(4).collect();
    if trimmed.chars().count() <= 4 {
        "****".to_owned()
    } else {
        format!("{prefix_chars}****")
    }
}

fn match_csi_tail_end(chars: &[char], start: usize) -> Option<usize> {
    let len = chars.len();
    let mut j = start;
    while j < len {
        let c = chars[j] as u32;
        if (0x30..=0x3f).contains(&c) {
            j += 1;
        } else {
            break;
        }
    }
    while j < len {
        let c = chars[j] as u32;
        if (0x20..=0x2f).contains(&c) {
            j += 1;
        } else {
            break;
        }
    }
    if j < len {
        let c = chars[j] as u32;
        if (0x40..=0x7e).contains(&c) {
            return Some(j + 1);
        }
    }
    None
}

fn match_esc_or_c1_sequence_end(
    chars: &[char],
    i: usize,
    osc_scanner: &mut MonotonicTermScanner,
    st_scanner: &mut MonotonicTermScanner,
    strip_2byte_esc: bool,
) -> Option<usize> {
    let len = chars.len();
    let code = chars[i] as u32;

    if code == 0x9b {
        return match_csi_tail_end(chars, i + 1);
    }
    if code == 0x9d {
        return osc_scanner.find_end(chars, i + 1);
    }
    if is_c1_control_string_introducer(code) {
        return st_scanner.find_end(chars, i + 1);
    }
    if code != 0x1b || i + 1 >= len {
        return None;
    }

    let next = chars[i + 1];
    let next_code = next as u32;

    if next == '[' {
        if starts_with_redacted_chars(chars, i + 1) {
            return None;
        }
        return match_csi_tail_end(chars, i + 2);
    }
    if next == ']' {
        return osc_scanner.find_end(chars, i + 2);
    }
    if is_7bit_st_control_string_char(next) {
        return st_scanner.find_end(chars, i + 2);
    }
    if next == '\\' {
        return Some(i + 2);
    }
    if (0x20..=0x2f).contains(&next_code) {
        let mut j = i + 1;
        let limit = len.min(i + 1 + MAX_ESC_NF_INTERMEDIATES);
        while j < limit {
            let c = chars[j] as u32;
            if (0x20..=0x2f).contains(&c) {
                j += 1;
            } else {
                break;
            }
        }
        if j > i + 1 && j < len {
            let final_code = chars[j] as u32;
            if (0x30..=0x7e).contains(&final_code) {
                return Some(j + 1);
            }
        }
        return None;
    }
    if strip_2byte_esc && (0x30..=0x7e).contains(&next_code) {
        return Some(i + 2);
    }
    None
}

/// Strips 7-bit and 8-bit C1 ANSI CSI, OSC, DCS/SOS/PM/APC, nF ESC, 2-byte ESC,
/// and C0/DEL/C1 controls in strict `O(N)` time.
///
/// Unterminated sequences strip only the introducer so trailing text is never swallowed.
#[must_use]
pub fn scrub_control_chars(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = text.chars().collect();
    let len = chars.len();
    let mut out = String::with_capacity(text.len());
    let mut osc_scanner = MonotonicTermScanner::new(true);
    let mut st_scanner = MonotonicTermScanner::new(false);

    let mut i = 0;
    while i < len {
        let code = chars[i] as u32;
        if is_ansi_introducer_code(code) {
            i = match_esc_or_c1_sequence_end(&chars, i, &mut osc_scanner, &mut st_scanner, true)
                .unwrap_or(i + 1);
            continue;
        }
        if matches!(code, 0x0d | 0x0a | 0x09 | 0x2028 | 0x2029) {
            out.push(' ');
        } else if !is_disallowed_control_code(code) {
            out.push(chars[i]);
        }
        i += 1;
    }
    out
}

fn build_ansi_only_stripped_view(view: &MappedView) -> Option<MappedView> {
    let s = &view.chars;
    let len = s.len();
    let mut out_chars = Vec::with_capacity(len);
    let mut out_starts = Vec::with_capacity(len);
    let mut out_ends = Vec::with_capacity(len);
    let mut osc_scanner = MonotonicTermScanner::new(true);
    let mut st_scanner = MonotonicTermScanner::new(false);
    let mut changed = false;

    let mut i = 0;
    while i < len {
        let code = s[i] as u32;
        if is_ansi_introducer_code(code) {
            changed = true;
            i = match_esc_or_c1_sequence_end(s, i, &mut osc_scanner, &mut st_scanner, true)
                .unwrap_or(i + 1);
            continue;
        }
        out_chars.push(s[i]);
        out_starts.push(view.orig_starts[i]);
        out_ends.push(view.orig_ends[i]);
        i += 1;
    }
    if changed {
        Some(MappedView {
            chars: out_chars,
            orig_starts: out_starts,
            orig_ends: out_ends,
        })
    } else {
        None
    }
}

fn build_full_control_stripped_view_with_2byte(
    view: &MappedView,
    strip_2byte_esc: bool,
) -> Option<MappedView> {
    let s = &view.chars;
    let len = s.len();
    let mut out_chars = Vec::with_capacity(len);
    let mut out_starts = Vec::with_capacity(len);
    let mut out_ends = Vec::with_capacity(len);
    let mut osc_scanner = MonotonicTermScanner::new(true);
    let mut st_scanner = MonotonicTermScanner::new(false);
    let mut changed = false;

    let mut i = 0;
    while i < len {
        let code = s[i] as u32;
        if is_ansi_introducer_code(code) {
            changed = true;
            i = match_esc_or_c1_sequence_end(
                s,
                i,
                &mut osc_scanner,
                &mut st_scanner,
                strip_2byte_esc,
            )
            .unwrap_or(i + 1);
            continue;
        }
        if matches!(code, 0x0d | 0x0a | 0x09 | 0x2028 | 0x2029) {
            changed = true;
            out_chars.push(' ');
            out_starts.push(view.orig_starts[i]);
            out_ends.push(view.orig_ends[i]);
        } else if !is_disallowed_control_code(code) {
            out_chars.push(s[i]);
            out_starts.push(view.orig_starts[i]);
            out_ends.push(view.orig_ends[i]);
        } else {
            changed = true;
        }
        i += 1;
    }
    if changed {
        Some(MappedView {
            chars: out_chars,
            orig_starts: out_starts,
            orig_ends: out_ends,
        })
    } else {
        None
    }
}

/// Bare-control view: strips CSI (`\x1b[`, `\u{009b}`), nF ESC, optional 2-byte ESC,
/// and control-string introducers & ST (`\x1b]`, `\x1bP`, `\x1bX`, `\x1b^`, `\x1b_`,
/// `\x1b\\`, C1 controls) WITHOUT swallowing terminated OSC/DCS/SOS/PM/APC bodies.
///
/// Setting `strip_2byte_esc = false` preserves the character following a bare `\x1b`
/// while still stripping CSI sequences, catching splices like `s\x1bk\x1b[0m_test_SECRET99`.
fn build_bare_control_stripped_view(
    view: &MappedView,
    strip_2byte_esc: bool,
) -> Option<MappedView> {
    let s = &view.chars;
    let len = s.len();
    let mut out_chars = Vec::with_capacity(len);
    let mut out_starts = Vec::with_capacity(len);
    let mut out_ends = Vec::with_capacity(len);
    let mut changed = false;

    let mut i = 0;
    while i < len {
        let code = s[i] as u32;
        if code == 0x1b {
            changed = true;
            if i + 1 >= len {
                i += 1;
                continue;
            }
            let next = s[i + 1];
            let next_code = next as u32;
            if next == '[' {
                if starts_with_redacted_chars(s, i + 1) {
                    i += 1;
                    continue;
                }
                i = match_csi_tail_end(s, i + 2).unwrap_or(i + 1);
                continue;
            }
            if next == ']' || next == '\\' || is_7bit_st_control_string_char(next) {
                i += 2;
                continue;
            }
            if (0x20..=0x2f).contains(&next_code) {
                let mut j = i + 1;
                let limit = len.min(i + 1 + MAX_ESC_NF_INTERMEDIATES);
                while j < limit && (0x20..=0x2f).contains(&(s[j] as u32)) {
                    j += 1;
                }
                if j > i + 1 && j < len && (0x30..=0x7e).contains(&(s[j] as u32)) {
                    i = j + 1;
                    continue;
                }
                i += 1;
                continue;
            }
            if strip_2byte_esc && (0x30..=0x7e).contains(&next_code) {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if code == 0x9b {
            changed = true;
            i = match_csi_tail_end(s, i + 1).unwrap_or(i + 1);
            continue;
        }
        if matches!(code, 0x0d | 0x0a | 0x09 | 0x2028 | 0x2029) {
            changed = true;
            out_chars.push(' ');
            out_starts.push(view.orig_starts[i]);
            out_ends.push(view.orig_ends[i]);
        } else if !is_disallowed_control_code(code) {
            out_chars.push(s[i]);
            out_starts.push(view.orig_starts[i]);
            out_ends.push(view.orig_ends[i]);
        } else {
            changed = true;
        }
        i += 1;
    }

    if changed {
        Some(MappedView {
            chars: out_chars,
            orig_starts: out_starts,
            orig_ends: out_ends,
        })
    } else {
        None
    }
}

fn build_single_char_control_stripped_view(view: &MappedView) -> Option<MappedView> {
    let s = &view.chars;
    let len = s.len();
    let mut out_chars = Vec::with_capacity(len);
    let mut out_starts = Vec::with_capacity(len);
    let mut out_ends = Vec::with_capacity(len);
    let mut changed = false;

    for (i, &ch) in s.iter().enumerate() {
        let code = ch as u32;
        if matches!(code, 0x0d | 0x0a | 0x09 | 0x2028 | 0x2029) {
            changed = true;
            out_chars.push(' ');
            out_starts.push(view.orig_starts[i]);
            out_ends.push(view.orig_ends[i]);
        } else if !is_disallowed_control_code(code) {
            out_chars.push(ch);
            out_starts.push(view.orig_starts[i]);
            out_ends.push(view.orig_ends[i]);
        } else {
            changed = true;
        }
    }
    if changed {
        Some(MappedView {
            chars: out_chars,
            orig_starts: out_starts,
            orig_ends: out_ends,
        })
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Multi-pass O(N) escape decoder with exact original byte-span mapping
// ---------------------------------------------------------------------------

fn is_valid_percent_at(s: &[char], i: usize) -> bool {
    i + 2 < s.len() && s[i] == '%' && is_hex_char(s[i + 1]) && is_hex_char(s[i + 2])
}

fn parse_percent_byte_at(s: &[char], i: usize) -> Option<u8> {
    if i + 2 >= s.len() || s[i] != '%' {
        return None;
    }
    let hi = hex_value_char(s[i + 1])?;
    let lo = hex_value_char(s[i + 2])?;
    Some(((hi << 4) | lo) as u8)
}

fn parse_n_hex(s: &[char], start: usize, count: usize) -> Option<u32> {
    if start + count > s.len() {
        return None;
    }
    let mut val = 0u32;
    for &ch in s.iter().skip(start).take(count) {
        let d = hex_value_char(ch)?;
        val = (val << 4) | d;
    }
    Some(val)
}

fn parse_braced_unicode(s: &[char], brace_idx: usize) -> Option<(usize, u32)> {
    let len = s.len();
    if brace_idx >= len || s[brace_idx] != '{' {
        return None;
    }
    let mut p = brace_idx + 1;
    let mut saw_zero = false;
    while p < len && s[p] == '0' {
        saw_zero = true;
        p += 1;
    }
    let mut val = 0u32;
    let mut sig_digits = 0usize;
    while p < len && sig_digits < 6 {
        if let Some(d) = hex_value_char(s[p]) {
            val = (val << 4) | d;
            sig_digits += 1;
            p += 1;
        } else {
            break;
        }
    }
    if (!saw_zero && sig_digits == 0) || p >= len || s[p] != '}' || val > 0x0010_ffff {
        return None;
    }
    Some((p, val))
}

fn parse_8_hex_unicode(s: &[char], start: usize) -> Option<u32> {
    let cp = parse_n_hex(s, start, 8)?;
    if cp > 0x0010_ffff {
        None
    } else {
        Some(cp)
    }
}

const fn json_control_escape(ch: char) -> Option<char> {
    match ch {
        'n' => Some('\n'),
        'r' => Some('\r'),
        't' => Some('\t'),
        'b' => Some('\x08'),
        'f' => Some('\x0c'),
        _ => None,
    }
}

fn is_non_quote_escape_target_at(s: &[char], pos: usize) -> bool {
    if pos >= s.len() {
        return false;
    }
    let ch = s[pos];
    ch == '/'
        || json_control_escape(ch).is_some()
        || (matches!(ch, 'x' | 'X') && parse_n_hex(s, pos + 1, 2).is_some())
        || (ch == 'U' && parse_8_hex_unicode(s, pos + 1).is_some())
        || (matches!(ch, 'u' | 'U')
            && (parse_n_hex(s, pos + 1, 4).is_some() || parse_braced_unicode(s, pos + 1).is_some()))
}

fn has_decodable_escape(s: &[char]) -> bool {
    let len = s.len();
    let mut i = 0;
    while i < len {
        let ch = s[i];
        if ch == '%' && is_valid_percent_at(s, i) {
            return true;
        }
        if ch == '\\' {
            let mut run_end = i + 1;
            while run_end < len && s[run_end] == '\\' {
                run_end += 1;
            }
            if run_end < len {
                let after = s[run_end];
                if after == '"' || after == '\'' {
                    if (run_end - i) % 2 == 1 {
                        return true;
                    }
                    i = run_end + 1;
                    continue;
                }
                if is_non_quote_escape_target_at(s, run_end) {
                    return true;
                }
            }
            i = run_end;
            continue;
        }
        i += 1;
    }
    false
}

fn emit_code_point(
    cp: u32,
    span_start: usize,
    span_end: usize,
    out_chars: &mut Vec<char>,
    out_starts: &mut Vec<usize>,
    out_ends: &mut Vec<usize>,
) {
    let emitted = char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER);
    out_chars.push(emitted);
    out_starts.push(span_start);
    out_ends.push(span_end);
}

fn decode_one_mapped_pass(view: &MappedView) -> (MappedView, bool) {
    let s = &view.chars;
    let in_starts = &view.orig_starts;
    let in_ends = &view.orig_ends;
    let len = s.len();
    let mut out_chars = Vec::with_capacity(len);
    let mut out_starts = Vec::with_capacity(len);
    let mut out_ends = Vec::with_capacity(len);
    let mut changed = false;
    let mut i = 0;

    while i < len {
        let ch = s[i];

        // 1. Contiguous backslash runs (preserving even runs before quotes verbatim)
        if ch == '\\' {
            let mut run_end = i + 1;
            while run_end < len && s[run_end] == '\\' {
                run_end += 1;
            }
            let run_len = run_end - i;
            let after = s.get(run_end).copied();

            if matches!(after, Some('"' | '\'')) {
                if run_len % 2 == 1 {
                    let pairs = run_len / 2;
                    for pair_idx in 0..pairs {
                        let p0 = i + 2 * pair_idx;
                        out_chars.push('\\');
                        out_starts.push(in_starts[p0]);
                        out_ends.push(in_ends[p0 + 1]);
                    }
                    out_chars.push(after.unwrap_or('"'));
                    out_starts.push(in_starts[run_end - 1]);
                    out_ends.push(in_ends[run_end]);
                    changed = true;
                    i = run_end + 1;
                    continue;
                }
                for j in i..run_end {
                    out_chars.push('\\');
                    out_starts.push(in_starts[j]);
                    out_ends.push(in_ends[j]);
                }
                i = run_end;
                continue;
            }

            if run_len >= 2 {
                if is_non_quote_escape_target_at(s, run_end) {
                    let pairs = run_len / 2;
                    for pair_idx in 0..pairs {
                        let p0 = i + 2 * pair_idx;
                        out_chars.push('\\');
                        out_starts.push(in_starts[p0]);
                        out_ends.push(in_ends[p0 + 1]);
                    }
                    changed = true;
                    i += 2 * pairs;
                    continue;
                }
                for j in i..run_end {
                    out_chars.push('\\');
                    out_starts.push(in_starts[j]);
                    out_ends.push(in_ends[j]);
                }
                i = run_end;
                continue;
            }
        }

        // 2. Braced Unicode escape \u{000...HEX}
        if ch == '\\' && i + 1 < len && matches!(s[i + 1], 'u' | 'U') {
            if let Some((close_brace, cp)) = parse_braced_unicode(s, i + 2) {
                emit_code_point(
                    cp,
                    in_starts[i],
                    in_ends[close_brace],
                    &mut out_chars,
                    &mut out_starts,
                    &mut out_ends,
                );
                changed = true;
                i = close_brace + 1;
                continue;
            }
        }

        // 3a. 8-hex Unicode escape \UXXXXXXXX (before 4-hex \uXXXX)
        if ch == '\\' && i + 1 < len && s[i + 1] == 'U' {
            if let Some(cp8) = parse_8_hex_unicode(s, i + 2) {
                emit_code_point(
                    cp8,
                    in_starts[i],
                    in_ends[i + 9],
                    &mut out_chars,
                    &mut out_starts,
                    &mut out_ends,
                );
                changed = true;
                i += 10;
                continue;
            }
        }

        // 3b. 4-hex Unicode escape \uXXXX (with UTF-16 surrogate pair combining)
        if ch == '\\' && i + 1 < len && matches!(s[i + 1], 'u' | 'U') {
            if let Some(code_unit) = parse_n_hex(s, i + 2, 4) {
                if (0xd800..=0xdbff).contains(&code_unit)
                    && i + 11 < len
                    && s[i + 6] == '\\'
                    && matches!(s[i + 7], 'u' | 'U')
                {
                    if let Some(low_unit) = parse_n_hex(s, i + 8, 4) {
                        if (0xdc00..=0xdfff).contains(&low_unit) {
                            let combined =
                                0x10000 + ((code_unit - 0xd800) << 10) + (low_unit - 0xdc00);
                            emit_code_point(
                                combined,
                                in_starts[i],
                                in_ends[i + 11],
                                &mut out_chars,
                                &mut out_starts,
                                &mut out_ends,
                            );
                            changed = true;
                            i += 12;
                            continue;
                        }
                    }
                }
                emit_code_point(
                    code_unit,
                    in_starts[i],
                    in_ends[i + 5],
                    &mut out_chars,
                    &mut out_starts,
                    &mut out_ends,
                );
                changed = true;
                i += 6;
                continue;
            }
        }

        // 4. 2-hex escape \xXX
        if ch == '\\' && i + 1 < len && matches!(s[i + 1], 'x' | 'X') {
            if let Some(cp) = parse_n_hex(s, i + 2, 2) {
                emit_code_point(
                    cp,
                    in_starts[i],
                    in_ends[i + 3],
                    &mut out_chars,
                    &mut out_starts,
                    &mut out_ends,
                );
                changed = true;
                i += 4;
                continue;
            }
        }

        // 5. JSON escaped slash \/, escaped quotes, and single-char control escapes
        if ch == '\\' && i + 1 < len {
            let nxt = s[i + 1];
            if matches!(nxt, '/' | '"' | '\'') {
                out_chars.push(nxt);
                out_starts.push(in_starts[i]);
                out_ends.push(in_ends[i + 1]);
                changed = true;
                i += 2;
                continue;
            }
            if let Some(ctrl) = json_control_escape(nxt) {
                out_chars.push(ctrl);
                out_starts.push(in_starts[i]);
                out_ends.push(in_ends[i + 1]);
                changed = true;
                i += 2;
                continue;
            }
        }

        // 6. Percent-encoding %XX (single ASCII byte or contiguous UTF-8 byte run)
        if ch == '%' {
            if let Some(byte_val) = parse_percent_byte_at(s, i) {
                if byte_val < 0x80 {
                    out_chars.push(char::from(byte_val));
                    out_starts.push(in_starts[i]);
                    out_ends.push(in_ends[i + 2]);
                    changed = true;
                    i += 3;
                } else {
                    let run_start = i;
                    let mut bytes = Vec::new();
                    while i < len {
                        if let Some(b) = parse_percent_byte_at(s, i) {
                            if b < 0x80 {
                                break;
                            }
                            bytes.push(b);
                            i += 3;
                        } else {
                            break;
                        }
                    }
                    let decoded_run = String::from_utf8_lossy(&bytes);
                    let span_start = in_starts[run_start];
                    let span_end = in_ends[i - 1];
                    for dch in decoded_run.chars() {
                        out_chars.push(dch);
                        out_starts.push(span_start);
                        out_ends.push(span_end);
                    }
                    changed = true;
                }
                continue;
            }
        }

        out_chars.push(ch);
        out_starts.push(in_starts[i]);
        out_ends.push(in_ends[i]);
        i += 1;
    }

    (
        MappedView {
            chars: out_chars,
            orig_starts: out_starts,
            orig_ends: out_ends,
        },
        changed,
    )
}

fn append_bounded_decode_chain(
    start_view: &MappedView,
    out_views: &mut Vec<MappedView>,
    seen_texts: &mut HashSet<String>,
) -> bool {
    if !start_view.chars.contains(&'\\') && !start_view.chars.contains(&'%') {
        return false;
    }
    let mut current = start_view.clone();
    for _ in 0..MAX_DECODE_PASSES {
        if !has_decodable_escape(&current.chars) {
            return false;
        }
        let (next_view, changed) = decode_one_mapped_pass(&current);
        if !changed || next_view.chars == current.chars {
            return false;
        }
        let next_text = next_view.as_string();
        if seen_texts.insert(next_text) {
            out_views.push(next_view.clone());
        }
        current = next_view;
    }
    if has_decodable_escape(&current.chars) {
        let (probe, changed) = decode_one_mapped_pass(&current);
        if changed && probe.chars != current.chars {
            return true;
        }
    }
    false
}

fn build_mapped_views(text: &str, include_control_views: bool) -> (Vec<MappedView>, bool) {
    let initial = MappedView::from_str(text);
    let mut base_views = vec![initial.clone()];
    let mut seen_base = HashSet::new();
    seen_base.insert(text.to_owned());

    if append_bounded_decode_chain(&initial, &mut base_views, &mut seen_base) {
        return (base_views, true);
    }

    if !include_control_views {
        return (base_views, false);
    }

    let mut all_views = base_views.clone();
    let mut seen_all = seen_base;

    let mut push_derived = |candidate: Option<MappedView>| -> bool {
        let Some(view) = candidate else {
            return false;
        };
        if view.chars.is_empty() {
            return false;
        }
        let view_text = view.as_string();
        if !seen_all.insert(view_text) {
            return false;
        }
        all_views.push(view.clone());
        append_bounded_decode_chain(&view, &mut all_views, &mut seen_all)
    };

    for base in &base_views {
        let has_ansi = has_ansi_introducer(&base.chars);
        let has_ctrl = needs_control_scrub(&base.chars);
        if has_ansi && push_derived(build_ansi_only_stripped_view(base)) {
            return (all_views, true);
        }
        if has_ctrl {
            if push_derived(build_full_control_stripped_view_with_2byte(base, true)) {
                return (all_views, true);
            }
            if has_ansi {
                if push_derived(build_full_control_stripped_view_with_2byte(base, false)) {
                    return (all_views, true);
                }
                if push_derived(build_bare_control_stripped_view(base, true)) {
                    return (all_views, true);
                }
                if push_derived(build_bare_control_stripped_view(base, false)) {
                    return (all_views, true);
                }
                if push_derived(build_single_char_control_stripped_view(base)) {
                    return (all_views, true);
                }
            }
        }
    }

    (all_views, false)
}

/// Returns bounded multi-pass escape-decoded text variants (raw + up to 6 passes).
#[must_use]
pub fn decode_escaped_variants(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let (views, _) = build_mapped_views(text, false);
    views.into_iter().map(|v| v.as_string()).collect()
}

// ---------------------------------------------------------------------------
// O(N) Aho-Corasick explicit secret matcher
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct AhoNode {
    next: HashMap<char, usize>,
    fail: usize,
    max_match_len: usize,
}

#[derive(Clone, Debug)]
struct AhoCorasickMatcher {
    nodes: Vec<AhoNode>,
}

impl AhoCorasickMatcher {
    fn new(patterns: &[String]) -> Self {
        let mut nodes = vec![AhoNode::default()];

        for pattern in patterns {
            let mut pat_len = 0usize;
            let mut state = 0usize;
            for ch in pattern.chars() {
                pat_len += 1;
                let nxt = if let Some(&existing) = nodes[state].next.get(&ch) {
                    existing
                } else {
                    let id = nodes.len();
                    nodes.push(AhoNode::default());
                    nodes[state].next.insert(ch, id);
                    id
                };
                state = nxt;
            }
            if pat_len > nodes[state].max_match_len {
                nodes[state].max_match_len = pat_len;
            }
        }

        let mut queue = VecDeque::new();
        let root_children: Vec<usize> = nodes[0].next.values().copied().collect();
        for child in root_children {
            nodes[child].fail = 0;
            queue.push_back(child);
        }

        while let Some(current) = queue.pop_front() {
            let children: Vec<(char, usize)> = nodes[current]
                .next
                .iter()
                .map(|(&c, &id)| (c, id))
                .collect();
            for (ch, child) in children {
                let mut f = nodes[current].fail;
                while f != 0 && !nodes[f].next.contains_key(&ch) {
                    f = nodes[f].fail;
                }
                let fail_target = nodes[f].next.get(&ch).copied().unwrap_or(0);
                nodes[child].fail = fail_target;
                let fail_match_len = nodes[fail_target].max_match_len;
                if fail_match_len > nodes[child].max_match_len {
                    nodes[child].max_match_len = fail_match_len;
                }
                queue.push_back(child);
            }
        }

        Self { nodes }
    }

    fn is_empty(&self) -> bool {
        self.nodes.len() <= 1
    }

    fn collect_spans(&self, view: &MappedView, out_spans: &mut Vec<Span>) {
        if self.is_empty() {
            return;
        }
        let s = &view.chars;
        let os = &view.orig_starts;
        let oe = &view.orig_ends;
        let mut state = 0usize;

        for (i, &ch) in s.iter().enumerate() {
            while state != 0 && !self.nodes[state].next.contains_key(&ch) {
                state = self.nodes[state].fail;
            }
            state = self.nodes[state].next.get(&ch).copied().unwrap_or(0);
            let match_len = self.nodes[state].max_match_len;
            if match_len > 0 {
                let start_idx = i + 1 - match_len;
                out_spans.push(Span {
                    start: os[start_idx],
                    end: oe[i],
                });
            }
        }
    }
}

fn rfc3986_percent_encode(input: &str) -> String {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX_UPPER[(b >> 4) as usize]));
            out.push(char::from(HEX_UPPER[(b & 0x0f) as usize]));
        }
    }
    out
}

fn json_escape_inner(input: &str) -> String {
    match serde_json::to_string(input) {
        Ok(quoted) if quoted.len() >= 2 => quoted[1..quoted.len() - 1].to_owned(),
        _ => input.to_owned(),
    }
}

fn expand_explicit_secrets(secrets: &[&str]) -> Vec<String> {
    if secrets.is_empty() {
        return Vec::new();
    }
    let mut variants = HashSet::new();
    let redacted_upper = REDACTED.to_ascii_uppercase();

    let mut add = |candidate: String| {
        if candidate.chars().count() < MIN_EXPLICIT_SECRET_LENGTH {
            return;
        }
        if candidate.trim().is_empty() {
            return;
        }
        if redacted_upper.contains(&candidate.to_ascii_uppercase()) {
            return;
        }
        variants.insert(candidate);
    };

    let mut expand_one = |base: &str| {
        if base.chars().count() < MIN_EXPLICIT_SECRET_LENGTH
            || base.trim().is_empty()
            || redacted_upper.contains(&base.to_ascii_uppercase())
        {
            return;
        }
        add(base.to_owned());

        let json_esc = json_escape_inner(base);
        if json_esc.contains('/') {
            add(json_esc.replace('/', "\\/"));
        }
        add(json_esc);

        if base.contains('/') {
            add(base.replace('/', "\\/"));
        }

        let pct = rfc3986_percent_encode(base);
        let pct_lower = pct.to_ascii_lowercase();
        let dbl_pct = rfc3986_percent_encode(&pct);
        add(pct);
        add(pct_lower);
        add(dbl_pct);
    };

    let mut expand_with_trim = |candidate: &str| {
        expand_one(candidate);
        let trimmed = candidate.trim();
        if trimmed != candidate {
            expand_one(trimmed);
        }
    };

    for &item in secrets {
        if item.is_empty() {
            continue;
        }
        expand_with_trim(item);

        if item.contains('\r') || item.contains('\n') {
            let lf = item.replace("\r\n", "\n").replace('\r', "\n");
            if lf != item {
                expand_with_trim(&lf);
            }
            let crlf = lf.replace('\n', "\r\n");
            if crlf != item && crlf != lf {
                expand_with_trim(&crlf);
            }
            let cr = lf.replace('\n', "\r");
            if cr != item && cr != lf {
                expand_with_trim(&cr);
            }
            let one_space = lf.replace('\n', " ");
            expand_with_trim(&one_space);
            let two_space = lf.replace('\n', "  ");
            expand_with_trim(&two_space);
            let scrubbed_lf = scrub_control_chars(&lf);
            if scrubbed_lf != lf {
                expand_with_trim(&scrubbed_lf);
            }
        }

        if contains_control_char(item) {
            let scrubbed = scrub_control_chars(item);
            if !scrubbed.is_empty() && scrubbed != item {
                expand_with_trim(&scrubbed);
            }
        }
    }

    variants.into_iter().collect()
}

// ---------------------------------------------------------------------------
// Linear-time span scanners (executed uniformly over every mapped view)
// ---------------------------------------------------------------------------

fn has_left_boundary(
    s: &[char],
    os: &[usize],
    oe: &[usize],
    i: usize,
    allow_underscore: bool,
) -> bool {
    if i == 0 {
        return true;
    }
    // Stripped ANSI/control gap guarantees a boundary even when adjacent stripped text is alnum.
    if os[i] > oe[i - 1] {
        return true;
    }
    let prev = s[i - 1];
    if prev.is_ascii_alphanumeric() {
        return false;
    }
    if !allow_underscore && prev == '_' {
        return false;
    }
    true
}

fn is_redacted_placeholder_token(chars: &[char]) -> bool {
    chars == REDACTED_CHARS
        || (chars.len() == REDACTED_CHARS.len() + 1
            && chars[..REDACTED_CHARS.len()] == REDACTED_CHARS
            && chars[REDACTED_CHARS.len()] == '.')
}

fn is_auth_prose_word(chars: &[char]) -> bool {
    if chars.is_empty() {
        return false;
    }
    let mut all_lower = true;
    let mut all_upper = true;
    let mut is_title = chars[0].is_ascii_uppercase();
    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphabetic() {
            return false;
        }
        if ch.is_ascii_uppercase() {
            all_lower = false;
            if idx > 0 {
                is_title = false;
            }
        } else {
            all_upper = false;
        }
    }
    if all_lower || all_upper || is_title {
        let lowered: String = chars.iter().map(char::to_ascii_lowercase).collect();
        return AUTH_PROSE_STOPWORDS.contains(&lowered.as_str());
    }
    false
}

fn looks_like_bearer_token(chars: &[char]) -> bool {
    if chars.len() < 4 || is_redacted_placeholder_token(chars) || is_auth_prose_word(chars) {
        return false;
    }
    if chars.len() >= 6 {
        return true;
    }
    chars.iter().any(|c| !c.is_ascii_lowercase())
}

fn looks_like_basic_token(chars: &[char]) -> bool {
    if chars.len() < 4 || is_redacted_placeholder_token(chars) || is_auth_prose_word(chars) {
        return false;
    }
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_special = false;
    for &ch in chars {
        if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_digit() || matches!(ch, '+' | '/' | '=' | ':' | '-' | '_') {
            has_special = true;
        } else {
            return false;
        }
    }
    if chars.len() >= 8 {
        return true;
    }
    (has_upper && has_lower) || has_special
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AuthSchemeKind {
    Bearer,
    Basic,
    Token,
    Hmac,
}

fn match_auth_scheme_at(s: &[char], offset: usize) -> Option<(AuthSchemeKind, usize)> {
    let c0 = *s.get(offset)?;
    match c0 {
        'b' | 'B' => {
            if starts_with_ascii_ci_chars(s, offset, "bearer") {
                Some((AuthSchemeKind::Bearer, 6))
            } else if starts_with_ascii_ci_chars(s, offset, "basic") {
                Some((AuthSchemeKind::Basic, 5))
            } else {
                None
            }
        }
        't' | 'T' => {
            if starts_with_ascii_ci_chars(s, offset, "token") {
                Some((AuthSchemeKind::Token, 5))
            } else {
                None
            }
        }
        'h' | 'H' => {
            if starts_with_ascii_ci_chars(s, offset, "hmac-sha256") {
                Some((AuthSchemeKind::Hmac, 11))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_adjacent_auth_scheme(s: &[char], pos: usize) -> bool {
    let Some((_, mlen)) = match_auth_scheme_at(s, pos) else {
        return false;
    };
    let after = pos + mlen;
    if after >= s.len() {
        return true;
    }
    let ch = s[after];
    is_auth_separator(ch) || ch == ':' || !is_credential_body_char(ch)
}

/// Exempts strict English contractions (`don't`, `it's`, `we're`, `I'm`, `you've`, `o'clock`)
/// and plural possessives (`users'`) without suppressing string literal prefixes or arbitrary
/// non-English 2-letter tokens (`b'Basic realm='x'`, `msg'ok Basic realm='x'`, `sql'id Basic realm='x'`).
fn is_english_apostrophe_at(
    s: &[char],
    prev_idx: Option<usize>,
    quote_idx: usize,
    is_squote_open_at_level: bool,
) -> bool {
    let Some(pi) = prev_idx else {
        return false;
    };
    if quote_idx >= s.len() || s[quote_idx] != '\'' {
        return false;
    }

    // 1. Mid-word strict English contraction (`s`, `t`, `m`, `d`, `re`, `ve`, `ll`, or `o'clock`).
    if quote_idx + 1 < s.len()
        && s[pi].is_ascii_alphabetic()
        && s[quote_idx + 1].is_ascii_alphabetic()
    {
        // Measure the preceding ASCII letter run (capped at 3 to distinguish 1, 2, >=3).
        let mut word_start = pi;
        while word_start > 0 && s[word_start - 1].is_ascii_alphabetic() {
            word_start -= 1;
            if pi - word_start >= 2 {
                break;
            }
        }
        let before_len = pi - word_start + 1;
        let preceded_by_non_word = word_start == 0
            || (!s[word_start - 1].is_ascii_alphanumeric() && s[word_start - 1] != '_');

        // Special-case `o'clock` (1-letter `o`/`O` stem followed by `clock` + non-alnum boundary).
        if before_len == 1
            && preceded_by_non_word
            && matches!(s[pi], 'o' | 'O')
            && starts_with_ascii_ci_chars(s, quote_idx + 1, "clock")
            && (quote_idx + 6 >= s.len() || !s[quote_idx + 6].is_ascii_alphanumeric())
        {
            return true;
        }

        // Measure the following ASCII letter run (must be strictly 1 or 2 letters followed by boundary).
        let mut suffix_end = quote_idx + 1;
        while suffix_end < s.len() && s[suffix_end].is_ascii_alphabetic() {
            suffix_end += 1;
            if suffix_end - (quote_idx + 1) > 2 {
                return false;
            }
        }
        let after_len = suffix_end - (quote_idx + 1);
        if !(1..=2).contains(&after_len) {
            return false;
        }
        if suffix_end < s.len() && s[suffix_end].is_ascii_alphanumeric() {
            return false;
        }

        let tail: String = s[quote_idx + 1..suffix_end]
            .iter()
            .map(char::to_ascii_lowercase)
            .collect();

        if before_len == 1 && preceded_by_non_word {
            // Single-letter word before `'`: ONLY `I` with `m`, `d`, `ve`, `ll` (rejects b', r', f', u', x', etc.).
            if !matches!(s[pi], 'I' | 'i') {
                return false;
            }
            return matches!(tail.as_str(), "m" | "d" | "ve" | "ll");
        }

        if before_len == 2 && preceded_by_non_word {
            let c0 = s[word_start].to_ascii_lowercase();
            let c1 = s[pi].to_ascii_lowercase();
            if matches!((c0, c1), ('r', 'b' | 'f' | 'u') | ('b' | 'f' | 'u', 'r')) {
                return false;
            }
        }

        return matches!(tail.as_str(), "s" | "t" | "m" | "d" | "re" | "ve" | "ll");
    }

    // 2. Plural possessive (`users'`) only when single-quote is NOT currently open.
    !is_squote_open_at_level
        && pi >= 1
        && s[pi - 1].is_ascii_alphabetic()
        && matches!(s[pi], 's' | 'S')
        && (quote_idx + 1 >= s.len() || !s[quote_idx + 1].is_ascii_alphanumeric())
}

/// Scoped `O(N)` quote-parity stack tracker for `"` and `'` keyed by exact raw escape
/// span byte length (`1` plain, `2` `\"`, `4` `\\\"`, `8` `\\\\\\\"`, etc.).
///
/// Closing a quote frame pops back through that frame, discarding orphaned opposite-kind
/// quotes opened inside it (for example `{"note":"5'"} msg='Basic realm='x'`).
struct QuoteParityTracker {
    stack: Vec<(char, usize)>,
    cursor: usize,
}

impl QuoteParityTracker {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            cursor: 0,
        }
    }

    fn is_open(&self, q: char, key: usize) -> bool {
        self.stack.iter().any(|&(sq, sk)| sq == q && sk == key)
    }

    fn toggle(&mut self, q: char, key: usize) {
        if let Some(pos) = self
            .stack
            .iter()
            .rposition(|&(sq, sk)| sq == q && sk == key)
        {
            self.stack.truncate(pos);
        } else {
            self.stack.push((q, key));
        }
    }

    fn close_matching_escaped(&mut self, q: char, full_key: usize) -> bool {
        if let Some(pos) = self
            .stack
            .iter()
            .rposition(|&(sq, sk)| sq == q && sk >= 2 && sk < full_key && (full_key - sk) % 2 == 0)
        {
            self.stack.truncate(pos);
            true
        } else {
            false
        }
    }

    fn advance_to(&mut self, view: &MappedView, raw_bytes: &[u8], target: usize) {
        let s = &view.chars;
        let os = &view.orig_starts;
        let oe = &view.orig_ends;
        let len = s.len();
        let limit = target.min(len);

        while self.cursor < limit {
            let idx = self.cursor;
            let ch = s[idx];
            let orig_span_len = oe[idx] - os[idx];

            // Raw-only newline reset: raw LF/CR (even if scrubbed to ' ') resets parity,
            // while decoded escapes (\n / \r / %0a, orig_span_len >= 2) do NOT.
            if orig_span_len == 1 {
                let raw_b = raw_bytes[os[idx]];
                if raw_b == b'\n' || raw_b == b'\r' {
                    self.stack.clear();
                    self.cursor += 1;
                    continue;
                }
            }

            if ch == '\\' {
                let mut bs_end = idx + 1;
                while bs_end < limit && s[bs_end] == '\\' {
                    bs_end += 1;
                }
                let bs = bs_end - idx;
                if bs_end < limit && matches!(s[bs_end], '"' | '\'') {
                    let q = s[bs_end];
                    let prev_opt = idx.checked_sub(1);
                    if bs % 2 == 0 {
                        let q_raw_len = oe[bs_end] - os[bs_end];
                        let is_apos = q == '\''
                            && is_english_apostrophe_at(
                                s,
                                prev_opt,
                                bs_end,
                                self.is_open('\'', q_raw_len),
                            );
                        if !is_apos {
                            self.toggle(q, q_raw_len);
                        }
                    } else if bs == 1 {
                        let single_key = oe[bs_end] - os[idx];
                        let is_apos = q == '\''
                            && is_english_apostrophe_at(
                                s,
                                prev_opt,
                                bs_end,
                                self.is_open('\'', single_key),
                            );
                        if !is_apos {
                            self.toggle(q, single_key);
                        }
                    } else {
                        let full_key = oe[bs_end] - os[idx];
                        let after_char = s.get(bs_end + 1).copied();
                        let full_open = self.is_open(q, full_key);
                        if full_open {
                            self.toggle(q, full_key);
                        } else if after_char.map_or(true, is_after_string_closing_char)
                            && self.close_matching_escaped(q, full_key)
                        {
                            // Closed an enclosing escaped quote (`\"` or `\\\"`) preceded by
                            // an even number of literal backslashes (`path=\"C:\\\\\"`, `path=\\\"C:\\\\\\\\\\\"`).
                        } else {
                            let is_apos = q == '\''
                                && is_english_apostrophe_at(s, prev_opt, bs_end, full_open);
                            if !is_apos {
                                self.stack.push((q, full_key));
                            }
                        }
                    }
                    self.cursor = bs_end + 1;
                    continue;
                }
                self.cursor = bs_end;
                continue;
            }

            if ch == '"' || ch == '\'' {
                let is_apos = ch == '\''
                    && is_english_apostrophe_at(
                        s,
                        idx.checked_sub(1),
                        idx,
                        self.is_open('\'', orig_span_len),
                    );
                if !is_apos {
                    self.toggle(ch, orig_span_len);
                }
            }
            self.cursor += 1;
        }
    }
}

fn is_rfc9110_challenge_param_at(
    scheme: AuthSchemeKind,
    view: &MappedView,
    tok_start: usize,
    core_end: usize,
    tok_end: usize,
    parity: &QuoteParityTracker,
) -> bool {
    if !matches!(scheme, AuthSchemeKind::Basic | AuthSchemeKind::Bearer) {
        return false;
    }

    let s = &view.chars;
    let os = &view.orig_starts;
    let oe = &view.orig_ends;
    let len = s.len();

    let limit = core_end.min(tok_start + MAX_CHALLENGE_PARAM_LEN + 1);
    let mut eq_idx = None;
    for (k, &ch) in s.iter().enumerate().take(limit).skip(tok_start) {
        if ch == '=' {
            eq_idx = Some(k);
            break;
        }
    }
    let Some(eq) = eq_idx else {
        return false;
    };
    if eq <= tok_start {
        return false;
    }
    if eq + 1 < len && s[eq + 1] == '=' {
        return false;
    }

    let param_name: String = s[tok_start..eq]
        .iter()
        .map(char::to_ascii_lowercase)
        .collect();
    if !CHALLENGE_PARAM_NAMES.contains(&param_name.as_str()) {
        return false;
    }

    // Unquoted challenge parameter value (e.g. `Basic realm=Paymos`):
    // MUST consist strictly of RFC 9110 §5.6.2 `tchar` characters (never ':', '/', '=').
    if eq + 1 < core_end {
        if core_end != tok_end {
            return false;
        }
        let val_len = core_end - (eq + 1);
        if val_len == 0 || val_len > MAX_CHALLENGE_VALUE_LEN {
            return false;
        }
        return s[eq + 1..core_end].iter().all(|&c| is_rfc9110_tchar(c));
    }

    // Quoted challenge parameter value (eq + 1 == core_end)
    if core_end >= len {
        return false;
    }
    let ch = s[core_end];
    let escaped_quote;
    let esc_bs_count;
    let open_key;
    let single_esc_key;
    let quote_char;
    let val_start;

    if ch == '\\' {
        let bs_limit = len.min(core_end + 32);
        let mut bs_end = core_end + 1;
        while bs_end < bs_limit && s[bs_end] == '\\' {
            bs_end += 1;
        }
        esc_bs_count = bs_end - core_end;
        if esc_bs_count % 2 == 1 && bs_end < len && matches!(s[bs_end], '"' | '\'') {
            quote_char = s[bs_end];
            escaped_quote = true;
            open_key = oe[bs_end] - os[core_end];
            single_esc_key = oe[bs_end] - os[bs_end - 1];
            if parity.is_open(quote_char, open_key) {
                return false;
            }
            val_start = bs_end + 1;
        } else {
            return false;
        }
    } else if ch == '"' || ch == '\'' {
        quote_char = ch;
        escaped_quote = false;
        esc_bs_count = 0;
        open_key = oe[core_end] - os[core_end];
        single_esc_key = 0;
        if parity.is_open(quote_char, open_key) {
            return false;
        }
        val_start = core_end + 1;
    } else {
        return false;
    }

    if val_start >= len || is_challenge_value_bad_start(s[val_start]) {
        return false;
    }

    let scan_limit = len.min(val_start + MAX_CHALLENGE_VALUE_LEN);
    let mut p = val_start;
    let mut found_close: Option<usize> = None;
    let mut after_close = len;

    while p < scan_limit {
        let c = s[p];
        let code = c as u32;
        if code <= 0x1f || code >= 0x7f || matches!(c, '{' | '}' | '[' | ']') {
            return false;
        }
        if escaped_quote {
            if c == quote_char {
                return false;
            }
            if c == '\\' {
                let r_limit = len.min(p + 32);
                let mut r_end = p + 1;
                while r_end < r_limit && s[r_end] == '\\' {
                    r_end += 1;
                }
                let r_len = r_end - p;
                if r_end < len && s[r_end] == quote_char {
                    if r_len % 2 == 0 {
                        return false;
                    }
                    let cand_full_key = oe[r_end] - os[p];
                    let cand_single_key = oe[r_end] - os[r_end - 1];
                    if esc_bs_count == 1 && r_len >= 1 && cand_single_key == single_esc_key {
                        found_close = Some(p);
                        after_close = r_end + 1;
                        break;
                    }
                    if r_len == esc_bs_count && cand_full_key == open_key {
                        found_close = Some(p);
                        after_close = r_end + 1;
                        break;
                    }
                    if r_len < esc_bs_count {
                        return false;
                    }
                    p = r_end + 1;
                    continue;
                }
                p = r_end + usize::from(r_len % 2 == 1 && r_end < len);
                continue;
            }
        } else if open_key >= 2 {
            if c == quote_char {
                let close_key = oe[p] - os[p];
                if close_key == open_key
                    || (close_key > open_key && (close_key - open_key) % 2 == 0)
                {
                    found_close = Some(p);
                    after_close = p + 1;
                    break;
                }
                return false;
            }
            if c == '\\' {
                if p + 1 < len {
                    p += 2;
                    continue;
                }
                return false;
            }
        } else {
            if c == '\\' {
                if p + 1 < len {
                    p += 2;
                    continue;
                }
                return false;
            }
            if c == quote_char {
                let close_key = oe[p] - os[p];
                if close_key != open_key {
                    return false;
                }
                found_close = Some(p);
                after_close = p + 1;
                break;
            }
        }
        p += 1;
    }

    let Some(fc) = found_close else {
        return false;
    };
    if fc <= val_start {
        return false;
    }
    if after_close < len
        && !is_challenge_after_close_ok(s[after_close])
        && !((escaped_quote || open_key >= 2) && s[after_close] == '\\')
    {
        return false;
    }
    true
}

fn collect_auth_scheme_spans(view: &MappedView, raw_bytes: &[u8], out_spans: &mut Vec<Span>) {
    let s = &view.chars;
    let os = &view.orig_starts;
    let oe = &view.orig_ends;
    let len = s.len();
    let mut i = 0;

    let mut parity = QuoteParityTracker::new();

    let mut cached_run_start = usize::MAX;
    let mut cached_run_end = 0usize;
    let mut cached_core_end = 0usize;
    let mut cached_basic_last_bad: isize = -2;
    let mut cached_basic_checked_from = 0usize;

    while i < len {
        let c0 = s[i];
        if !matches!(c0, 'b' | 'B' | 't' | 'T' | 'h' | 'H') {
            i += 1;
            continue;
        }
        if !has_left_boundary(s, os, oe, i, false) {
            i += 1;
            continue;
        }
        let Some((scheme, mlen)) = match_auth_scheme_at(s, i) else {
            i += 1;
            continue;
        };

        let ws_start = i + mlen;
        let mut ws_end = ws_start;
        let mut saw_colon = false;
        while ws_end < len {
            let ch_sep = s[ws_end];
            if is_auth_separator(ch_sep) {
                ws_end += 1;
            } else if ch_sep == ':' && !saw_colon {
                saw_colon = true;
                ws_end += 1;
            } else {
                break;
            }
        }

        if ws_end == ws_start || ws_end >= len {
            i = ws_end.max(i + 1);
            continue;
        }

        let quoted = matches!(s[ws_end], '"' | '\'');
        let inner_start = if quoted { ws_end + 1 } else { ws_end };
        if inner_start >= len {
            i = ws_end.max(i + 1);
            continue;
        }

        if is_adjacent_auth_scheme(s, inner_start) {
            i = inner_start;
            continue;
        }

        let (tok_end, core_end) = if !quoted
            && cached_run_start <= inner_start
            && inner_start < cached_run_end
        {
            (cached_run_end, cached_core_end)
        } else {
            let mut te = inner_start;
            while te < len {
                if quoted && s[te] == s[ws_end] {
                    break;
                }
                if starts_with_redacted_chars(s, te) {
                    te += REDACTED_CHARS.len();
                } else if is_credential_body_char(s[te]) {
                    te += 1;
                } else if s[te] == '\\' && te + 1 < len && s[te + 1] == '/' {
                    te += 2;
                } else {
                    break;
                }
            }

            let mut ce = te;
            if quoted || te == len || is_ascii_space_char(s[te]) || is_credential_delimiter(s[te]) {
                while ce > inner_start && s[ce - 1] == '.' {
                    ce -= 1;
                }
            }

            if !quoted {
                cached_run_start = inner_start;
                cached_run_end = te;
                cached_core_end = ce;
                cached_basic_last_bad = -2;
                cached_basic_checked_from = ce;
            }
            (te, ce)
        };

        if core_end > inner_start {
            if !quoted {
                parity.advance_to(view, raw_bytes, i);
                if is_rfc9110_challenge_param_at(
                    scheme,
                    view,
                    inner_start,
                    core_end,
                    tok_end,
                    &parity,
                ) {
                    i = ws_end.max(i + 1);
                    continue;
                }
            }

            let slice = &s[inner_start..core_end];
            let should_redact = match scheme {
                AuthSchemeKind::Basic => {
                    if !quoted {
                        if cached_basic_last_bad == -2 {
                            let mut found_bad: isize = -1;
                            for idx in (inner_start..core_end).rev() {
                                if !is_basic_token_char(s[idx]) {
                                    found_bad = isize::try_from(idx).unwrap_or(-1);
                                    break;
                                }
                            }
                            cached_basic_last_bad = found_bad;
                            cached_basic_checked_from = if found_bad == -1 {
                                inner_start
                            } else {
                                usize::try_from(found_bad).unwrap_or(inner_start)
                            };
                        } else if cached_basic_last_bad == -1
                            && inner_start < cached_basic_checked_from
                        {
                            for idx in (inner_start..cached_basic_checked_from).rev() {
                                if !is_basic_token_char(s[idx]) {
                                    cached_basic_last_bad = isize::try_from(idx).unwrap_or(-1);
                                    break;
                                }
                            }
                            cached_basic_checked_from = inner_start;
                        }
                        if cached_basic_last_bad
                            >= isize::try_from(inner_start).unwrap_or(isize::MAX)
                        {
                            i = ws_end.max(i + 1);
                            continue;
                        }
                    }
                    looks_like_basic_token(slice)
                }
                AuthSchemeKind::Hmac => {
                    !is_redacted_placeholder_token(slice)
                        && !is_auth_prose_word(slice)
                        && (slice.contains(&':') || slice.len() >= 6)
                }
                AuthSchemeKind::Bearer | AuthSchemeKind::Token => looks_like_bearer_token(slice),
            };

            if should_redact {
                out_spans.push(Span {
                    start: os[inner_start],
                    end: oe[core_end - 1],
                });
                i = if quoted && tok_end < len && s[tok_end] == s[ws_end] {
                    tok_end + 1
                } else {
                    tok_end
                };
                continue;
            }
        }

        i = if quoted {
            inner_start
        } else {
            ws_end.max(i + 1)
        };
    }
}

fn collect_v1_hex_spans(view: &MappedView, out_spans: &mut Vec<Span>) {
    let s = &view.chars;
    let os = &view.orig_starts;
    let oe = &view.orig_ends;
    let len = s.len();
    if len < 19 {
        return;
    }

    let mut i = 0;
    while i + 3 <= len {
        if !matches!(s[i], 'v' | 'V') || s[i + 1] != '1' {
            i += 1;
            continue;
        }
        if !has_left_boundary(s, os, oe, i, true) {
            i += 1;
            continue;
        }
        let mut p = i + 2;
        if i > 0 && matches!(s[i - 1], '"' | '\'') && p < len && s[p] == s[i - 1] {
            p += 1;
        }
        while p < len && is_ascii_space_char(s[p]) {
            p += 1;
        }
        if p >= len || !matches!(s[p], '=' | ':') {
            i += 2;
            continue;
        }
        p += 1;
        while p < len && is_ascii_space_char(s[p]) {
            p += 1;
        }
        let quoted = p < len && matches!(s[p], '"' | '\'');
        let quote_char = if quoted { s[p] } else { '\0' };
        if quoted {
            p += 1;
        }

        let hex_start = p;
        while p < len && is_hex_char(s[p]) {
            p += 1;
        }
        let hex_len = p - hex_start;
        let right_ok = p == len || (quoted && s[p] == quote_char) || !s[p].is_ascii_alphanumeric();

        if hex_len >= 64 || (hex_len >= 16 && right_ok) {
            out_spans.push(Span {
                start: os[hex_start],
                end: oe[p - 1],
            });
            i = if quoted && p < len && s[p] == quote_char {
                p + 1
            } else {
                p
            };
        } else {
            i = if quoted { hex_start } else { p.max(i + 2) };
        }
    }
}

fn match_credential_prefix_at(s: &[char], offset: usize) -> Option<&'static str> {
    let c0 = *s.get(offset)?;
    match c0 {
        'p' | 'P' => {
            if starts_with_ascii_ci_chars(s, offset, "pk_live_") {
                Some("pk_live_")
            } else if starts_with_ascii_ci_chars(s, offset, "pk_test_") {
                Some("pk_test_")
            } else {
                None
            }
        }
        'r' | 'R' => {
            if starts_with_ascii_ci_chars(s, offset, "rk_live_") {
                Some("rk_live_")
            } else if starts_with_ascii_ci_chars(s, offset, "rk_test_") {
                Some("rk_test_")
            } else if starts_with_ascii_ci_chars(s, offset, "rs_live_") {
                Some("rs_live_")
            } else if starts_with_ascii_ci_chars(s, offset, "rs_test_") {
                Some("rs_test_")
            } else {
                None
            }
        }
        's' | 'S' => {
            if starts_with_ascii_ci_chars(s, offset, "sk_live_") {
                Some("sk_live_")
            } else if starts_with_ascii_ci_chars(s, offset, "sk_test_") {
                Some("sk_test_")
            } else {
                None
            }
        }
        'w' | 'W' => {
            if starts_with_ascii_ci_chars(s, offset, "whsec_") {
                Some("whsec_")
            } else if starts_with_ascii_ci_chars(s, offset, "wgt_") {
                Some("wgt_")
            } else {
                None
            }
        }
        _ => None,
    }
}

fn collect_credential_prefix_spans(view: &MappedView, out_spans: &mut Vec<Span>) {
    let s = &view.chars;
    let os = &view.orig_starts;
    let oe = &view.orig_ends;
    let len = s.len();
    if len < 5 {
        return;
    }

    let mut i = 0;
    while i < len {
        let c0 = s[i];
        if !matches!(c0, 'p' | 'P' | 'r' | 'R' | 's' | 'S' | 'w' | 'W') {
            i += 1;
            continue;
        }
        if !has_left_boundary(s, os, oe, i, true) {
            i += 1;
            continue;
        }
        let Some(matched_prefix) = match_credential_prefix_at(s, i) else {
            i += 1;
            continue;
        };

        let body_start = i + matched_prefix.len();
        let mut body_end = body_start;
        while body_end < len {
            let ch = s[body_end];
            if ch == '%' {
                if let Some(decoded_byte) = parse_percent_byte_at(s, body_end) {
                    if decoded_byte <= 0x20
                        || decoded_byte == 0x7f
                        || (decoded_byte < 0x80
                            && is_credential_delimiter(char::from(decoded_byte)))
                    {
                        break;
                    }
                    body_end += 3;
                    continue;
                }
                body_end += 1;
            } else if is_credential_body_char(ch) {
                body_end += 1;
            } else if ch == '\\' && body_end + 1 < len && s[body_end + 1] == '/' {
                body_end += 2;
            } else {
                break;
            }
        }

        let mut core_end = body_end;
        if body_end > body_start
            && (body_end == len
                || is_ascii_space_char(s[body_end])
                || is_credential_delimiter(s[body_end]))
        {
            let mut trimmed = core_end;
            while trimmed > body_start && s[trimmed - 1] == '.' {
                trimmed -= 1;
            }
            if trimmed > body_start {
                core_end = trimmed;
            }
        }

        if core_end > body_start && !s[body_start..core_end].iter().all(|&c| c == '*') {
            out_spans.push(Span {
                start: os[i],
                end: oe[core_end - 1],
            });
        }
        i = body_end.max(body_start);
    }
}

fn merge_spans(spans: Vec<Span>, text: &str) -> Vec<Span> {
    let text_len = text.len();
    let mut valid: Vec<Span> = spans
        .into_iter()
        .filter(|sp| sp.start < sp.end && sp.end <= text_len)
        .map(|mut sp| {
            while sp.start > 0 && !text.is_char_boundary(sp.start) {
                sp.start -= 1;
            }
            while sp.end < text_len && !text.is_char_boundary(sp.end) {
                sp.end += 1;
            }
            sp
        })
        .collect();
    if valid.len() <= 1 {
        return valid;
    }
    valid.sort_unstable_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));
    let mut merged = Vec::with_capacity(valid.len());
    let mut cur = valid[0];
    for sp in valid.into_iter().skip(1) {
        if sp.start <= cur.end {
            if sp.end > cur.end {
                cur.end = sp.end;
            }
        } else {
            merged.push(cur);
            cur = sp;
        }
    }
    merged.push(cur);
    merged
}

fn apply_spans(text: &str, spans: Vec<Span>) -> String {
    let merged = merge_spans(spans, text);
    if merged.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for sp in merged {
        if sp.start > cursor {
            out.push_str(&text[cursor..sp.start]);
        }
        out.push_str(REDACTED);
        cursor = sp.end;
    }
    if cursor < text.len() {
        out.push_str(&text[cursor..]);
    }
    out
}

fn collect_all_spans(
    views: &[MappedView],
    raw_bytes: &[u8],
    explicit_matcher: Option<&AhoCorasickMatcher>,
) -> Vec<Span> {
    let mut spans = Vec::new();
    for view in views {
        if let Some(matcher) = explicit_matcher {
            matcher.collect_spans(view, &mut spans);
        }
        collect_auth_scheme_spans(view, raw_bytes, &mut spans);
        collect_v1_hex_spans(view, &mut spans);
        collect_credential_prefix_spans(view, &mut spans);
    }
    spans
}

/// Reusable, `O(N)` fail-closed secret redactor with precompiled Aho-Corasick explicit
/// secret matching.
#[derive(Clone, Debug, Default)]
pub struct PaymosRedactor {
    matcher: Option<AhoCorasickMatcher>,
}

impl PaymosRedactor {
    /// Creates a new [`PaymosRedactor`] with built-in Paymos credential, auth header,
    /// webhook `v1=` signature, and ANSI/control splice detectors.
    #[must_use]
    pub fn new() -> Self {
        Self { matcher: None }
    }

    /// Creates a [`PaymosRedactor`] precompiled with explicit caller secrets (expanding
    /// `\r`, `\r\n`, `\n`, 1-space, 2-space, JSON-escaped, `\/`, percent-encoded, and
    /// control-scrubbed variants in an `O(N)` Aho-Corasick automaton).
    #[must_use]
    pub fn with_secrets(extra_secrets: &[&str]) -> Self {
        let expanded = expand_explicit_secrets(extra_secrets);
        let matcher = if expanded.is_empty() {
            None
        } else {
            Some(AhoCorasickMatcher::new(&expanded))
        };
        Self { matcher }
    }

    /// Redacts secrets in strict `O(N)` time, failing closed to [`REDACTED`] on deep
    /// escape nesting (`> 6` passes) or any residual sensitive span on post-check.
    #[must_use]
    pub fn redact(&self, text: &str) -> String {
        if text.is_empty() {
            return String::new();
        }
        let (views, exceeded_depth) = build_mapped_views(text, true);
        if exceeded_depth {
            return REDACTED.to_owned();
        }
        let spans = collect_all_spans(&views, text.as_bytes(), self.matcher.as_ref());
        if spans.is_empty() {
            return text.to_owned();
        }
        let result = apply_spans(text, spans);

        let (check_views, check_exceeded) = build_mapped_views(&result, true);
        if check_exceeded {
            return REDACTED.to_owned();
        }
        let residual = collect_all_spans(&check_views, result.as_bytes(), self.matcher.as_ref());
        if !residual.is_empty() {
            return REDACTED.to_owned();
        }
        result
    }

    /// Redacts secrets BEFORE stripping ANSI/control characters, then runs a post-scrub
    /// redaction pass for safe single-line browser UI, logs, and RFC 9457 messages.
    #[must_use]
    pub fn sanitize_for_display(&self, text: &str) -> String {
        if text.is_empty() {
            return String::new();
        }
        let first_pass = self.redact(text);
        let scrubbed = scrub_control_chars(&first_pass);
        self.redact(&scrubbed).trim().to_owned()
    }

    /// Redacts secrets, scrubs ANSI/control characters, and truncates safely to at most
    /// `max_bytes` UTF-8 bytes without ever splitting `[REDACTED]` or a UTF-8 code point.
    #[must_use]
    pub fn redact_and_truncate(&self, text: &str, max_bytes: usize) -> String {
        if max_bytes == 0 || text.is_empty() {
            return String::new();
        }
        let sanitized = self.sanitize_for_display(text);
        if sanitized.len() <= max_bytes {
            return sanitized;
        }
        let ellipsis = "...";
        let eff_ellipsis = if ellipsis.len() <= max_bytes {
            ellipsis
        } else {
            ""
        };
        let mut cut = max_bytes - eff_ellipsis.len();
        while cut > 0 && !sanitized.is_char_boundary(cut) {
            cut -= 1;
        }

        let marker_len = REDACTED.len();
        let mut search_pos = 0;
        while let Some(rel) = sanitized[search_pos..].find(REDACTED) {
            let found = search_pos + rel;
            if found >= cut {
                break;
            }
            if found < cut && cut < found + marker_len {
                cut = found;
                break;
            }
            search_pos = found + marker_len;
        }

        if !eff_ellipsis.is_empty() {
            while cut > 0 && sanitized.as_bytes()[cut - 1] == b' ' {
                cut -= 1;
            }
        }

        let mut out = String::with_capacity(cut + eff_ellipsis.len());
        out.push_str(&sanitized[..cut]);
        out.push_str(eff_ellipsis);

        let post = self.redact(&out);
        if post != out {
            if post.len() <= max_bytes {
                return post;
            }
            return if max_bytes >= REDACTED.len() {
                REDACTED.to_owned()
            } else {
                String::new()
            };
        }
        out
    }
}

/// Convenience wrapper for [`PaymosRedactor::redact`].
#[must_use]
pub fn redact_secrets(text: &str, extra_secrets: &[&str]) -> String {
    PaymosRedactor::with_secrets(extra_secrets).redact(text)
}

/// Convenience wrapper for [`PaymosRedactor::sanitize_for_display`].
#[must_use]
pub fn sanitize_for_display(text: &str, extra_secrets: &[&str]) -> String {
    PaymosRedactor::with_secrets(extra_secrets).sanitize_for_display(text)
}

/// Convenience wrapper for [`PaymosRedactor::redact_and_truncate`].
#[must_use]
pub fn redact_and_truncate(text: &str, max_bytes: usize, extra_secrets: &[&str]) -> String {
    PaymosRedactor::with_secrets(extra_secrets).redact_and_truncate(text, max_bytes)
}
