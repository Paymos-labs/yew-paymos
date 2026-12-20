# Security Policy

## Reporting a Vulnerability

Please report security issues privately to **security@paymos.io** (PGP or encrypted channel available upon request). Do not open public GitHub issues for suspected vulnerabilities.

We acknowledge security reports within 2 business days and coordinate disclosure with reporters before publishing advisories.

## Browser / WebAssembly Security Model

1. **Zero API Secrets in Client WASM Bundles:**
   - Never embed `pk_*`, `rk_*`, `sk_*`, or `whsec_*` credentials in browser-compiled WebAssembly code.
   - Leave `ssr-verify` disabled for `wasm32-unknown-unknown` targets (the crate's default configuration).
   - Create invoices and verify webhooks strictly on your trusted backend or SSR server, then pass only the resulting Hosted Checkout URL and non-sensitive display metadata to your Yew frontend.
2. **Hosted Checkout URL Allowlist (`PaymosCheckoutButton`):**
   - Only `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` (`1..=128` ASCII `[A-Za-z0-9][A-Za-z0-9_-]*`, no query/fragment/userinfo/port/percent-encoding/traversal/credential prefixes) are rendered as `<a href="..." target="_blank" rel="noopener noreferrer">`.
   - Any invalid input renders a disabled `<button type="button">` with no `href`.
3. **Webhook Verification (`ssr-verify`):**
   - Accepts only the canonical `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`) verified over exact raw UTF-8 body bytes (`{t}.{raw_body}`).
   - Rejects non-identity `Content-Encoding` (`415`), payloads above `1 MiB` (`413`), duplicate or non-canonical signature headers (`400`), and timestamps outside `0..=86_400s` (`401`).
   - Evaluates all `(secret, v1)` pairs in constant time without short-circuiting and performs constant-work dummy HMAC evaluation on missing/malformed secrets.
4. **Secret Redaction & RFC 9457 Error Hygiene:**
   - `PaymosRedactor` scrubs ANSI/C1 control sequences and redacts credentials, auth headers, `v1=` hex signatures, and explicit caller secrets in strict `O(N)` time before display or logging.
   - Never expose raw backend exception strings in browser UIs or HTTP error responses; return sanitized RFC 9457 `application/problem+json` documents (`https://paymos.io/docs/errors/codes`).

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.x` | Yes |
