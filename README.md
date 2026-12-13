# Webhook Signature Verifier Playground

Paste a raw webhook body, the signature header you received, and the shared secret. The tool recomputes the expected signature locally with WebCrypto, shows a byte-level diff against what you received, and (for timestamped schemes) decodes the timestamp and checks it against a tolerance window. It can also generate a correct signature for a test payload so you can verify your own sender.

## What it does

- Supports three schemes:
  - `HMAC-SHA256 (hex)` — plain hex signature over the raw body.
  - `HMAC-SHA256 (base64)` — plain base64 signature over the raw body.
  - `Stripe-style t=,v1=` — HMAC-SHA256 hex over `"<timestamp>.<body>"`, with the timestamp decoded from the header and checked against a tolerance window.
- Parses headers with multiple `v1=` values (Stripe's rotation format) and accepts a match against any of them.
- Shows a byte-by-byte diff between the recomputed signature and the received one, so you can see exactly where they diverge.
- Generates a fresh signature for the current body and secret, including the exact signed payload string, so you can compare against your own sender.

## How to run

Open `index.html` directly from the file system in a modern browser. No server, no build step, no network access required. All computation happens locally via WebCrypto.

## How to test

```
node tests/logic.test.js
```

The test file uses only Node's built-in `assert` module and requires `../assets/logic.js`. It exits non-zero on failure.

Real output from a passing run:

```
ok - bytesToHex converts
ok - hexToBytes round-trips
ok - hexToBytes rejects odd length
ok - hexToBytes rejects non-hex
ok - base64 round-trips
ok - parseSignatureHeader handles plain value
ok - parseSignatureHeader handles stripe format
ok - parseSignatureHeader handles multiple v1
ok - parseSignatureHeader rejects empty
ok - parseSignatureHeader rejects stripe without t
ok - parseSignatureHeader rejects stripe without v1
ok - buildSignedPayload for stripe
ok - buildSignedPayload for plain
ok - buildSignedPayload stripe without timestamp throws
ok - diffHex marks matching bytes
ok - diffHex marks differing bytes
ok - diffHex handles length mismatch
ok - safeEqual true for equal strings
ok - safeEqual false for different strings
ok - safeEqual false for different lengths
ok - checkTolerance within window
ok - checkTolerance outside window
ok - checkTolerance rejects negative tolerance
ok - 23 checks passed
```

## Limits

- Only HMAC-SHA256 is supported. Other algorithms (SHA1, SHA512, Ed25519, RSA) are out of scope.
- The Stripe scheme assumes the standard `t=<unix>,v1=<hex>` layout. Custom prefixes or additional fields are ignored.
- The byte-level diff compares the first received signature against the recomputed one. When multiple `v1=` values are present, matching is checked against all of them, but the diff view only shows the first.
- `safeEqual` is a best-effort constant-time comparison in JavaScript; it is not a hardened cryptographic primitive.
- Timestamp tolerance uses the browser's local clock. Clock skew on the machine will affect the result.
- No signature verification is performed server-side; this is a local debugging aid only.
