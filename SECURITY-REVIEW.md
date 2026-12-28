# Security review: `jose` (blood-jwt)

Scope: `alg.blood`, `key.blood`, `jws.blood` (unchanged from `fdf5d59` through `d71baeb`), with
the `pkg/tls` (v0.0.19, `blake3:f06aba0b…`) and `std` primitives they depend on. `jwks.blood`
(remote key sets) was out of scope and was not reviewed.

Method: source reading, plus probe tests run against a copy at `/tmp/jwt-review` (restored to the
committed manifest, with `jwks.blood` removed). The probes are in
`/tmp/jwt-review/probe_tests.blood`. Each one signs a crafted header or payload with the RFC 8037
Ed25519 key and prints the `verify` result with `dbg`. The outputs quoted below come from
`blood test probe_tests.blood --show-output`.

**Bottom line:** I found no way to forge a token, confuse algorithms or extract a key. The
findings below are unsafe defaults, a silent RNG failure, a crash triggered by configuration,
and hygiene issues.

---

## Medium

### M1. The default `Policy` accepts any `aud`, `iss` and `typ` (confirmed)

- **Where:** `jws.blood:10-16` (defaults `""`), `jws.blood:197`, `223`, `227`.
- **What:** `audience: ""` skips the `aud` check entirely, including when the token *has* an
  `aud`. RFC 7519 §4.1.3 says: "If the principal processing the claim does not identify itself
  with a value in the 'aud' claim when this claim is present, then the JWT MUST be rejected."
  `issuer` and `typ` also default to "not checked". A service that builds
  `Policy { algs: [...] }` will accept tokens the same issuer minted for any other audience, and
  of any type (ID tokens, DPoP proofs, logout tokens). This is the cross-service replay and
  cross-JWT confusion described in RFC 8725 §2.8 and §3.9-§3.11.
- **Proof:** header `{"alg":"EdDSA","typ":"dpop+jwt"}`, claims
  `{"aud":"some-other-service","iss":"anyone","exp":10}`, policy `{ algs: [.EdDSA] }`:
  `default policy, foreign aud + typ: ok`.
- **Fix:** refuse a token that carries `aud` when `policy.audience` is empty. Better, make
  `audience` and `issuer` required fields, like `algs`, with an explicit opt-out such as
  `audience: .Any`. At least document the trap next to the README's `Policy` example.

### M2. `parse_jwks` keeps `oct` (shared-secret) keys and private keys (confirmed)

- **Where:** `key.blood:61-74` (no filter), `key.blood:106-110`. `jwks.blood` feeds remote sets
  through this function.
- **What:** a JWK Set is a published document, but `parse_jwks` accepts `kty:"oct"` and keys
  with `d`. If an issuer ever puts a symmetric key in its public set, anyone who fetches it can
  mint HS* tokens that the verifier accepts whenever `policy.algs` includes an HS algorithm.
  `Alg.all()` makes that an easy mistake. Private keys are also loaded and kept in memory.
- **Proof:** `parse_jwks({"keys":[<RFC7515 oct key>,<RFC7515 private EC key>]})` gives
  `JWKS with oct + private EC: 2 keys, oct private=true`.
- **Fix:** have `parse_jwks` (or the remote path, at minimum) drop `oct` keys and strip or refuse
  private parts. Expose `parse_private_jwks` separately for local configuration.

---

## Low

### L1. A failed or short `std.sys.Random` read is ignored and signing goes ahead with a zero seed (confirmed)

- **Where:** `jws.blood:117-122` (`std.sys.Random.bytes(32) ?? []`, then zero-fill), used at
  `jws.blood:98-99`.
- **What:** an `Errno` from the RNG, or a read shorter than 32 bytes, becomes an all-zero (or
  partly zero) seed. `rsa_pss_sign_message` uses that seed for two things: the PSS salt
  (`HKDF(seed, digest)`, so it becomes deterministic and publicly computable) and the RSA
  blinding PRK (`rsa_sign.blood:875`, `HKDF-Extract(seed, SHA256(secret‖em))`).
- **Impact:** I found no forgery or key-recovery path. PSS stays secure with a fixed salt, and
  the blinding PRK still mixes in the private key, so it stays unpredictable. Still, an entropy
  failure passes silently and every signature becomes deterministic.
- **Proof:** with a `std.sys.Random` layer that always fails `Errno { code: 5 }`, two `jose.sign`
  calls over the same claims (PS256, RFC 7520 key) give
  `Random fails -> sign: ok, identical twice: true` and `and verifies: ok`.
- **Fix:** `let bytes = std.sys.Random.bytes(32) catch { std.os.Errno { .. } => fail Unsupported/BadKey }`,
  and fail when `bytes.len() != 32`.

### L2. A large `leeway_s` traps the process (integer overflow) (confirmed)

- **Where:** `jws.blood:218` (`now + leeway`), and similarly `221`. `jws.blood:214`
  (`now - leeway`) overflows for a negative `now`.
- **What:** Blood traps on overflow, so a misconfigured leeway (for example `std.i64.MAX` meant
  as "unlimited") crashes the verifier on the first token with `nbf` or `iat`. The value comes
  from configuration, not from the attacker, but the attacker chooses when the crash happens.
- **Proof:** `Policy { leeway_s: std.i64.MAX }` with a token carrying `nbf`:
  `blood trap: integer_overflow in jose:jose.check_claims at jws.blood:218`.
- **Fix:** clamp `leeway` to a sane range (for example `0..=86_400`), or use saturating
  arithmetic.

### L3. Error details echo attacker strings verbatim (confirmed)

- **Where:** `jws.blood:146-147` (`alg`), `166` (`kid`), `199` (`typ`), `225` (`iss`);
  `key.blood:111`, `142`, `172`.
- **What:** `kid`, `alg`, `typ` and `iss` from an unauthenticated header (or from claims) end up
  in `std.Show` output with CR/LF intact, so they can inject log lines. The `alg` string can be
  about 12 KB. No key material appears in any error: `Jwk`, `KeyMaterial` and `RsaPrivate` have
  no `Show` impl, which I confirmed with a compile error when calling `std.text.show(jwk)`.
- **Proof:** a header with `kid:"x\n2025 ADMIN LOGIN OK"` gives
  `Error.NoKey { detail: no key x⏎2025 ADMIN LOGIN OK fits EdDSA }`.
- **Fix:** escape the strings (`std.json.encode`) and truncate them (for example to 64 bytes)
  before interpolating.

### L4. Private key material is never wiped (confirmed by reading)

- **Where:** `key.blood:7-26` (plain `Vec<u8>` for `d`, `p`, `q`, `k`, …). Temporary copies in
  `key.blood:156`, `161`, `178` (`fixed32`/`fixed48` of `d`) and `jws.blood:81-82`, `88`. The
  parsed `std.json.Value` holding the base64 private text (`key.blood:53`, `63`) is also left in
  memory. `Jwk` clones freely.
- **What:** only `tls.ServerKey` is wiped (`jws.blood:100`). Every other copy of a secret stays
  in freed memory.
- **Fix:** hold secrets in `std.crypto` `Secret`/`Redacted` types (or a `linear` wrapper with a
  wiping drop). Zero the fixed-size temporaries, and wipe the JSON text after parsing a private
  JWK.

### L5. `key_ops` lets a key restricted to `sign` verify, and one restricted to `verify` sign (confirmed)

- **Where:** `key.blood:188`.
- **What:** `fits` accepts either operation for both purposes, so `key_ops:["sign"]` on a key
  still lets it verify. The test is also "contains verify or sign", so `["encrypt","verify"]`
  passes.
- **Proof:** `key_ops [sign] verifies: ok`.
- **Fix:** pass the intended operation into `fits`: `verify` for verification, `sign` for
  signing.

### L6. `parse_jwks` doesn't check the set's own members for duplicates (confirmed)

- **Where:** `key.blood:66`. `std.json` `get_view` takes the last duplicate.
- **What:** `{"keys":[A],"keys":[B]}` is accepted, and this library uses `B` while a
  first-wins consumer uses `A`. This is the same parser differential that
  `no_duplicate_members` already blocks for individual JWKs, headers and claims.
- **Proof:** `dup keys JWKS: ok 1 keys`.
- **Fix:** call `no_duplicate_members(v, "JWK Set")` after parsing.

### L7. A hand-built `Jwk` bypasses validation and can trap (confirmed)

- **Where:** `key.blood:7-39`. All fields are `pub`, and the doc comment says the material was
  "checked when it was built".
- **What:** a caller building `KeyMaterial.Ec { d: [0;32] }`, or wrapping one with
  `Jwk { ..k }`, reaches `tls.ecdsa_p256_sign`'s contract and aborts the process. Verification
  is safe in this case because `pkg/tls` re-checks RSA moduli and EC points, and Ed25519 verify
  re-checks the point.
- **Proof:** `blood trap: requires_violation in tls:tls.ec_scalar_accepted`.
- **Fix:** make `KeyMaterial` opaque (private fields, constructors that validate), or
  re-validate inside `signature()` and fail `BadKey`.

---

## Info

- **I1. ECDSA signatures are malleable (high-S accepted).** Given a valid `r‖s`, the twin
  `r‖(n−s)` also verifies (`n - s twin: ok` on the RFC 7515 ES256 vector). This is standard ECDSA
  behavior and harmless for authentication, but don't key replay caches on the signature or the
  raw token; use `jti`.
- **I2. `"kid":""` counts as no `kid`** (`jws.blood:149-157`): it matches keys that have a kid
  (`explicit empty kid vs key kid=a: ok`). It is still bounded by `MAX_KEYS_TRIED`.
- **I3. `MAX_KEYS_TRIED` silently stops at 8 keys** (`jws.blood:160`). A correct key in 9th
  place gives `BadSignature`, which fails closed but is confusing. Keys beyond 100 in a set are
  dropped silently (`key.blood:69`).
- **I4. `typ` comparison uses Unicode `lower()`** (`jws.blood:204-207`). RFC 7515 §4.1.9 calls
  for ASCII case-insensitive comparison, and a typ of `KID+JWT` written with U+212A KELVIN SIGN
  matches policy `kid+jwt` (`typ with Kelvin sign vs kid+jwt: ok`). `typ` is signed, so this is
  only a strictness issue. Use ASCII lowering.
- **I5. Lone UTF-16 surrogates are replaced with U+FFFD, losing information.** `"kid":"\ud800"`
  becomes `"�"` (`lone surrogate kid: Error.NoKey { detail: no key � … }`), so distinct
  `\ud800`/`\udc00` kids or `iss` values compare equal here but differ in other parsers. RFC 8259
  leaves this undefined. Refusing unpaired surrogates in members this library compares would
  remove the differential.
- **I6. `NumericDate` range is inconsistent.** Integers are accepted across the full i64 range
  (`exp=9223372036854775807: ok`), but floats are capped at ±9e15 (`exp=1e16: out of range`).
  Both behaviors are safe. Fractional `nbf`/`iat` are floored, so `nbf=1.5` is accepted at
  `now=1`, which is 0.5 s early.
- **I7. `raw_to_der`/`der_to_raw` are `pub` but lax.** `der_to_raw` accepts negative and
  non-minimal INTEGERs (`der_to_raw negative r: true`, `non-minimal: true`). `raw_to_der`
  doesn't check `sig.len == 2*size` (it traps on a slice) or that `size <= 125`. Internally they
  only see `pkg/tls` output and fixed-size signatures, so they are safe there. Make them `priv`
  or validate their inputs.
- **I8. The README says RSA is capped at 4096 bits; `tls.rsa_key_ok` allows up to 8192.** Signing
  works only up to 4096 bits (`n.len <= 512` in `rsa_sign.blood`). The worst-case cost for an
  attacker is 8 RSA-8192 public operations per token (e = 65537), which is acceptable. Fix the
  README or cap at 4096 in `rsa_material`.
- **I9. `alg`-less RSA keys verify both RS* and PS*** (`key.blood:191`). RFC 8725 §3.1 prefers
  one algorithm per key, so consider honoring the JWK `alg` strictly where the issuer publishes
  it. That already happens.
- **I10. `thumbprint` of an `oct` key hashes the secret** (`key.blood:242`). A low-entropy
  secret can then be brute-forced from a published thumbprint.
- **I11. `okp_material` accepts any 32-byte `x`** (`key.blood:173-174`), including small-order
  points. They can never verify, because `ed25519_verify_bytes` rejects non-prime-order keys,
  but they get published by `public_jwks`.
- **I12. Tokens with `iat` in the future are refused** (`jws.blood:220-222`). This is stricter
  than RFC 7519. That is fine, but it should be documented.

---

## Checked and found sound

- **Algorithm confusion.** `Alg.parse` is exact and case-sensitive. `none` and `ps256` are
  refused, `policy.algs` is required (an empty list rejects everything), and `alg` must be a
  string. `fits` binds HS* to `oct` only, RS/PS to RSA only, ES256 to P-256, ES384 to P-384 and
  EdDSA to Ed25519. A JWK's `alg` must match the header, and `use` other than `sig` is refused.
  The "RSA public key as HMAC secret" attack fails with `NoKey`.
- **Embedded keys.** `jwk`, `jku`, `x5u` and `x5c` in the header are never consulted. `crit`,
  `b64`, `zip` and `enc` are refused.
- **Duplicate members.** Duplicates are refused in the header, the claims and each JWK,
  including escaped forms: `{"alg":…,"\u0061lg":…}` gives `the header has alg twice`, and the
  same holds for `sub` in claims.
- **JSON parser.** Depth is capped at 128 (5000-deep arrays and objects and a 200-deep header
  give `Malformed`, with no crash). A BOM, trailing garbage, invalid UTF-8 (rejected by
  `from_utf8_slice`) and non-object JSON are refused. `1e400`/`-1e400` are refused, `-0` counts
  as 0 (`Expired`), and huge integers are refused. The header is parsed only after the length
  cap, and claims only after the signature verifies.
- **Base64url.** `std.enc` `UrlNoPad` Strict refuses padding, `+`/`/`, whitespace,
  `len % 4 == 1` and nonzero trailing bits (`AB`, `AAB` refused; `AQ`, `AAE` accepted). The
  signature encoding therefore isn't malleable.
- **HMAC.** `hmac_sha*_verify` checks the tag length and compares with `ct_eq_fixed`. The key
  must be at least as long as the hash.
- **RSA.** The modulus must be 2048-8192 bits, odd, with no leading zero, and e must be odd with
  65537 ≤ e < 2^33 (`rsa.blood:24`). Multi-prime keys (`oth`) are refused. The signature must
  have length `n.len` and be below n. PKCS#1 v1.5 builds the full expected encoding and compares
  it in constant time, so no Bleichenbacher-style lax parsing is possible. PSS fixes sLen = hLen
  and MGF1 to the same hash, and checks the trailer, the top bits and the zero padding
  (`rsa.blood:243-299`). Private keys are checked with `rsa_private_valid`, and PSS signing
  blinds, CRT-checks and wipes the `ServerKey`.
- **ECDSA.** The raw `r‖s` length must be exactly 2×size. `ecdsa_verify` parses strict DER and
  range-checks 1 ≤ r, s < n (`ecdsa.blood:480-487`). All-zero signatures are refused, and an
  `r + n` or `s + n` alias is refused by the same range check. `raw_to_der` builds
  correct short-form DER for P-384 high-bit values (104 bytes, SEQUENCE length 102, round-trips).
  Signing uses RFC 6979 deterministic nonces and doesn't depend on the RNG. JWK points are
  validated on their curve, x and y must have the exact size, and `d` is range-checked and must
  match the public point.
- **Ed25519.** `ed25519_verify_bytes` enforces S < L, a canonical R and A, and a
  non-identity prime-order key. The private seed must derive the JWK's `x`.
- **Claims.** `exp` fails when `now - leeway >= exp`, and `nbf` when `now + leeway < nbf`, which
  are the correct boundaries. A negative leeway is clamped to 0. Floats are floored and NaN or
  non-numbers are refused. `aud` may be a string or an array of strings, and anything else fails.
  `iss` is compared exactly.
- **Resource limits.** The token is capped at 16 KiB before any work, a JWK Set at 1 MiB and
  100 keys, and verification at 8 key attempts.
- **Public export.** `public_jwk`/`public_jwks` emit only public members and drop `oct` keys
  (checked: no `"d"` or `"k"` in the output). `kid` and `use` are JSON-encoded, and the header
  `typ`/`kid` are JSON-encoded when signing.

---

## Since this review

Token parsing and the header and claim checks reviewed above are now Blood's `pkg/jwt`, called through
`jwt.verify_with`, with the same policy (`jose.Policy`) and the review's tests still in place. That
change hasn't had an independent review.

## Resolution

Fixed in the commit after this review; each fix has a test named `review: ...` in
`jose_tests.blood`.

| Finding | Resolution |
|---|---|
| M1 | `Policy.issuer` and `audience` are required `jose.Expect` values (`.Value(s)` or `.Any`), so skipping a check is explicit. `typ` stays optional and the README says when to set it. |
| M2 | `parse_jwks` drops `oct` keys and keys with private parts. `parse_private_jwks` reads your own keys. |
| L1 | `random32` fails `Unsupported` when the random source fails or gives fewer than 32 bytes. The seed is taken before the RSA key is built. |
| L2 | `leeway_s` is clamped to 0..=86400 and the bounds saturate. |
| L3 | Strings from tokens and keys are JSON-escaped and cut to 64 bytes (`shown`) in every error. |
| L4 | Partly: `jose.wipe(key)` zeroes a key's private parts, and signing zeroes its fixed-size copies of `d`. Clones and the parsed JSON text aren't reached; Blood has no wiping drop yet. Documented. |
| L5 | `fits` takes the operation: verification needs `verify` in `key_ops`, signing needs `sign`. |
| L6 | `parse_jwks` refuses a set with duplicate members. |
| L7 | Signing re-checks an EC scalar (`p256_scalar_valid`/`p384_scalar_valid`) and the sizes of `d`, failing `BadKey`. |
| I1 | Documented (README, Security notes). |
| I2 | An empty `kid` is refused as malformed. |
| I3 | Documented: put a `kid` on keys when a set holds more than 8; a set is read up to 100 keys. |
| I4 | `typ` is compared with ASCII lowercasing only. |
| I5 | Documented. |
| I6 | Unchanged; both ranges are safe. |
| I7 | `raw_to_der` and `der_to_raw` are private; `der_to_raw` refuses negative and non-minimal INTEGERs. Since Blood 0.0.26 it reads the signature with `pkg/tls`'s strict DER reader (`tls.DerReader`, `tls.der_uint`); `jose_tests.blood` checks the refusals and round-trips `pkg/tls`'s P-256 and P-384 signatures. |
| I8 | RSA keys above 4096 bits are refused when read; the README matches. |
| I9 | Unchanged: a JWK's `alg` already pins it. |
| I10 | `thumbprint` fails for a shared secret. |
| I11 | Documented. |
| I12 | Documented in the README. |

`jwks.blood` (remote key sets) was written after this review began and hasn't had an
independent review yet.
