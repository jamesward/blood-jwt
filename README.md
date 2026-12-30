# blood-jwt

What Blood's own [`pkg/jwt`](https://github.com/anomalyco/blood/tree/main/pkg/jwt) leaves out of
JSON Web Tokens: RSA and ECDSA signatures, JWKs and JWK Sets, and remote key sets with rotation.
Package and namespace `jose`.

> Blood is pre-alpha, and so is this library. Its cryptography comes from Blood's `pkg/tls` and
> `std.crypto`, which are unaudited. Don't rely on it in production yet.

`pkg/jwt` signs and verifies with HMAC and Ed25519 keys, and has a hook for other algorithms. Identity
providers sign access tokens with RSA or ECDSA and publish their keys as a JWK Set. This library
adds those through the hook, so `pkg/jwt` still reads every token and checks its header and
claims, and a verified token is a `jwt.RawToken`. If you hold an HMAC or Ed25519 key yourself and
need no JWKs, use `pkg/jwt` alone.

| Algorithm | Verify | Sign |
|---|---|---|
| HS256, HS384, HS512 | Yes | Yes |
| RS256, RS384, RS512 | Yes | No (see below) |
| PS256, PS384, PS512 | Yes | Yes |
| ES256, ES384 | Yes | Yes (RFC 6979 deterministic nonces) |
| EdDSA (Ed25519) | Yes | Yes |

RS* signing isn't offered: `pkg/tls` exports no constant-time RSA private operation for
PKCS#1 v1.5 padding, and a variable-time one would leak the key. Sign with PS256 instead; every
library that verifies RS256 verifies PS256 too. P-521 (ES512), JWE and the JWS JSON
serialization aren't supported.

## Verifying a token

```blood
let keys = jose.parse_jwks(jwks_json)?
let policy = jose.Policy {
    algs: [.RS256, .ES256],
    issuer: .Value("https://issuer.example"),
    audience: .Value("https://mcp.example/mcp"),
    typ: "at+jwt",
}
let verified = jose.verify(token, keys, policy, now_s)?
let subject = verified.claims.sub
```

`algs`, `issuer` and `audience` are required. Writing `.Any` for `issuer` or `audience` skips
that check, and it should be a deliberate choice: without an audience check, a token the same
issuer minted for another service verifies here (RFC 8725 §3.9). Set `typ` too where the issuer
types its tokens (`at+jwt` for OAuth access tokens, RFC 9068), so a token of another kind
can't pass for an access token. `verified.claims` holds the registered claims; read the others from
`verified.payload_json`.

`jose.verify` checks, in order:

- The token is at most `policy.max_len` bytes (16 KiB), and its header is one `pkg/jwt` accepts:
  strict base64url and JSON, no duplicate members, nothing unsupported (`crit`, `b64`, `zip`,
  `enc`). Its `alg` is one `policy.algs` lists exactly.
- A key verifies the signature. With a `kid` (which must not be empty), only keys with that
  `kid` are tried. A key must fit the algorithm: HMAC only with `oct` keys at least as long as
  the hash, RSA only with RSA keys, each curve only with its own algorithm, and the JWK's
  `alg`, `use` and `key_ops` (`verify`) must allow it. Keys named in the header (`jwk`, `jku`,
  `x5u`, `x5c`) are never used. At most 8 keys are tried per token, so put a `kid` on your
  keys when a set holds more.
- When `policy.typ` is set, `typ` must match.
- Only then does `pkg/jwt` decode and check the claims: `exp` (required unless
  `require_exp: false`), `nbf` and `iat` against `now` with `leeway_s` (at most a day), `iss` and
  `aud`. A token whose `iat` is in the future is refused, which is stricter than RFC 7519.

A refused token fails `jose.Error.Token { error }`, with `pkg/jwt`'s reason in `error`; `.NoKey`
means no key fits it. Error messages quote a token's strings escaped and cut to 64 bytes, so they're
safe to log.

`jose.verify_jws` checks the signature and header alone, for payloads that aren't JWTs.

## Signing

```blood
let key = jose.parse_jwk(private_jwk_json)?
let token = jose.sign("{\"sub\":\"ada\",\"exp\":2000000000}", key, .ES256, "JWT")?
```

The header holds `alg`, `typ` (unless `""`) and the key's `kid`. The key's `key_ops`, when
set, must include `sign`. PS* signing needs `std.sys.Random` for its salt and fails when the
random source does; ES* and EdDSA nonces are deterministic (RFC 6979, RFC 8032).

## Keys

`jose.parse_jwk` checks a key as it reads it: an RSA modulus of 2048 to 4096 bits with a
valid exponent, an EC point on its curve, an Ed25519 key of the right size, and private parts
that match the public key.

- `jose.parse_jwks` reads a published set, such as an issuer's: it leaves out keys it can't
  use (RFC 7517 §5) and also shared secrets and keys with private parts, which never belong in
  a published set. It reads at most 100 keys.
- `jose.parse_private_jwks` reads a set of your own keys, secrets included.
- `jose.public_jwks(keys)` publishes the public halves; `jose.thumbprint(key)` is the RFC 7638
  thumbprint (shared secrets have none).
- `jose.wipe(key)` zeroes a key's private parts. Copies made earlier, by cloning it or in the
  JSON it was read from, aren't reached; Blood has no way yet to wipe memory as it's freed.

A key built by hand, without `parse_jwk`, isn't checked until it's used. Signing re-checks its
private parts.

## Remote key sets

```blood
let source = jose.JwksSource { url: "https://issuer.example/.well-known/jwks.json" }
provide { tls.Unaudited, jose.KeySet.Remote(source) } {
    let verified = jose.verify_remote(token, policy, now_s)?
}
```

`jose.KeySet.Remote` needs a `tls.Tls` layer for HTTPS, such as `tls.Unaudited`, provided once at
`main` or test scope. A package that provides one depends on `pkg/tls` itself:
`Dep { name: "tls", source: .Blood, caps: [.Fs] }`. `jose.fetch_jwks` takes `http.Tls` as
before: `provide { http.tls.Live, http.DnsLookup }` inside a `tls.Tls` provider.

`jose.KeySet.Remote` fetches the set over HTTPS (redirects aren't followed, private addresses
are refused) and caches it for `max_age_s` (an hour). A token naming a `kid` the set doesn't
hold makes it fetch again, because the issuer may have rotated its keys, but at most once per
`min_refresh_s` (a minute, never under a second). One worker fetches at a time; the others use
the keys held meanwhile, or wait for the first ones. When a refresh fails, or brings an empty
set, the keys held stay in use for up to `max_stale_s` (a day) after the last successful fetch,
and are refused after that. A first load that fails is retried after 5 seconds at the soonest.
`jose.verify_remote` checks the token's header before asking for keys, so a token it would
refuse can't make the set refresh. The cache lives as long as the `provide` that holds the
layer, so provide it once, around the server.
`jose.KeySet.Static(keys)` serves a fixed list.

## Security notes

- Adversarial reviews of verification, key parsing and signing
  ([`SECURITY-REVIEW.md`](SECURITY-REVIEW.md)) and of remote key sets
  ([`SECURITY-REVIEW-JWKS.md`](SECURITY-REVIEW-JWKS.md)) are in the repository, with how each
  finding was resolved.
- ECDSA signatures are malleable: `(r, n - s)` verifies as well as `(r, s)`. Don't key a
  replay cache on the signature or the token text; use `jti`.
- In a JWK, strings with unpaired UTF-16 surrogates read as U+FFFD, so two such `kid`s compare
  equal. In a token they're refused.
- An Ed25519 public key of small order is accepted when read, but never verifies anything.

## Testing

```sh
blood test     # unit tests, plus the Docker interop tests when a daemon answers
blood check && blood lint
```

| File | Covers |
|---|---|
| `jose_tests.blood` | RFC 7515, 7520, 8037 and 7638 vectors; signing round trips; refused tokens, keys and claims |
| `jwks_tests.blood` | Fetching, caching, rotation, the refresh limit, URL checks |
| `interop_tests.blood` | panva/jose 6.3.1 in Docker: its tokens verify here, ours verify there |
| `readme_tests.blood` | The examples in this README |

The vectors in `vectors.blood` are generated from the RFC text, not retyped.

## License

MIT
