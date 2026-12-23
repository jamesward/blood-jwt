# blood-jwt

JSON Web Tokens for [Blood](https://github.com/anomalyco/blood): JWS signing and verification,
JWKs and JWK Sets, and remote key sets with rotation. Package and namespace `jose`.

> Blood is pre-alpha, and so is this library. Its cryptography comes from Blood's `pkg/tls` and
> `std.crypto`, which are unaudited. Don't rely on it in production yet.

Blood ships `pkg/jwt`, which covers HMAC and EdDSA only. Identity providers sign access tokens
with RSA or ECDSA and publish their keys as a JWK Set, which is what this library adds.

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
    issuer: "https://issuer.example",
    audience: "https://mcp.example/mcp",
    typ: "at+jwt",
}
let verified = jose.verify(token, keys, policy, now_s)?
let subject = verified.claims.get("sub")?.as_str()
```

`jose.verify` checks, in order:

- The token is at most `policy.max_len` bytes (16 KiB) and has three strictly base64url parts.
- The header is a JSON object without duplicate members, its `alg` is one `policy.algs` lists
  exactly, and it asks for nothing unsupported (`crit`, `b64`, `zip`, `enc` are refused). When
  `policy.typ` is set, `typ` must match.
- A key verifies the signature. With a `kid`, only keys with that `kid` are tried. A key must
  fit the algorithm: HMAC only with `oct` keys at least as long as the hash, RSA only with RSA
  keys, each curve only with its own algorithm, and the JWK's `alg`, `use` and `key_ops` must
  allow it. Keys named in the header (`jwk`, `jku`, `x5u`, `x5c`) are never used. At most 8
  keys are tried per token.
- Only then are the claims decoded: a JSON object without duplicate members, with `exp`
  (required unless `require_exp: false`), `nbf` and `iat` checked against `now` with
  `leeway_s`, and `iss` and `aud` when the policy sets them.

`jose.verify_jws` checks the signature and header alone, for payloads that aren't JWTs.

## Signing

```blood
let key = jose.parse_jwk(private_jwk_json)?
let token = jose.sign("{\"sub\":\"ada\",\"exp\":2000000000}", key, .ES256, "JWT")?
```

The header holds `alg`, `typ` (unless `""`) and the key's `kid`. Signing needs
`std.sys.Random` for the PSS salt.

## Keys

`jose.parse_jwk` and `jose.parse_jwks` check each key as they read it: an RSA modulus of 2048
to 4096 bits with a valid exponent, an EC point on its curve, an Ed25519 key of the right size,
and private parts that match the public key. A JWK Set leaves out keys it can't use (RFC 7517
§5) and keeps the rest. `jose.public_jwks(keys)` publishes the public halves, and
`jose.thumbprint(key)` is the RFC 7638 thumbprint.

## Remote key sets

```blood
let source = jose.JwksSource { url: "https://issuer.example/.well-known/jwks.json" }
provide { jose.KeySet.Remote(source) } {
    let verified = jose.verify_remote(token, policy, now_s)?
}
```

`jose.KeySet.Remote` fetches the set over HTTPS (redirects aren't followed, private addresses
are refused) and caches it for `max_age_s` (an hour). A token naming a `kid` the set doesn't
hold makes it fetch again, because the issuer may have rotated its keys, but at most once per
`min_refresh_s` (a minute). When a refresh fails, the keys already held stay in use.
`jose.KeySet.Static(keys)` serves a fixed list.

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
