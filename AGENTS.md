This is a Blood package (`package.blood` + `.blood` files), package and namespace `jose`.
Run `blood guide` for syntax/laws, `blood guide std` for typed stdlib signatures, and `blood guide list` for all topics.
Run `blood check` and `blood test` after edits (both auto-sync disk).

## Skills

Follow the `zen-of-projects` Skill (its "Blood Projects" section); this file records only project facts and exceptions. For the Blood language, follow the `blood` Skill; for design, domain modeling, effects and testing strategy, follow `zen-of-james`. They come from the `skills` and `blood-skill` MCP servers (in `.mcp.json` and `.kiro/settings/mcp.json`). Read the relevant ones before working.

## Layout

- `alg.blood`: `jose.Alg` and `jose.Error`.
- `key.blood`: JWKs and JWK Sets: parsing with checks, public export, RFC 7638 thumbprints, strict base64url, duplicate-member refusal.
- `jws.blood`: signing, verification over `pkg/jwt` (`jwt.verify_with`, which reads the token and checks its header and claims), choosing keys, ECDSA `r || s` / DER conversion.
- `jwks.blood`: `jose.KeySet` (`Static`, `Remote` with caching and rotation), `fetch_jwks`, `verify_remote`.
- `vectors.blood`: RFC test vectors, generated from the RFC text (don't retype them).
- `*_tests.blood`: unit tests; `interop_tests.blood` runs panva/jose in Docker and returns early without a daemon.

## Rules

- This library only adds to Blood's `pkg/jwt`. What `pkg/jwt` does (parsing tokens, header and claim checks) stays there; when it gains something this library has, drop it here.
- This is security code. Every check that refuses a token or key has a test that proves the refusal. Prefer refusing to guessing.
- Never use key material from a token header (`jwk`, `jku`, `x5u`, `x5c`). Keys come from the caller.
- A JWK is checked when parsed: RSA size and exponent, EC point on its curve, private parts matching public ones.
- Every README code example has a matching test.
- Keep `blood lint` free of findings in this package.
- `SECURITY-REVIEW.md` holds the adversarial review; re-review after changes to verification, key parsing or signing.

## Maintenance routine

`.factory/MAINTENANCE.md`, run by a scheduled routine.

## Exceptions

- What stays on top of Blood's `pkg/jwt` (it reads tokens and checks headers and claims through `jwt.verify_with`), checked against Blood 0.0.29:
  - `jose.Alg`: `jwt.Algorithm` has only HS256/384/512 and EdDSA; RS*, PS* and ES* are here.
  - `jose.Jwk`, `jose.KeyMaterial` and JWK parsing, export and thumbprints: `pkg/jwt` has no JWK; `jwt.SigningKey`/`VerifyingKey` hold only HMAC and Ed25519 keys.
  - `jose.Policy`: issuer and audience are required choices (`jose.Expect`) and a future `iat` is always refused, where `jwt.Validation` makes `issuer` optional (`Option<str>`) and defaults `audience` to `AudiencePolicy.Absent` (which refuses any token carrying `aud`). It's turned into a `jwt.Validation`: `.Value(v)` to `.Contains(v)`, `.Any` to `AudiencePolicy.Any`. `jose.Expect` stays one type for both claims rather than `AudiencePolicy`, whose `.Absent` and `.RequireNonEmpty` nobody using this library has needed.
  - Signing and verifying signatures: RSA and ECDSA through `pkg/tls`, HMAC and Ed25519 through `std.crypto`, with key choice by `kid` across a set. `jwt.sign`/`jwt.verify` take one `jwt.SigningKey`/`VerifyingKey` (HMAC or Ed25519 only) and, since 0.0.27, need `crypto.Crypto` (`pkg/crypto`) for the same primitives, so `jose.verify` and `jose.sign` would gain that need for no change in behavior. `jose.verify` goes through `jwt.verify_with`, which needs no `crypto.Crypto`, so `jwt.Error.Crypto` never reaches `jose.Error.Token`.
  - RSA and ECDSA through `pkg/tls` rather than `crypto.Crypto`'s `rsa_*`, `p256_*` and `p384_*` (0.0.29): only `crypto.awslc.Live` (FFI, `caps: [.Random]`) implements them, and `crypto.Unaudited` fails them `Unsupported`, so moving would make every caller link AWS-LC for what pure Blood does now. `crypto.Crypto.rsa_sign` takes PKCS#8 DER, not JWK components.
  - `jose.raw_to_der`: neither std nor `pkg/tls` writes a DER ECDSA signature from `r || s`. The reverse uses `tls.DerReader`. `crypto.Crypto`'s `p256_*`/`p384_*` take and return `r || s`, but only through `crypto.awslc` (above).
  - `jose.no_duplicate_members`: `std.json` keeps duplicate members without saying so.
  - `jose.KeySet.Remote`'s cache: `cache.Loading` (`pkg/cache`) coalesces loads and serves stale values while it refreshes, but it can't refetch a fresh entry because a token names an unknown `kid` without dropping the held keys (`invalidate`), has no minimum interval between fetches, and would replace held keys with an empty set.
- `blood-lint.json` allows `sleep_in_test`: the JWKS tests wait out real refresh windows against a real server, and `std.sys.Clock.Test` would also skip the wait in `jose.KeySet.Remote` for a fetch still in flight.
