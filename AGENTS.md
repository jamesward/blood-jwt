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

- `blood-lint.json` allows `sleep_in_test`: the JWKS tests wait out real refresh windows against a real server, and `std.sys.Clock.Test` would also skip the wait in `jose.KeySet.Remote` for a fetch still in flight.
