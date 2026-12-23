# Security review: `jose` remote key sets (`jwks.blood`)

Scope: `jwks.blood` at `564af2b` (`KeySet`, `KeySet.Static`, `KeySet.Remote`, `fetch_jwks`,
`peek_kid`, `verify_remote`), plus the parts of `pkg/http` (`h1/stream_client.blood`,
`fetch.blood`), `pkg/http/tls` (`native_tls/provider.blood`), `pkg/tls` and `std.sys.Clock` it
relies on, from `/nix/store/swlxc8igif8q7lczx9jsh7v840qgdryj-source`. `alg.blood`, `key.blood` and
`jws.blood` were reviewed in `SECURITY-REVIEW.md`; they are re-checked here only where
`jwks.blood` feeds them.

Method: source reading, plus probe tests in a copy at `/tmp/jwks-review`
(`/tmp/jwks-review/probe_tests.blood`, run with `blood test probe_tests.blood -k <P> --show-output`).
The probes use a local fake JWKS server (modelled on `jwks_tests.blood`) that can delay, trickle,
send raw replies or fail, and the live network for the TLS checks. Outputs below come from the
unmodified `jwks.blood`. A fix sketch for H1 and M1 is in `/tmp/jwks-review/fix-sketch.diff`; with it
applied, the probes P1, P2b, P3b and P4 and the existing `jwks_tests.blood` pass.

**Bottom line:** I found no way to get a forged token accepted or to make the verifier load an
attacker's keys. TLS certificate checks are on, redirects aren't followed, private addresses are
refused after DNS resolution, and the body size and total time are capped. The serious problems
are in the cache's concurrency. Any client that can send tokens can crash a multi-worker verifier
(H1). Before the first successful load, every request fetches the set, with no rate limit and no
single-flight (M1).

---

## High

### H1. Concurrent workers crash the process on a `u64` underflow in the cache-age checks (confirmed)

- **Where:** `jwks.blood:47-51` (`now` is read at 47, outside the lock; `now - fetched` at 49,
  `now - tried` at 51), with the stamp written at 56 and 63.
- **What:** each worker reads `std.sys.Clock.now()` and then takes the mutex. Worker A can read
  `now = t0`, then block on the mutex. Meanwhile worker B reads `t1 > t0`, decides to fetch and
  stores `tried_ns = t1`. When A gets the lock, it computes `t0 - t1`. Blood checks integer
  overflow by default, so this traps and aborts the whole process. It isn't a recoverable error.
  The mutex is contended on every call, because every call clones the whole key set under it
  (line 48). That contention makes the window wide.
- **Attack:** any unauthenticated client sends tokens whose header names a `kid` the set doesn't
  hold (no valid signature needed: `peek_kid` runs first). With the default `min_refresh_s = 60`,
  the first refresh after load stamps `tried_ns`, and the workers that are already waiting trap.
- **Proof:** `probe P3c` uses default limits, with 16 `par_map` workers calling
  `KeySet.keys("nope")` in a loop. It crashed at the first refresh, about 60 s in:
  ```
  blood trap: integer_overflow in jose:jose.KeySet.Remote#… at jwks.blood:51
  real 1m5.716s
  ```
  `probe P3b` (`min_refresh_s = 1`) trapped at the same line in 3 out of 3 runs, and `probe P3`
  (`min_refresh_s = 0`) trapped as well.
- **Fix:** decide and claim the fetch in one critical section, and read the clock inside it.
  Then no other worker's stamp can be later than `now`. Also use saturating subtraction
  (`if now > then { now - then } else { 0 }`), because `std.sys.Clock` is a service and a
  caller's layer (a test clock, a wrapped clock) may not be monotonic. See
  `/tmp/jwks-review/fix-sketch.diff`. With it applied, P3b ran 4.5 M calls with 9 fetches and no
  trap.

---

## Medium

### M1. Before the first successful load, every request fetches: no rate limit, no single-flight (confirmed)

- **Where:** `jwks.blood:51` (`may_fetch = !loaded || …`), `52-55`, `68-69`. The "isn't loaded
  yet" failure at line 53 can't be reached: when `!loaded`, `stale` and `may_fetch` are both true.
- **What:** the README and the doc comment promise "at most once per `min_refresh_s`". That
  doesn't hold while no set has loaded yet: at startup, or for as long as the issuer is down or
  slow at startup. Each request then opens its own HTTPS connection and blocks for up to
  `timeout_ms` (10 s by default), plus DNS time, which the timeout doesn't cover (see I6).
  Concurrent requests fetch in parallel. Nothing joins them into one fetch. After the set has
  loaded, the read at 48 and the claim at 56 are separate critical sections, so several workers
  can also start refreshes at once. When those complete out of order, an older answer can
  overwrite a newer one.
- **Attack:** during a deploy, or while the issuer has an outage, a flood of requests (even ones
  carrying garbage tokens, since `peek_kid` doesn't need a valid token) becomes one outbound TLS
  handshake per request toward the issuer. Each one ties up a worker for the full timeout. The
  result is worker exhaustion on the verifier and traffic amplification against the issuer.
- **Proof:**
  - `probe P1`: the issuer answers 503, `min_refresh_s = 3600`, 10 tokens:
    `fetches: 10`, `last error: Error.NoKey { detail: … answered 503 }`.
  - `probe P2b`: 8 parallel first requests to an issuer that takes 300 ms: `fetches: 8`
    (sequentially, `P2`: `fetches: 1`).
  - `probe P9`: the issuer hangs and `timeout_ms = 1000`: 4 requests took `4007 ms`, the full
    timeout each.
- **Fix:** keep an in-flight flag (or a `WaitFlag`) in the cache, so one worker fetches and the
  others either wait for it (best for the first load) or use the held keys. Apply a backoff
  between failed first-load attempts. The fix sketch uses `min_refresh_s`, but a short separate
  backoff (a few seconds, growing exponentially) avoids a long lockout when the first fetch
  fails. Then remove or repurpose the dead branch at line 53.

---

## Low

### L1. Held keys are used indefinitely while refreshes fail, so removing a key never takes effect (confirmed)

- **Where:** `jwks.blood:68-70` and the doc comment at 41-42.
- **What:** after `max_age_s` passes, a failed refresh keeps serving the old set, with no upper
  bound. Suppose an issuer removes a compromised key, and an attacker holding that key can keep
  the verifier from reaching the issuer: by blocking its egress, DoSing the JWKS endpoint, or
  poisoning DNS so the TLS check fails. Then tokens signed with the removed key keep verifying.
  panva/jose's `createRemoteJWKSet`, for comparison, fails once its cached set is older than
  `cacheMaxAge` and a reload fails.
- **Proof:** `probe P10`, with `max_age_s = 1` and the issuer then answering 503:
  `2.5 s past max_age_s=1, issuer 503: ok`, `4 s past, still 503: ok`.
- **Fix:** add `max_stale_s` (for example 24 h by default). Past it, a failed refresh fails
  `NoKey` instead of returning the held keys. Document the behaviour either way.

### L2. A large `max_age_s` or `min_refresh_s` traps the process (confirmed)

- **Where:** `jwks.blood:49` and `51` (`source.max_age_s * 1_000_000_000`).
- **What:** this is the same class of bug as `SECURITY-REVIEW.md` L2. A value meant as "forever"
  (`std.u64.MAX`), or anything above about 1.8e10 s, overflows the multiply on the second call.
- **Proof:** `probe P4` (`max_age_s: std.u64.MAX`): `P4 first: ok`, then
  `blood trap: integer_overflow in jose:jose.KeySet.Remote#… at jwks.blood:49`.
- **Fix:** use a saturating seconds-to-ns conversion (`jose.secs_ns` in the fix sketch), or clamp
  the values when the layer is built.

### L3. Any token can trigger a refresh, including ones `verify` would refuse outright (confirmed)

- **Where:** `jwks.blood:111-124` and `129`.
- **What:** `peek_kid` runs before any header check and doesn't apply `verify_jws`'s rules. It
  takes the last of duplicate `kid` members (`verify_jws` refuses duplicates), accepts any `alg`
  including `none`, accepts a non-object header, and doesn't limit the `kid`'s length or check
  that the token has three parts. The differential can't cause a wrong key to be used, because
  `Remote.keys` returns the whole held set whatever the `kid`, and `verify_jws` re-parses the
  header and selects keys itself. What it does mean is that tokens that can never verify still
  spend the shared refresh budget, and still trigger H1 and M1.
- **Proof:** `probe P8`:
  ```
  {"alg":"EdDSA","kid":"a","kid":"b"}        -> peek kid="b" | verify Malformed (kid twice)
  {"alg":"EdDSA","kid":"a","\u006bid":"b"}  -> peek kid="b" | verify Malformed (kid twice)
  {"alg":"none","kid":"x\ny"}               -> peek kid="x\ny" | verify AlgorithmRefused
  ["kid"]                                   -> peek kid=""  | verify Malformed (not an object)
  ```
- **Fix:** in `verify_remote`, parse the header once with the same rules as `verify_jws`
  (`json_object`, which refuses duplicates and non-objects, the `alg` check against
  `policy.algs`, and a non-empty `kid`) before asking `KeySet`. A small refactor that lets
  `verify_jws` take the already-parsed header would also remove the second parse.

### L4. `min_refresh_s: 0` and `max_age_s: 0` are accepted and remove the rate limit

- **Where:** `jwks.blood:9-13` (no floor). `jwks_tests.blood` uses both values.
- **What:** with `min_refresh_s: 0`, every token with an unknown `kid` causes a fetch. With
  `max_age_s: 0`, every token does. The limit is the protection against "hammering the issuer"
  that the field's doc comment describes.
- **Fix:** enforce a floor, for example 1 s for `min_refresh_s`, with an opt-in for tests. At
  least, document that 0 disables the protection.

---

## Info

- **I1. The cache lives as long as one `provide`.** If an application writes
  `provide { jose.KeySet.Remote(source) }` inside its request handler, which the README's
  three-line example doesn't rule out, every request fetches the set. Say in the README that the
  layer belongs at the server root, next to the worker pool.
- **I2. Every call clones the whole key set under the mutex** (`jwks.blood:48`, and `Static` at
  28): up to 100 keys, about 50 KB for RSA-4096, per token. Verifications serialize on that lock,
  which also widens the H1 window. Holding the set behind a `Shared` (an atomic-RC snapshot that
  is swapped on refresh) would remove both the copy and the contention.
- **I3. A 200 answer that parses as a set replaces the held keys, even when it holds no usable
  key.** Examples are `{"keys":[]}` or a set of only unknown `kty` (`probe P10`:
  `issuer serves a set of only unknown kty: Error.NoKey`). This fails closed and needs the issuer
  or its TLS identity, but a misbehaving CDN can make the verifier drop every key at once.
  Consider keeping the old set when the new one is empty.
- **I4. The body is decoded with `from_utf8_lossy`** (`jwks.blood:100`), so invalid UTF-8 in a
  `kid` becomes U+FFFD instead of being refused. This is inconsistent with the strict header
  path. Use `std.text.from_utf8_slice` and fail `Malformed`.
- **I5. Error details reveal network internals.** `fetching ${url}: ${show(e)}`
  (`jwks.blood:104`) includes resolved addresses (`private address 127.0.0.1 for localtest.me`)
  and TLS fault details. Don't return `Error` details to clients. The URL itself goes into logs,
  so don't put credentials in a JWKS URL's query string.
- **I6. `timeout_ms` doesn't bound DNS.** `pkg/http` documents that `HostLookup.resolve`
  (`getaddrinfo`) is synchronous and only checked before and after each call
  (`h1/stream_client.blood:1279-1286`). A slow resolver can stretch one fetch past the timeout.
- **I7. Compatibility, all failing closed.** `pkg/tls` speaks TLS 1.3 only: the TLS-1.2-only
  `*.badssl.com` hosts fail with `Alert { code: 40, at: ServerHello }`. `pkg/http` dials IPv4
  only (`fetch.blood`, `fetch_dial_one` returns `UnsupportedAddress` for v6), so an issuer
  reachable only over IPv6 can't be fetched. Neither library checks certificate revocation
  (no OCSP or CRL).
- **I8. The system trust store is reloaded and parsed on every fetch** (`http.tls.Live`,
  `provider.blood:44`), and `http.tls.Live` is provided again per fetch (`jwks.blood:58`). With
  the rate limit fixed this is negligible. Under M1 it adds CPU to every request.
- **I9. Legitimate rotation can be delayed by up to `min_refresh_s`.** This is inherent in the
  rate limit: if an attacker's unknown-`kid` token spends the refresh slot just before the issuer
  starts signing with a new key, tokens with the new key get `NoKey` until the slot reopens.
  panva/jose's `cooldownDuration` (30 s) works the same way. Document it.

---

## Checked and found sound

- **TLS certificate verification is on in `http.tls.Live`** (`probe P7`, against the live
  `www.googleapis.com`):
  - A baseline fetch works: `ok 2 keys`.
  - With `std.sys.TlsRoots.Empty`: `tls unknown CA: CertError.UnknownIssuer`.
  - With DNS spoofed so `jwks.attacker-example.com` resolves to a Google IP:
    `tls hostname mismatch: CertError.NameMismatch`.
  - With the wall clock moved +100 years: `CertError.Expired`. With it moved −20 years:
    `CertError.NotYetValid`.

  The provider always loads `TrustStore.system()` and passes the URL host as the server name
  (`provider.blood:35-46`, `104-108`). `tls.ClientConfig` has no "insecure" switch. TLS 1.3 only
  means no version downgrade.
- **No `http` downgrade.** A URL must start with `https://` unless `allow_http`
  (`jwks.blood:85`), and `pkg/http` refuses `http` unless `StreamConfig.allow_http`.
  `HTTPS://…` is refused (fails closed).
- **Redirects aren't followed.** `HttpStream` returns 3xx as a status. A `302` to another host
  gives `answered 302` (`probe P5`), and only `200` is accepted.
- **SSRF and DNS rebinding.** `fetch_addresses` resolves the host, refuses any private or special
  answer (RFC 6890 v4 and v6, IPv4-mapped, NAT64, Teredo, 6to4, link-local, metadata
  `169.254.169.254`), and then dials exactly the checked literals, so the address can't change
  between the check and the connect. Probed: `localhost`, `[::1]`, `[::ffff:127.0.0.1]`,
  `localtest.me` and `127.0.0.1.nip.io` (DNS names that resolve to loopback), and
  `169.254.169.254` are all refused as private. `127.1`, `2130706433`, `0x7f000001` and
  `user:pw@host` are refused as invalid URLs.
- **Response size.** `max_body_bytes: 1 MiB` holds for every framing: Content-Length 2 MB fails
  before the body is read (`body of 2000020 bytes over 1048576`), and so do chunked 1.1 MB and a
  close-delimited 1.1 MB body (`1051610 bytes over 1048576`). The head is capped at
  `MAX_REPLY_HEAD`. `pkg/http` doesn't decompress, so `Content-Encoding: gzip` can't be used for
  a decompression bomb (the body is read as-is). `parse_jwks` re-checks 1 MiB, reads at most 100
  keys and refuses duplicate members.
- **Slow responses.** `total_ms` covers the whole exchange: a body trickled at one byte per 50 ms
  timed out at `1000 ms` with `timeout_ms = 1000`, and a 3 s delay before the head timed out at
  `1001 ms` (`probe P5`). Connect, TLS handshake and header deadlines are each capped by the
  total.
- **Cache poisoning.** Keys enter the cache only from a `200` over verified TLS from the
  configured URL, through `parse_jwks`. That drops `oct` and private keys and checks every key
  (M2 and L6 of the earlier review). A failed fetch, a non-200 answer or an unparseable body
  leaves the cache unchanged. The `kid` from the token only decides whether to refresh. It never
  selects or filters keys inside `Remote`, and `verify_jws` re-applies its own `kid`, `alg`,
  `use` and `key_ops` rules and the 8-key limit. Header-embedded keys (`jwk`, `jku`, `x5u`) are
  never fetched.
- **`std.sys.Clock.Live.now`** is `monotonic_ns` (`std/sys.blood:60`), so the live clock doesn't
  go backwards on a single reading path. H1 comes from the order of reads across workers, not
  from the clock.
- **Mutex use.** `Shared.with_mutex` closures don't fail or re-enter, so the lock can't be
  poisoned or deadlocked. The fetch runs outside the lock.
- **Token length** is checked against `policy.max_len` before `peek_kid` parses anything
  (`jwks.blood:128`). The header JSON goes through `std.json`'s depth limit.

---

## Resolution

Fixed in the commit after this review; each fix has a test named `jwks review ...` in
`jwks_tests.blood`.

| Finding | Resolution |
|---|---|
| H1 | One critical section reads the clock, decides and claims the fetch; elapsed times saturate (`since`). 16 workers asking for unknown kids for three seconds cause one fetch per second and no trap. |
| M1 | Only one fetch is in flight. Before the first keys, other workers wait for it (bounded by twice `timeout_ms`), and a failed first load is retried after 5 s at the soonest. 10 tokens against a failing issuer cause one fetch. |
| L1 | `max_stale_s` (a day by default, never less than `max_age_s`): past it with no successful refresh, tokens are refused. |
| L2 | Seconds convert to nanoseconds saturating; `u64::MAX` intervals work. |
| L3 | `peek_kid` and `verify_remote` check the header as `verify_jws` does (one object, no duplicate members, an allowed `alg`, a non-empty string `kid`) before the key set is asked. |
| L4 | `min_refresh_s` has a floor of 1 second. |
| Info: empty set | An empty set never replaces held keys. |
| Info: cache lifetime | Documented: provide `KeySet.Remote` once, around the server. |
| Info: DNS timeout | Unchanged: the timeout doesn't cover name lookup. |
