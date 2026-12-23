# Review 0001 — Phase 1a (keystore, JWKS, RFC 8414 metadata)

**Date:** 2026-12-19/20 · **Method:** an adversarial review pass working from the
code and the increment's stated claim, not from the author's conclusions.
**Verdict:** *not sound enough to build Phase 1b on* until the
lazy-expiry, grace-validation and metadata-honesty defects were fixed.

All findings below were verified before acting on them — three by running probe
scripts, because a reviewer's confident claim is not evidence.

## Fixed

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | high | `rotate()` activated a new key instantly while the JWKS is cached for 300s, so verifiers with a cached copy reject valid tokens until their cache expires | Staged rotation: `publish_next()` creates a `PENDING` key that is published but does not sign; `promote_next()` activates it. `rotate_immediately()` remains for bootstrap and tests and documents that it is unsafe against cached verifiers |
| 2 | high | Expiry was lazy: `published()` ignored `retiring_until`, so a key past its grace stayed published and trusted until someone called `expire_due()` | `published()`, `public_jwks()` and `verification_key_set()` all filter on `retiring_until` directly. `expire_due()` now only compacts stored state |
| 3 | high | Grace period unvalidated — `-100` and `0` accepted — and unrelated to token lifetime, so rotation could strand unexpired tokens | `Settings` requires `grace >= ttl + skew` and `staging >= jwks cache`; `KeyStore` rejects a non-positive grace. **Verified by probe: both values were indeed accepted before the fix** |
| 4 | medium | Metadata advertised `token_endpoint`, `introspection_endpoint`, `revocation_endpoint` and both grant types, all of which 404 | The document is built from the endpoints the app actually registered. Advertising grant types without a token endpoint now raises. `tests/negative/test_metadata_honesty.py` GETs every advertised URL and asserts it is not a 404 |
| 5 | medium | Missing `introspection_endpoint_auth_signing_alg_values_supported` and the revocation equivalent, which RFC 8414 requires when `private_key_jwt` is offered | Auth members are emitted per endpoint, so they cannot drift apart from it |
| 6 | medium | Issuer validation was a string prefix check: `http://localhost.evil.com`, `http://localhost@evil.com`, bare `https://` and path-bearing issuers all passed | Parsed with `urlparse`: hostname matched exactly against a local-host set, userinfo rejected, paths rejected (RFC 8414 §3 path insertion is not implemented). **Verified by probe; `https://` was being normalised to `'https:'`** |
| 7 | medium | Comment claimed "no RSA-PKCS1 v1.5" while allowing RS256, which *is* RSASSA-PKCS1-v1_5 | Comment corrected; RS256 kept for interoperability with an explicit note that PS256 would be the better RSA choice |
| 8 | medium | `extra="forbid"` plus `env_file` crashed at import if a shared `.env` held any unrelated variable | Changed to `extra="ignore"`. **Verified by probe: a two-line `.env` raised `ValidationError`** |
| 9 | medium | `KeyRecord` was a mutable dataclass handed out by `active()`, `get()` and `published()`; external mutation could leave the store with no active key | `KeyRecord` is frozen and carries a **public-only** key. `signing_key()` is now the single private accessor |
| 10 | low | `now` captured before key generation, skewing timestamps for slow RSA generation | Timestamp taken after generation, inside the lock |
| 11 | low | Naive datetime passed to `expire_due()` raised a bare `TypeError` | Explicit `ValueError` naming the problem, enforced on all three time-taking methods |
| 12 | low | `KeyStoreError(RuntimeError)` used for configuration errors | `UnsupportedAlgorithmError(ValueError)` for configuration; `KeyStoreError` for runtime state |
| 13 | low | `verification_key_set()` built a `KeySet` from private key objects | Public-only keys, re-imported via `import_key` and asserted non-private |
| 14 | low | Hardcoded personal GitHub URL in metadata | Moved to `Settings.service_documentation` |

## Found by the new tests, not by the review

| Severity | Finding | Fix |
|---|---|---|
| medium | Frequent rotation grew the published key set without bound: every rotation added a key that stayed published for the full grace period. The concurrency test did not deadlock — readers starved behind an ever-growing `published()` | `max_published_keys` (default 4) retires the oldest `RETIRING` key when the cap is exceeded, and retired history is bounded at 16 entries. The active and staged keys are never evicted |

This is the review process working in the direction it is supposed to: a test
written to satisfy a review finding exposed a defect the review did not see.

### And one flaky test, caught before it could rot

The first version of `test_the_active_key_is_always_present_in_the_published_set`
failed about **one run in eight**. It read `active()` and `published()` as two
separate calls, so another thread could rotate in between and — under a tight key
cap — the just-demoted key was already evicted.

That was the test being wrong, not the store: `_enforce_cap_locked()` never
evicts an `ACTIVE` or `PENDING` key, so the invariant does hold at any instant.
The fix added `current_view()`, which returns the active key and the published
set under one lock acquisition, because an invariant about an instant has to be
read at an instant. Verified at 10 consecutive clean runs of the concurrency file
and 3 consecutive clean runs of the whole gate.

It also made a real precedence explicit, now asserted in
`test_the_cap_takes_precedence_over_the_grace_period`: **the key cap can end a
grace period early.** Rotating more than `max_published_keys` times inside one
token lifetime strands tokens signed by the evicted key. That cannot happen at
realistic rotation rates, but it is a genuine ordering between two safety
mechanisms and belongs in a test rather than in someone's memory.

## Test-quality findings, all accepted

- `test_kid_is_rfc7638_thumbprint` was **tautological** — it compared the `kid` to the same `thumbprint()` call that produced it. Now recomputed independently with `hashlib`, and a second test pins the RFC 7638 §3.1 published RSA vector so the helper itself is trustworthy.
- `test_published_keys_are_newest_first` compared a list to its own sort, so ties passed. Now asserts strict ordering.
- `test_every_endpoint_is_under_the_issuer` only checked string prefixes. Replaced by the honesty test that actually requests each URL.
- The private-key monkeypatch test only proved the guard fires on `d`. Now covers every private member for RSA as well as EC, checks the **values** rather than the member names, checks `repr()`, and checks that the HTTP 500 error path does not carry the material either.
- No concurrency test existed. Added three, asserting the one-active-key invariant, that the JWKS is never empty or duplicated mid-rotation, and that the active key is always published.
- No settings-validation tests existed. Added 13.

## Accepted, not fixed

| Finding | Why it stands |
|---|---|
| Keys are in-memory only; restart invalidates every token | Deliberate for this project; a KMS/HSM provider is out of scope. Now recorded prominently in the threat model rather than as a footnote |
| Multiple worker processes each hold different keys | Cannot be detected portably from inside a worker. `_warn_if_multiprocess()` raises on `WEB_CONCURRENCY`/`UVICORN_WORKERS`/`GUNICORN_WORKERS` above 1, which is best-effort only. Documented as a hard constraint |
| `sqlalchemy` declared but unused | Needed from Phase 1b (client registry, `jti` cache). Left in place |
| No lockfile | Worth adding; deferred rather than forgotten |
| Python 3.12 untested locally | Only 3.13 is installed on this machine. The CI matrix covers 3.12 and 3.13; **this remains unverified locally and should not be claimed as tested** |
| No coverage threshold, no mypy in the gate | Both are real gaps. Candidates for the Phase 2 gate |
| Interop against an independent JOSE library | Genuinely important, but there is nothing to verify until tokens are issued in Phase 2. The placeholder test names it |

## Outcome

`.\check.ps1` green: 77 unit, 16 negative, 4 skipped placeholders, lint and
format clean, warnings treated as errors. The three blocking defects
are fixed, so Phase 1b may proceed.
