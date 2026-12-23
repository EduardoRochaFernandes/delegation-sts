# Review 0002 — Phase 1b (`private_key_jwt` client authentication)

**Date:** 2026-12-20 · **Method:** an adversarial review pass over the increment, working from the code
and the increment's stated claim only.
**Verdict:** *not yet sound enough for Phase 2.* No authentication
bypass, but two defects that token issuance would have multiplied.

Every finding acted on below was reproduced with an independent probe first.

## The two that mattered

### 1. HIGH — an expired assertion was replayable throughout the skew window

`exp` is validated with a 60-second clock-skew tolerance, so an assertion stays
*acceptable* for up to 60 seconds after it expires. The `jti` was retained only
until `exp`, which by then was already in the past — so the next `claim()` saw a
stale entry, deleted it, and reported first use.

**Reproduced:** one assertion that had expired 30 seconds earlier authenticated
**four times in a row**. A stolen assertion was replayable without limit for the
whole skew window.

**Fix:** the cache now takes `retain_until`, and the caller passes
`exp + clock_skew`. Retention covers the whole window in which the assertion
would be accepted, not just its nominal lifetime. Re-verified: one acceptance,
then `assertion_replayed` on every subsequent attempt.

### 2. HIGH — one client could lock out every other client

The cache was global with no per-client quota, and it fails closed. A single
noisy or compromised client could fill it, after which *every* other client got
`server_error`.

**Reproduced:** with a 50-entry cache, `agent-2` recorded 50 valid assertions and
`agent-1`'s next valid assertion was refused with `replay_cache_full`.

**Fix:** a per-client quota (default 2,000 of 50,000), capped by the global limit,
and released as entries expire. Fail-closed is kept — it is the right behaviour —
but now it only ever affects the client that exhausted its own slice.
Re-verified: `agent-2` stops at its quota, `agent-1` authenticates normally.

## Also fixed

| # | Severity | Finding | Fix |
|---|---|---|---|
| 3 | medium | Unknown and inactive clients skipped signature verification entirely, so latency revealed which client ids exist (25µs vs 135µs for ES256) | An unknown client now pays for a verification against a throwaway key before being rejected. Asserted by observing the call, not by timing — a timing assertion would be flaky and prove less |
| 4 | medium | `aud: [[1]]` or `[{}]` raised `TypeError` inside `set(raw)`, producing a bare 500 with no `Cache-Control` and breaking the uniform-failure property | Array members are matched with `isinstance(v, str)`; a single exception boundary now maps any unexpected failure to `invalid_client` |
| 5 | medium | 401 with no `WWW-Authenticate`, which RFC 9110 §15.5.2 forbids | `invalid_client` now returns **400**. RFC 6749 §5.2 requires 401 only for `Authorization`-header authentication; assertions arrive in the body. See [ADR 0003](../adr/0003-invalid-client-status-code.md) |
| 7 | low | `float()` coercion accepted `exp: "1767225660"` as a string, and `True` as an int | NumericDate claims must be a real JSON number; `bool` is refused explicitly because it is an `int` in Python |
| 8 | low | `typ` was never checked, so an `at+jwt` header was accepted | `typ` must be absent or `JWT`. This matters from Phase 2, when the server starts issuing `at+jwt` tokens: without it an access token could be presented as a client assertion |
| 8 | low | `kid` was optional, so a multi-key client could not authenticate deterministically | `kid` is now required and names exactly one registered key. Key selection no longer depends on the JOSE library's guessing |
| 9 | low | The `client_id` form field was ignored, so it could contradict `iss` | RFC 7521 §4.2: a mismatch is rejected |
| 10 | low | Failure logs never recorded the claimed `iss`, so brute force against one id was invisible | The claimed id is attached to the error and logged, truncated to 64 characters and quoted, since it is attacker-controlled |

## An unexpected improvement

Requiring `kid` made one existing test fail — and the new behaviour is stronger
than what the test asserted. Another registered client's key signing for this
client is now rejected at **key selection** (`assertion_kid_unknown`), before any
signature work, because that `kid` is not among the claimed client's keys. The
test was updated to assert the earlier rejection, with a comment explaining why
it is the better outcome.

## Accepted, not fixed

| Finding | Why it stands |
|---|---|
| Finding 6: "every failure looks identical on the wire" was overclaimed | True as written, and the claim has been narrowed rather than the code changed. Malformed input returns `invalid_request`; everything touching **client identity** returns an identical `invalid_client`. An attacker learns "that was not a JWT", which reveals nothing about which clients exist. The test is renamed `test_every_client_identity_failure_looks_identical_on_the_wire` to say exactly what it checks |
| Per-client **rate** limiting | The quota bounds cache occupancy, which was the lockout vector. Rate limiting is a separate concern and is listed as an unfixed gap in the threat model |
| The effective lifetime bound is 360s, not the 300s the constant names | Now documented on the constant: measured from `iat` with no skew allowance, and from `now` with it. Rejecting long assertions is permitted by RFC 7523 §3 (item 4, on `exp`; this review first cited item 6, which is about `iat`) and the limit is stated in [protocol.md](../protocol.md) |
| In-memory, single-process replay cache | Consistent with the signing keys; a restart permits one replay per outstanding assertion. Recorded in the threat model and part of why multi-worker operation is refused |

## Test gaps closed

The sharpest finding was that **no test passed `now` into
`authenticate_client`**, so the skew boundary — where finding 1 lived — was
untestable by construction. The unit-level cache test passed `expires_at` and
`now` independently and so never exercised it either.

Added: an explicit server-clock helper and boundary tests, the cache-fill
lockout, malformed `aud` arrays, string and boolean NumericDates, `typ`
confusion, missing and unknown `kid`, multi-key selection including a `kid`
naming one key with a signature from another, `client_id` mismatch, oversized
`jti`, assertions with no `iat`, and the audit-log capture of the claimed id.

## Outcome

`.\check.ps1` green: **130 unit, 75 negative**, 4 skipped placeholders, lint and
format clean, warnings as errors. Both blocking defects re-verified as fixed with
the probe that originally demonstrated them, and a valid assertion still
authenticates. Phase 2 may proceed.
