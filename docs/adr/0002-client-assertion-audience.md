# ADR 0002 — What `aud` a client assertion must carry

**Status:** superseded by [ADR 0009](0009-assertion-audience.md) · **Date:** 2026-12-20 · **Phase:** 1b

> Kept as the record of a decision that was wrong. It accepted two audience
> values and any matching member of an array, and it misquoted OpenID Connect
> Core §9, which names the token endpoint, not the issuer. RFC 10070 now requires
> the issuer identifier as the sole value. ADR 0009 has the current rule.

## Context

RFC 7523 §3 requires a client assertion to carry an `aud` claim holding "a value that identifies the authorization server". It does not say which value, and two conventions are in wide use:

- **the token endpoint URL**, which RFC 7523 §3 gives as the example, and
- **the issuer identifier**, which OpenID Connect Core §9 uses for `private_key_jwt`.

Clients built against one convention fail against a server that accepts only the other, and the failure is opaque: a correct key, a correct signature, and a flat `invalid_client`.

## Decision

Accept **either** the issuer or the token endpoint URL. Reject everything else.

`aud` may be a string or an array (RFC 7519 §4.1.3); an array is accepted when at least one member is in the accepted set.

## Rationale

Both values identify *this* server, which is the security property the claim exists to provide: an assertion minted for this STS cannot be replayed against a different one. Accepting both costs nothing in security and removes a whole class of integration failure.

What is **not** acceptable is a wildcard, an empty `aud`, or omitting the claim. Those would let an assertion intended for another authorization server authenticate here — the exact attack `aud` prevents.

## Honest limitation

Accepting two values is a superset of what either specification strictly requires, so **this server is more permissive than a strict RFC 7523 reading.** It is not a conformance claim. A server that accepted only the token endpoint URL would be defensible and slightly stricter; the trade is interoperability against an alignment nobody checks.

If a future profile (for example an OAuth 2.1 or workload-identity profile) pins one value, follow it and supersede this ADR.

## Consequences

- `_accepted_audiences()` in `sts/clientauth.py` is the single place this is decided.
- `test_issuer_is_an_accepted_audience` and `test_wrong_audience_is_refused` lock both halves in.
  (Names as they were when this was decided. [ADR 0009](0009-assertion-audience.md)
  replaced `_accepted_audiences()` with `names_only_this_issuer()`, and the first
  test is now `test_the_issuer_alone_is_the_accepted_audience`.)
- The audience set is derived from `Settings.issuer`, so it moves with the deployment and cannot drift from the metadata document.
