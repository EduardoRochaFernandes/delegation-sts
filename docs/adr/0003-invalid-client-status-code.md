# ADR 0003 — `invalid_client` returns 400, not 401

**Status:** accepted · **Date:** 2026-12-20 · **Phase:** 1b (from review 0002)

## Context

The first implementation returned `401 Unauthorized` for `invalid_client`, which is what most people expect and what many authorization servers do. Review 0002 pointed out that it is wrong here.

- **RFC 6749 §5.2** makes 401 conditional: *"If the client attempted to authenticate via the `Authorization` request header field, the authorization server MUST respond with an HTTP 401 ... and include the `WWW-Authenticate` response header"*. Otherwise the server **MAY** use 401, and 400 is the default for error responses.
- **RFC 9110 §15.5.2** is stricter: a 401 response **must** carry a `WWW-Authenticate` header containing at least one challenge.

This server accepts a client assertion in the request body. There is no HTTP authentication scheme in play, so there is no meaningful challenge to send. Returning a bare 401 violated RFC 9110.

## Decision

Return **400** with `error: invalid_client`.

## Rationale

The two honest options were:

1. **400 with no challenge.** Permitted by RFC 6749 §5.2 for body-based authentication, and raises no RFC 9110 obligation.
2. **401 with a `WWW-Authenticate` challenge.** Would require inventing a scheme name to challenge with. There is no registered scheme for `private_key_jwt`, so the header would be decorative at best and misleading at worst.

Option 1 says something true with no invented ceremony. Option 2 satisfies the letter of RFC 9110 by adding a header nobody can act on.

## What this does not cover

- **A request that does carry an `Authorization` header.** The first quotation
  above is unconditional about that case, and until 2026-12-26 this server
  ignored the header. It is now answered 401, with a challenge naming the scheme
  the client used, whose `realm` is `token service`.
- **`/introspect`.** RFC 7662 §2.3 describes a 401 for a caller whose credentials
  are not accepted, and cites the same section of RFC 6749. The answer here is
  the 400 decided above, at every endpoint.

## Consequences

- With the one exception above, client authentication failures and malformed requests now share status 400 and differ only in the `error` member. That is accurate: both are client errors, and the `error` code is where OAuth puts the distinction.
- A client that branches on 401 to mean "re-authenticate" needs to branch on the `error` member instead, which is what RFC 6749 intends.
- `tests/unit/test_token_endpoint.py` asserts 400 for a failed client assertion, whatever is wrong with it.

## Honest limitation

This diverges from common practice, and a reader may well expect 401. The defence is the RFC text above, not preference — and if a profile this server later follows mandates 401, add the challenge header and supersede this ADR rather than editing it.
