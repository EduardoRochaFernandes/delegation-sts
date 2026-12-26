# ADR 0004 — The access token's `aud`, and why the server refuses to guess it

**Status:** accepted · **Date:** 2026-12-20 · **Phase:** 2

## Context

RFC 9068 §2.2 makes `aud` a required claim on a JWT access token. The claim is
what stops a token issued for one service being replayed at another: a resource
server that checks `aud` will refuse a token minted for somebody else.

The `client_credentials` grant carries no natural audience. The client asks for
a token; nothing in the request says where it intends to use it, unless the
server supports RFC 8707 Resource Indicators and the client sends `resource`.

Three options were available:

1. Put the issuer, or the client id, in `aud`. Satisfies the letter of RFC 9068.
2. Accept whatever `resource` the client sends.
3. Keep an allowlist of resource identifiers and mint only for those.

## Decision

Option 3. `Settings.resource_audiences` holds the identifiers this server will
mint tokens for.

- Empty by default. With no audiences configured the token endpoint returns
  `invalid_target` and issues nothing.
- One configured value: `resource` is optional and that value is used.
- Several: `resource` is **required**, and must match one of them.

## Rationale

Option 1 produces a token that is technically conformant and practically
useless: an `aud` of the issuer means "valid at the authorization server", which
no resource server should accept, so either every resource server ignores `aud`
or nothing works. An `aud` naming the client is worse — it inverts the claim's
meaning, since `aud` is the *recipient*, not the holder.

Option 2 lets a client choose its own audience. A compromised client could mint
tokens aimed at any service that trusts this issuer, which is precisely the
replay the claim exists to prevent.

Option 3 means the set of services this issuer can speak for is a deployment
decision, recorded in configuration, and a client can only select from it.

**Empty by default** is the same choice as the empty client registry: a server
that has not been told who it serves should refuse, not invent. It makes a fresh
install unable to issue tokens until configured, which is a deliberate and
visible failure rather than a quiet wrong answer.

## Honest limitations

- A single `aud` value per token. RFC 7519 permits an array, and RFC 8707 allows
  multiple `resource` parameters; neither is supported. A client needing tokens
  for two services requests two tokens, which is the narrower and safer shape
  anyway — but it *is* a reduction in function, not just a simplification.
- *(Closed by [ADR 0013](0013-who-answers-for-a-client.md), which adds
  `may_request_audiences`; it is opt-in, so what follows still describes the
  default.)* There is no check that a client is *entitled* to a given audience. Any
  authenticated client may request any configured resource. Per-client audience
  entitlement belongs with the scope model and is not implemented; until it is,
  `resource_audiences` is a server-wide list, not an authorization boundary.
  **Do not describe this as audience-scoped authorization.**

## Consequences

- `resolve_audience()` in `sts/tokens.py` is the only place this is decided.
- `tests/unit/test_tokens.py` covers the default, the required-parameter case,
  the unknown-resource rejection and the unconfigured-server refusal.
- The PyJWT interop test verifies `aud` with an independent library, including
  that a wrong audience is rejected.
