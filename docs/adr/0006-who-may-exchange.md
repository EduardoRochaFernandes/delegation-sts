# ADR 0006 — Who may exchange a token

**Status:** accepted · **Date:** 2026-12-20 · **Phase:** 3

## Context

RFC 8693 says nothing about which client may present which subject token. Taken
literally, any client that can authenticate may exchange any valid token it has
somehow obtained — a confused deputy: a client turns someone else's token into
authority for itself, and every hop looks legitimate in isolation.

Review 0003 had already identified the missing piece: `aud` was only a replay
guard, with no mapping from an audience to the client that serves it, so the
server could not answer "is this caller entitled to act on this token".

## Decision

A caller may exchange a subject token when **either**:

1. the token was issued to that caller (`client_id` matches), or
2. the token's `aud` names a resource the caller serves, declared as
   `serves_audiences` in the client registry.

Rule 2 is the ordinary delegation shape: a service receives a token addressed to
it and calls onward on the subject's behalf.

Refusal returns the **same response as an invalid subject token**, so a caller
cannot discover that a token exists but belongs to someone else.

Additionally: a client may not appear twice in one chain (a cycle would let two
services pass a token back and forth, extending its reach while each hop looks
fine), and each hop is bounded by the acting client's `max_delegation_depth` and
by a hard ceiling of 10.

## Rationale

`serves_audiences` turns `aud` into a real authorization boundary rather than a
replay guard. It is declared in configuration, not asserted by the client, so a
compromised client cannot widen its own entitlement.

The alternative — allowing only rule 1 — would be sound but would make
delegation impossible, since a service never holds a token issued to itself in
the flow that matters.

## Honest limitations

- `serves_audiences` is **trusted registry input**. A registry that lists every
  audience against every client restores the confused deputy. The server cannot
  detect that mistake.
- *(Closed by [ADR 0013](0013-who-answers-for-a-client.md) for a deployment that
  uses it; what follows is the default.)* There is still **no per-client
  restriction on which audience a client may request** when issuing. Any authenticated client may ask for a token aimed at
  any configured resource. Rule 2 governs *acting on* a token, not *minting* one.
  This asymmetry is real and is recorded in the threat model.
- The cycle rule is per-chain, not global: a client can still appear in two
  different chains derived from the same subject token.
- Until review 0007 the offline verifier did not apply the cycle rule at all.
  Every signature in a cyclic chain can be genuine, so it verified a chain this
  server would never issue. It now applies both halves of the rule, and one test
  tries every chain of up to three hops among three clients on the server and on
  the verifier and requires them to agree.

## Consequences

- `_may_exchange` in `sts/exchange.py` is the only place this is decided.
- Mutating it to `return True`, removing the cycle check, and removing the
  depth check each fail tests. Each rule is tested in isolation, after an earlier
  version where the cycle and depth tests masked one another.
- `serves_audiences` decides who may **act on** a token addressed to a resource.
  It does not decide who may **obtain** one: that is `may_request_audiences`
  ([ADR 0013](0013-who-answers-for-a-client.md)), and a client without that list
  can still request a root token for any configured resource. So `aud` bounds onward delegation, not
  first issuance.
- Rule 1 means a client may exchange its **own** root token, and then it is also
  the party that has to sign for the hop: `sub` and `act` name the same client.
  Nothing is gained that the client could not have requested directly, so it is
  allowed, but it is self-authorised by construction and the chain says so.
