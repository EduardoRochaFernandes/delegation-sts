# ADR 0005 — Delegation only: impersonation is refused

**Status:** accepted · **Date:** 2026-12-20 · **Phase:** 3

## Context

RFC 8693 §1.1 defines two outcomes for a token exchange:

- **Impersonation** — the issued token is indistinguishable from one the subject
  obtained itself. The acting party leaves no trace.
- **Delegation** — the issued token keeps the subject in `sub` and names the
  acting party in `act`.

The specification supports both and leaves the choice to the deployment.

## Decision

This server implements **delegation only**. Every exchanged token carries an
`act` claim naming the acting client. There is no request shape that produces a
token without one, and `requested_token_type` values this server cannot issue as
a delegated access token are rejected rather than quietly downgraded.

## Rationale

Impersonation erases exactly the fact this project exists to record. A token that
cannot be distinguished from one the subject obtained directly makes the question
"who actually did this, and who authorised them" unanswerable from the token —
which is where an auditor starts. (A comment on Keycloak issue #50690 takes that
much as given, because `sub` and `act` record it, and asks the next question:
whether the action stayed within what was delegated. Without `act` neither can
be asked.)

Supporting both and letting configuration choose would mean the interesting
property is optional, and an optional audit trail is not an audit trail.

## Honest limitations

- This is a **narrower** server than RFC 8693 describes. A deployment that
  genuinely needs impersonation — some legacy service-account patterns do —
  cannot use it. That is a deliberate reduction in function, not an oversight.
- The `act` claim **by itself** is informational, exactly as RFC 8693 §4.1
  leaves it: it records who acted, and nothing in the token proves each hop
  authorised the next. When this ADR was written that was the whole story. The
  proof was added afterwards, as signed hop assertions and a hash-linked chain
  ([ADR 0007](0007-hop-proofs.md)); with `require_delegation_assertions` turned
  off, this limitation applies again in full.

## Consequences

- `sts/exchange.py` always calls `build_act_chain`; there is no branch that omits it.
- `test_an_exchange_records_the_actor_and_keeps_the_subject` and the chain
  tests lock the shape in; removing the nesting fails them.
