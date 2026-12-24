# ADR 0012 — A delegator may name the token it delegates and where it may go

**Status:** accepted · **Date:** 2026-12-24

## Context

A hop assertion has said four things since [ADR 0007](0007-hop-proofs.md): who
receives the authority, over which subject, with which scope, and after which
earlier hops. Two things it did not say have been in the threat model as
accepted gaps ever since, and a hands-on evaluation of the published project
reproduced both against a running server.

**Which token.** `dlg.parent_hash` ties an assertion to a position in a chain.
From the second hop on, that position belongs to exactly one token, because the
previous assertion was single-use. On the first hop the position is "the
beginning", and every token the delegator holds for that subject shares it. So a
first-hop assertion written for one token could be spent on another: one with a
wider scope, or a different audience, obtained for a different purpose.

**Where to.** The delegator bounded how much authority (`scope`) and how far
(`max_depth`). Where the delegatee could take it was limited only by the
registry's `may_target_audiences`, which the delegator does not write and which
is absent by default. An agent that delegated "read, to the inventory service"
had no way to add "and only for calling orders".

## Decision

Two optional members of `dlg`. Each is checked when present.

| Member | Meaning | The server refuses the exchange when |
|---|---|---|
| `token_jti` | The `jti` of the one access token being delegated | the subject token's `jti` is a different one |
| `resource` | The resource, or list of resources, this authority may reach from this hop to the end of the chain | the target of this exchange, or of any later one in the chain, is not one of them |

```json
"dlg": {
  "to": "frontend", "scope": "inventory.read", "max_depth": 5,
  "token_jti": "3f1c…", "resource": "https://api.example.com/orders"
}
```

A refusal for either is the same `400 invalid_request` as for any other
unacceptable hop proof, with the reason in the audit log
(`delegation_token_mismatch`, `delegation_resource_not_granted`), and it does
not spend the assertion.

`STS_REQUIRE_TOKEN_BOUND_DELEGATION` makes `token_jti` mandatory, and the
metadata document says whether it is
(`delegation_assertion_token_binding_required`).

The offline verifier applies both. An assertion that names a token must hang
from the record with that identifier, and once an assertion names resources,
that record and every later one must be addressed to one of them.

### `resource` is a ceiling for the rest of the chain

Scope and depth narrow down a chain: what an earlier delegator allowed, a later
one cannot widen. The first version of `resource` did not. It limited the one
exchange it was presented at, was stored, and was never read again; the next
delegator said nothing, and the authority went on to a resource the first had
never named. A review found that in one request.

It is now carried on the token like the depth limit. Each assertion that names
resources intersects the set so far, so a later delegator can narrow it and
cannot add to it, by naming more or by naming none. A delegator therefore names
every resource its authority may *ever* reach, not only the next stop: an agent
that wants its authority to go to orders and then to billing says both.

### Why optional, and why the delegator's choice

These protect the delegator. It is the party that knows which token it meant
and where it is content for its authority to go, and it is the party that
signs. Making the members optional means an assertion written before they
existed still works, and a delegator that wants the stronger statement can make
it without waiting for anyone.

Making `token_jti` *required* is a deployment's decision, because it breaks
every client that does not send it. `resource` has no such switch: a delegator
that does not care where its authority goes is not wrong, and the registry's
`may_target_audiences` remains the operator's limit on the same thing.

### Why the `jti`, and not a hash of the token

The server looks a subject token up by `jti` and holds a record under it; the
delegator holds the token and can read its `jti`. A hash of the whole token
would bind the same thing with more work on both sides and nothing gained: two
tokens from this server never share a `jti`.

### Why `resource`, and not `aud`

It is the name RFC 8707 gives the request parameter that says where a token is
for, and the exchange request already uses it. `aud` is already the name of
something else in this very JWT: the assertion's own audience, which is the
token service.

## Honest limitations

- **Both are opt-in for the delegator.** A chain whose assertions do not use
  them has exactly the gaps it had. `test_a_first_hop_assertion_without_a_token_can_be_spent_on_another_token`
  and `test_without_a_destination_the_delegatee_is_limited_only_by_the_registry`
  pin that, so the documents cannot claim more than the default gives.
- **In the verifier, each compares a signed statement with an unsigned record.**
  The assertion is signed; the record's `jti` and `audience` are the server's
  account unless that record's token is supplied
  ([ADR 0010](0010-token-bound-evidence.md)). So from a bundle alone these
  checks stop a record being *rewritten* to an audience the delegator excluded,
  and do not show that the token really had that identifier. With the tokens,
  both sides are signed.
- `token_jti` binds an assertion to a token, not a token to its holder. That is
  DPoP's job ([ADR 0014](0014-sender-constrained-tokens.md)).
- A delegator can name resources the delegatee is not allowed to target, or
  that do not exist. Nothing is gained by it, and the server says nothing
  about it.
- A delegator that names one resource has ended the chain there, as far as
  destinations go: nobody after it can go anywhere else. That is what was asked
  for, and it surprises people who meant "next stop".

## Consequences

- `sts/delegation.py` checks both members; `sts/exchange.py` passes it the
  subject token's `jti` and the resolved target.
- Both demos now sign assertions that name their token and destination, and
  each shows the result: a record's audience rewritten by hand is caught by
  the delegator's signature alone, without the token.
- `IssuedToken.resource_limit` carries the set down the chain.
- `tests/negative/test_entitlements.py` holds the tests, and the gaps as they
  remain for a delegator that uses neither.
