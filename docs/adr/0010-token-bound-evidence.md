# ADR 0010 — A bundle can be tied to a token the service signed

**Status:** accepted · **Date:** 2026-12-24

## Context

Since [ADR 0007](0007-hop-proofs.md) a PASS has meant one thing: the delegators
authorised a chain of this shape. It did not mean the token service issued the
tokens the bundle describes. The records in a bundle are the server's own
account, nothing in them is signed by the server, and someone able to write a
bundle could type one by hand around a single genuine assertion. Every document
said so, and a reader of the published repository still named it, correctly, as
the limit that takes the most away from the bundle as audit evidence.

The same reader pointed at the fix, and it was already half built. Every
delegated access token carries `chain_hash`, signed by the service along with
the rest of the token. The comment beside that claim has said since Phase 4 that
it exists so that a resource server can hand the verifier an exact chain to
check. Nothing ever read it.

## Decision

The verifier accepts **access tokens** from the chain and **the service's
public keys**, both supplied by the auditor, and checks each record against the
token the service signed for it.

```
python -m verifier.verify_chain bundle.json --registry clients.json --issuer URL \
       --token newest-token.jwt --server-keys server-jwks.json
```

For each token:

1. its header `typ` is `at+jwt`;
2. it is signed with a key in the set the auditor supplied, found by `kid`, with
   the algorithm decided by that key and never by the token's header;
3. its `iss` is the issuer being audited;
4. its `jti` belongs to a record in the bundle;
5. its `sub`, `client_id`, `aud`, `scope`, `act`, `chain_hash`, `iat` and `exp`
   are that record's, and so is the key it is bound to (`cnf.jkt`,
   [ADR 0014](0014-sender-constrained-tokens.md)). Scope is compared as a set of words, and times to the
   whole second, because that is the precision the token carries;
6. the key that verified it is not also one of the clients' keys. A key set
   with a client's key in it would let that client sign as the service, and the
   verifier holds every client key, so it can tell.

This runs after the hops have been verified, so the record's `chain_hash` has by
then been recomputed from the assertions themselves. Matching the token's
`chain_hash` to the record's is matching it to the chain.

When the **newest** record is matched, the verdict says so: the service issued a
token for exactly this chain of assertions, in this order. Tokens for earlier
records may be given too, and each one fixes its own record. An earlier token
alone does not change the verdict, because it says nothing about how the chain
went on after it.

Both arguments are needed together. Half of the request is a failure, not a
quiet return to the weaker PASS: someone who asked for the check must not be
shown a PASS that did not include it.

An earlier token without the newest is the one case in between. It verifies,
the output says which records were matched and that the newest was not, and
`--require-bound` turns it into a failure for a caller that reads only the exit
status. A chain that fails for any other reason is never reported as bound.

## Why the token, and not a signed bundle

The other way to close the gap is for the server to sign the bundle when it
exports it. That would cover every record at once and need no token. It was not
chosen, for two reasons, and a third that is weaker than it first looks.

- **Nothing new to protect.** The token and its signing key already exist and
  are already tested. A signed bundle is a new signed format with its own `typ`,
  its own canonical form and its own ways to go wrong.
- **It is what a resource server actually sees.** The token is the artefact
  that leaves the service in the ordinary course of things. A resource server
  that records what it accepted has it without asking the service for anything,
  and can then check a bundle against its own log.
- **A second source, sometimes.** Because the token exists outside the service,
  it *can* reach the auditor by a different route from the bundle. That is an
  advantage only when it does. In both demos, and whenever the client that
  exports the bundle also hands over its token, the two arrive together, and
  what makes the token worth anything is the service's signature and nothing
  about who carried it.

What the choice does **not** buy is knowledge of when anything was signed. The
verifier cannot tell a token signed at issuance from one signed yesterday with
the same key and an old `iat`. Either way the statement is "the holder of the
service's key signed for this chain", and it is as good as that key's custody.

A signed export is not ruled out. It answers a different question — "is this
really what the server says?" — and that one is still open for the records no
token covers.

## The tokens stay out of the bundle

[ADR 0008](0008-evidence-export.md) keeps access tokens out of a bundle so that
handing evidence to someone is not handing them credentials. That stands. The
token is supplied separately, by whoever holds it, and the server does not keep
tokens to hand out.

A token that has not expired is a working credential. Tokens live 300 seconds by
default, so by the time an audit happens the token is spent; before that, giving
it to an auditor is giving them the token. A resource server that keeps the
tokens it accepted, for audit, is keeping credentials until they expire, and
should treat the store accordingly.

## Where the service's keys come from

From the service's `/jwks.json`, fetched by the auditor or by something the
auditor trusts — not from whoever supplies the bundle. Handing over a bundle
together with "the server's keys" is the circularity review 0005 found for
client keys, one level up.

The service's key lives only as long as the process (there is no persistence;
see the threat model), and a rotated key leaves the JWKS after its grace period.
So the key set has to be captured while the key is published. A deployment that
wants to audit later must keep a copy of `/jwks.json` whenever it changes.
[operating.md](../operating.md) says how.

## Honest limitations

- **Records without a token are still the server's word**: their identifiers,
  audiences, times and exact scopes. The client each was issued to, the subject
  and the order are fixed by the assertions, as before.
- **Revocation is signed by nobody.** A token says it was issued, not that it
  was still good when used.
- **Nothing here is about use.** The service issued a token for this chain; what
  the token was then used for is the resource server's knowledge.
- **The service's key is the service.** Whoever holds it can sign a token for
  any chain the delegators' signatures allow. They still cannot forge a
  delegator, so they cannot invent a hop nobody authorised.
- **Without the token the verdict is the old one**, and the output says that
  nothing was checked against a token the service signed.
- The first-hop assertion is bound to one particular root token only when the
  delegator names it ([ADR 0012](0012-assertion-names-token-and-destination.md)). The token check does not change that: it
  shows which chain the service issued a token for, not which root token the
  delegator had in mind.

## Consequences

- `verify_bundle` takes `tokens` and `server_keys`; `Result` gains
  `server_signed` (the records matched) and `bound` (the newest is one of them).
- Both demos keep the newest token and the published keys, verify with them,
  and then rewrite a record without touching any signature to show the
  difference: PASS without the token, FAIL with it.
- `tests/unit/test_verifier_binding.py` holds one test per check, each built so
  that only that check can refuse; `tests/negative/test_properties.py` states
  the rule over generated input; `tools/mutate.py` removes each check in turn.
- `test_what_a_bundle_takes_on_the_servers_word` still passes unchanged: without
  a token the boundary is where it was. Its new companion pins where the
  boundary moves to when the tokens are supplied.
