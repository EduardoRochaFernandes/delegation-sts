# ADR 0007 — Proving that each hop was authorised

**Status:** accepted · **Date:** 2026-12-20 · **Phase:** 4

## Context

RFC 8693 §4.1 records *who acted* in the nested `act` claim, but says nothing
about proving that hop N-1 authorised hop N. A resource server, and an auditor
afterwards, must take the token service's word for the whole chain. Keycloak
issue #50690 asks exactly this question and has no answer.

Phases 1–3 built a chain that is bounded, cycle-free, scope-narrowing and
revocable — and still entirely unproven. This ADR is the contribution.

## Decision

**The delegator signs; the delegatee presents.**

To exchange a token, the acting client presents a `delegation_assertion`: a JWT
signed with the **delegating** party's own key, carrying `typ: dlg+jwt` and a
`dlg` claim naming the delegatee, the scope delegated, a maximum chain depth, and
the `parent_hash` this delegation attaches to. The STS verifies that signature
against the delegator's registered public key before minting anything.

Four rules make it evidence rather than decoration:

1. **Who must have signed is decided by the chain, not the request.** First hop:
   the client the subject token was issued to. Later hops: the outermost actor
   already recorded. An assertion signed by anyone else is not evidence of *this*
   hop, however valid it is in itself.
2. **The assertion is bound to one chain position** by `parent_hash`, which must
   equal the subject token's `chain_hash`. The same proof cannot be replayed onto
   another chain, or onto another token in the same chain.
3. **Scope is bounded by what was actually delegated**, on top of the subject
   token's scope and the acting client's registration. Three ceilings, narrowing
   only.
4. **The chain is hash-linked:**
   `chain_hash(n) = B64(SHA-256( chain_hash(n-1) || "|" || B64(SHA-256(assertion)) ))`.
   Altering any assertion changes its digest and therefore every link after it.

`verifier/verify_chain.py` recomputes all of this **offline**, from the stored
assertions and the published keys, with the STS switched off. It verifies
signatures with PyJWT rather than the server's JOSE library, and reimplements the
hash construction rather than importing it, so a shared bug cannot cancel itself
out. A test checks the two implementations against each other — that is where the
duplication is accounted for.

## Honest limitations

These matter more than the mechanism.

- **Hash-linking makes tampering detectable, not impossible.** Anyone who can
  write to the store can rewrite an assertion *and* every `chain_hash` after it,
  and the recomputation will then agree with itself. What they cannot do is forge
  a delegator's signature, so the assertions remain evidence — an auditor holding
  independent copies would still catch it. Publishing the head hash somewhere the
  STS does not control would close this, and is **not implemented**.
- **`require_delegation_assertions` can be turned off**, returning the server to
  RFC 8693's unproven chain. It defaults to on, and turning it off is recorded as
  a weakening in the threat model rather than offered as a neutral option. It
  exists so an existing estate can migrate.
- **The delegator's key is the whole trust anchor.** A compromised client key
  forges that client's hops, and nothing here detects it.
- **This is not an IETF-specified mechanism.** `dlg+jwt` and the `dlg` claim are
  this project's invention, informed by the agent-delegation drafts but not
  conformant to any of them. Describe it as a reference implementation of the
  gap, never as a standard. The prior-art note in `docs/prior-art.md` is still
  unfinished: macaroons and biscuit tokens do attenuation and offline chain
  verification already, and the honest comparison has not been written.

## Consequences

- `sts/delegation.py` holds the mechanism; `sts/evidence.py` builds bundles;
  `verifier/` checks them.
- Eleven protections are mutation-tested. One surviving mutant —
  removing the pre-verification delegator check — is **equivalent**: the
  post-verification check against `expected_delegator` enforces the same thing.
  Recorded rather than papered over with a contrived test.
