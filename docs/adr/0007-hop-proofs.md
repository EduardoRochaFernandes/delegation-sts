# ADR 0007 — Proving that each hop was authorised

**Status:** accepted · **Date:** 2026-12-20 · **Phase:** 4

## Context

RFC 8693 §4.1 records *who acted* in the nested `act` claim, but says nothing
about proving that hop N-1 authorised hop N. A resource server, and an auditor
afterwards, must take the token service's word for the whole chain. A comment
on Keycloak issue #50690 asks exactly this question — what an auditor can
establish afterwards from the records a delegated flow leaves — and had no reply
when this was written. It takes `sub` and `act` as showing who authorised what;
the narrower point here is that for a chain they show only what the token
service says about it.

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
   equal the subject token's `chain_hash`. From the second hop on, the same proof fits
   no other chain, and no other token in the same one. A first hop has no hash to
   name, so its proof fits any token the delegator holds for that subject, once;
   [ADR 0012](0012-assertion-names-token-and-destination.md) lets it name the token.
3. **Scope is bounded by what was actually delegated**, on top of the subject
   token's scope and the acting client's registration. Three ceilings, narrowing
   only.
4. **The chain is hash-linked:**
   `chain_hash(n) = B64(SHA-256( chain_hash(n-1) || "|" || B64(SHA-256(assertion)) ))`.
   Altering any assertion changes its digest and therefore every link after it.

`verifier/verify_chain.py` recomputes all of this **offline**, from the stored
assertions and from public keys **the auditor supplies** — not from the bundle.
Review 0005 found the first version reading the keys out of the bundle it was
checking, which made the whole exercise circular: a chain forged with the
attacker's own key verified cleanly. A trust anchor is now required: `--keys`,
or `--registry` for the deployment's own client registry file. It verifies
signatures with PyJWT rather than the server's JOSE library, and reimplements the
hash construction rather than importing it, so a shared bug cannot cancel itself
out. A test checks the two implementations against each other — that is where the
duplication is accounted for.

## Time, for an audit that happens later

Delegation assertions live at most five minutes. An audit happens afterwards, so
checking `exp` against the wall clock made every genuine chain fail minutes after
it was created while forged ones passed. The verifier therefore does not check
expiry during signature verification. It checks what does not decay — `iat < exp`
and the lifetime bound — and requires each assertion to have been valid **at the
moment its token was issued**, as recorded in the bundle, with the clock
tolerance the server itself applies. (The first version allowed no tolerance and
so failed evidence the server had been right to accept.)

That issue time comes from the bundle, so on its own this only establishes
internal consistency. `--as-of` ties it to something the auditor knows
independently: a moment at which the newest token was seen in use. No assertion
in the chain may then be dated after that moment, and the moment must fall
within the newest token's recorded life. (The first version applied `--as-of` to
every hop as a single instant, which no chain with hops more than an assertion
lifetime apart could satisfy.)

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
- **Tokens were bearer tokens when this was written.** Nothing bound an access
  token to a key the presenter proves possession of; this was R9 of the gap
  analysis and the largest unaddressed requirement. [ADR 0014](0014-sender-constrained-tokens.md)
  adds DPoP (RFC 9449) as an option. mTLS (RFC 8705) is still not implemented.
- *(Closed by [ADR 0012](0012-assertion-names-token-and-destination.md) when the
  delegator uses `dlg.token_jti`, which a deployment can require.)*
  **A first-hop assertion is not bound to a specific token.** It names a
  delegator, a delegatee and a subject, so within its 300-second life it can be
  spent on any token that delegator holds for that subject. Binding it to a token
  digest would close this and is not implemented.
- **This is not an IETF-specified mechanism.** `dlg+jwt` and the `dlg` claim are
  this project's invention, informed by the agent-delegation drafts but not
  conformant to any of them. Describe it as a reference implementation of the
  gap, never as a standard. Macaroons and Biscuit tokens already do attenuation
  and offline chain verification; how this differs is argued in
  [prior-art.md](../prior-art.md), where two rows still rest on secondary
  knowledge and say so.
- **From the bundle alone, a PASS is about authorisation, not about events.**
  The verifier cannot show from a bundle that the server issued the tokens it
  describes, and a bundle can be written by hand around one genuine assertion.
  [ADR 0010](0010-token-bound-evidence.md) closes this for an auditor who also
  has the newest access token and the service's keys: the token is signed by the
  service and carries the chain hash.
- *(Closed by [ADR 0012](0012-assertion-names-token-and-destination.md) when the
  delegator uses `dlg.resource`.)* **The delegator does not name a target.** `dlg` bounds scope and depth; where
  the delegatee takes the authority is limited only by the registry's
  `may_target_audiences`, which is off by default.

## Consequences

- `sts/delegation.py` holds the mechanism; `sts/evidence.py` builds bundles;
  `verifier/` checks them.
- Protections on both sides are mutation-tested by `tools/mutate.py`. A few
  mutants are **equivalent** — a second check enforces the same thing, as with
  the delegator being compared before and after signature verification — and
  each is listed in the harness with the reason, rather than papered over with a
  contrived test.
- `tests/unit/test_verifier_checks.py` builds a synthetic bundle that is correct
  in every respect and breaks exactly one property per test, because the earlier
  tests broke genuine bundles in ways that tripped an earlier check.
