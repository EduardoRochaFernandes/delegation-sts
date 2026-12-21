# Spec notes — Phase 0

**This file is yours to write, and it is not optional.** The premise of the whole
project is that you understand these documents. Notes written from someone else's
summary will not survive an interview question.

Read in this order. For each, write what the spec actually says — not what you
expect it to say — and note anything that surprised you.

## 1. RFC 8693 — OAuth 2.0 Token Exchange

- [ ] §1.1 Delegation vs impersonation. Write the difference in two sentences.
- [ ] §2.1 Request parameters. Which are required, which are optional, what the defaults are.
- [ ] §2.2 Response. Why `issued_token_type` exists and what breaks without it.
- [ ] §4.1 The `act` claim. **Write out exactly what a resource server can and cannot conclude from a nested `act` chain.**

> That last bullet becomes the problem statement in the README. Write it before
> you write any Phase 3 code.

## 2. RFC 9068 — JWT profile for OAuth 2.0 access tokens

- [ ] Required claims, and the `typ: at+jwt` header. Why the explicit `typ` matters.
- [ ] Validation steps a resource server must perform, in order.

## 3. RFC 7523 — JWT client authentication and authorization grants

- [ ] `jti` replay protection: what the spec requires versus what it leaves to you.
- [ ] Audience rules for a client assertion. What is the correct `aud` — the issuer, or the token endpoint?

## 4. RFC 8414 and RFC 7517 / RFC 7638

- [ ] Which metadata members are required, and the conditional carve-outs.
- [ ] JWK thumbprint construction: which members, in which order, canonicalised how.
- [ ] Compare against [ADR 0001](adr/0001-no-authorization-endpoint.md) — does the RFC support the choice made there?

## 5. The agent delegation drafts

- [ ] `draft-oauth-ai-agents-on-behalf-of-user`: https://datatracker.ietf.org/doc/draft-oauth-ai-agents-on-behalf-of-user/01/
- [ ] `draft-cea-list-vaultys-oauth-agent-deleg-reqs-gaps-00` — the gap analysis.

Copy the gap analysis's **numbered requirements verbatim** into
[`requirements.md`](requirements.md) and pick the one or two you will implement.
Cite them by their real identifiers. Do not paraphrase from memory, and do not
take anyone else's summary — including the one in `project-research.md` — as a
substitute for reading the draft.

## 6. Keycloak's implementation

- [ ] [Issue #50690](https://github.com/keycloak/keycloak/issues/50690) — the auditor question.
- [ ] Run Keycloak locally (Phase 3, needs Docker) and perform a token exchange by hand.
      Record what its token looks like before writing your own.

## Exit criteria

Phase 0 is done when all three exist:

1. A problem statement in your own words, in the README, replacing the drafted notice.
2. `requirements.md` listing the draft requirement(s) you implement, cited properly.
3. `prior-art.md` concluding honestly whether your contribution already exists.

**If (3) concludes it already exists, change the contribution — not the note.**
