# Roadmap: what was planned, and what was delivered

The project was built in phases, each with a "done when" written before the
work started. This page records both, including where a phase fell short of its
own criterion. Review notes for each phase are in [reviews/](reviews/).

## Scope decided up front

One mechanism, done thoroughly, over a broad server done thinly. The whole
browser-facing half of OAuth — authorization code flow, PKCE, refresh tokens,
consent, user login — is out, so that the time goes into the token endpoint, the
delegation chain and their tests ([ADR 0001](adr/0001-no-authorization-endpoint.md)).

## Phases

| Phase | Planned | Done when | Outcome |
|---|---|---|---|
| **0 — Reading** | The RFCs, the agent-delegation requirements draft, prior art | The problem can be stated in a paragraph with citations | [spec-notes.md](spec-notes.md), [requirements.md](requirements.md), [prior-art.md](prior-art.md). Two prior-art rows still rest on secondary knowledge and say so |
| **1a — Keys and metadata** | Key generation and staged rotation, JWKS, RFC 8414 metadata | A stock library validates the JWKS; rotation never strands a verifier | Done. [Review 0001](reviews/0001-phase-1a.md) |
| **1b — Client authentication** | `private_key_jwt` (RFC 7523), replay protection, a client registry | Every malformed, replayed, expired or mis-addressed assertion is refused, identically | Done. [Review 0002](reviews/0002-phase-1b.md) |
| **2 — Tokens** | RFC 9068 access tokens, introspection, revocation, resource indicators | A stock JWT library accepts the tokens and rejects wrong audience, type, signature and expiry | Done. [Review 0003](reviews/0003-phase-2.md) |
| **3 — Token exchange** | RFC 8693 delegation with the nested `act` chain, depth limits, who may exchange | A chain through three parties issues correctly; depth is enforced; behaviour is compared in writing against Keycloak | Chain and limits done in Phase 3 ([Review 0004](reviews/0004-phase-3.md)). **The Keycloak comparison slipped to Phase 5** |
| **4 — Provable chain** | Signed hop assertions, scope attenuation, hash-linked chain, offline verifier | The verifier returns PASS for a genuine chain and FAIL, naming the link, for a tampered one | Done, after the review found the first verifier could be made to PASS a forgery. [Review 0005](reviews/0005-phase-4.md) |
| **5 — Hardening** | Evidence export, differential and property-based tests, documentation, a runnable demo | CI is green; the negative suite covers the planned attack list; the demo runs from `docker compose up` on a clean machine | Done, with the caveats below. [Review 0006](reviews/0006-phase-5.md) |
| **After publication** | Not planned: three weaknesses named by a written assessment of the published repository | Each is fixed with a test that only that fix can pass, or recorded as open | The verifier checks a bundle against a token the service signed, refuses the cycles the server refuses, and reads a key's validity period. [Review 0007](reviews/0007-after-publication.md) |
| **6 — Sender-constrained tokens** | Not in the original plan's five phases; the first item of "not done" since the start. DPoP (RFC 9449) at the token endpoint | A copy of a token is refused by a resource server that checks; a bound chain stays bound; every §4.3 check has a test | Done. [ADR 0014](adr/0014-sender-constrained-tokens.md), [Review 0008](reviews/0008-phase-6.md) |
| **After a hands-on evaluation** | Not planned: two defects it found, and the declared gaps it reproduced that were within reach | As above | An audit line cannot be forged; several workers serve nothing. A delegator can name its token and its destination; a client can be held to the resources it may ask for and look up; a registration has an owner, an approver and an end, and the registry can be reviewed. Same review, its addenda; [ADR 0012](adr/0012-assertion-names-token-and-destination.md), [ADR 0013](adr/0013-who-answers-for-a-client.md) |
| **After an outside audit** | Not planned: 50 findings about version 0.8.0 | Each is reproduced, then fixed with a test that only the fix can pass, or left with the reason written down | Done. Server and verifier are held to each other by a test, the evidence is part of the token's record, and keys are read by one strict function. A second look by the same auditor found that the last client of a chain could still erase its own hop; fixed too. [ADR 0015](adr/0015-evidence-is-part-of-the-token.md), [Review 0009](reviews/0009-outside-audit.md) |

## Phase 5 against its own criterion

| Criterion | State |
|---|---|
| CI green | Yes — and it had never been before Phase 5; see review 0006, finding 1 |
| Evidence export | `POST /evidence`, [ADR 0008](adr/0008-evidence-export.md) |
| Differential tests against Keycloak | 21 comparisons against a real 26.8.4, run in CI |
| Property-based tests | Rules over generated input, for the verifier and the server |
| An outside read | Done after the push, from a fresh clone. It found real defects; see review 0006's addendum |
| Demo from `docker compose up` | Written, and run by CI on every push. **Not run on a local Docker installation**: the development machine has none |
| A recorded five-minute demo | **Not recorded.** The script is in [demo-script.md](demo-script.md) |

## The planned attack list, and the test for each

| Attack | Test |
|---|---|
| `alg: none` | `test_alg_none_is_refused` |
| Asymmetric token re-signed with HMAC | `test_symmetric_algorithm_is_refused` |
| Replayed client assertion | `test_replaying_an_assertion_is_refused` |
| Client assertion for another audience | `test_wrong_audience_is_refused` |
| Expired assertion, or one from the future | `test_expired_assertion_is_refused`, `test_assertion_from_the_future_is_refused` |
| Unregistered key | `test_an_unknown_kid_is_refused` |
| Scope widened at a hop | `test_scope_is_bounded_by_what_was_actually_delegated`, `test_an_exchanged_token_cannot_regain_scope` |
| Delegation depth exceeded | `test_the_chain_depth_limit_is_enforced` |
| Hop assertion signed by the wrong client | `test_a_client_cannot_sign_its_own_authorisation` |
| Tampered stored assertion | `test_altering_a_stored_assertion_is_detected_and_the_link_is_named` |
| Token used at the wrong audience | `test_pyjwt_rejects_a_token_with_the_wrong_audience` |
| Revoked token introspected | `test_revoking_a_token_makes_it_inactive` |

## Not done, in rough order of value

1. **Durable stores and a real key store.** Everything is in process memory, and
   with tokens now bindable to a key this is the largest gap that remains.
2. **A signed export.** Since [ADR 0010](adr/0010-token-bound-evidence.md) a
   bundle can be checked against the token the service signed, and since
   [ADR 0012](adr/0012-assertion-names-token-and-destination.md) a delegator can
   name its token and its destination. Records whose own token is not supplied
   are still the server's word; an export the service signs would cover them.
3. **A DPoP nonce, and mTLS-bound tokens (RFC 8705)** for deployments that
   already have client certificates.
4. **An audit-only credential** for exporting evidence, and **operator-side
   revocation and registry reload**, so that ending an identity does not need a
   restart that discards the evidence about it.
5. **Publishing chain heads outside the server**, which would turn "tampering is
   detectable by someone holding the assertions" into "detectable by anyone".
6. **A lock file with pinned build inputs**, and a dependency audit. CI actions
   are pinned by commit, and the oldest supported versions are tested.
7. **The verifier as a package of its own**, so that an auditor does not install
   a web framework to use it.
