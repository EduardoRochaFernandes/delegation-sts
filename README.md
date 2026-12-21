# Delegation STS

A Security Token Service for **non-human identities**, with a delegation chain an auditor can verify.

> **Status:** Phase 4 in progress — hop proofs work; **the offline verifier does
> not yet deliver the claim it was built for.** Review 0005 demonstrated two
> defects, both reproduced:
>
> 1. The verifier read the public keys **out of the bundle it was checking**, so
>    anyone could fabricate a bundle with their own keys and get a PASS. A forged
>    chain certifying `admin delete` for an invented client verified cleanly, with
>    no STS involved at all.
> 2. A *genuine* chain stopped verifying once its assertions expired — minutes
>    later — because the verifier enforced `exp` against the wall clock. Real
>    audits failed; forged ones passed.
>
> Being fixed now. Until then, **do not describe the chain as independently
> verifiable.** See [ADR 0007](docs/adr/0007-hop-proofs.md) and
> [review 0005](docs/reviews/0005-phase-4.md).
>
> It will not issue anything until `STS_RESOURCE_AUDIENCES` is set — see
> [ADR 0004](docs/adr/0004-token-audience.md) for why it refuses to guess an
> audience.
>
> Two constraints worth knowing before running it: signing keys live in process
> memory and are lost on restart, and it must run as a **single worker process**
> (see [docs/threat-model.md](docs/threat-model.md)).

---

## The problem

RFC 8693 (OAuth 2.0 Token Exchange) lets a token record that agent *B* is acting for user *U* by way of service *A*, using the nested `act` claim. But the earlier hops in that chain are **informational only** — nothing in the token proves that *A* ever actually authorised *B*. A resource server, and an auditor after the fact, have to take the token service's word for it.

That gap is live in practice. Keycloak's token-exchange delegation is marked experimental, and [issue #50690](https://github.com/keycloak/keycloak/issues/50690) asks exactly what an auditor can establish after a delegated exchange. It has no answer.

> ⚠️ **Phase 0 is not finished.** The paragraph above is drafted from secondary sources.
> Rewrite it in your own words from RFC 8693 §1.1 and §4.1 directly, and replace this
> notice. See [`docs/spec-notes.md`](docs/spec-notes.md).

## What this is

An authorization server that issues and exchanges tokens for software rather than people, in which:

1. **Every delegation hop is signed.** To request an exchange, the delegating party presents a JWT signed with its own key stating what it delegates, to whom, over which subject, and for how many further hops. The STS verifies that signature against the delegator's registered JWKS before minting anything.
2. **Scope can only narrow.** Each hop may attenuate scope, never widen or re-add it.
3. **The chain is tamper-evident.** Each token carries a hash linking it to the previous hop, and an offline verifier replays the stored assertions, checks every signature and recomputes the hash — without trusting the STS.

## What this is not

No authorization code flow, no PKCE, no refresh tokens, no consent UI, no user authentication, no dynamic client registration, no mTLS client auth, no DPoP. Dropping the entire browser-facing half is what makes the project tractable. See [ADR 0001](docs/adr/0001-no-authorization-endpoint.md).

It is also **not a replacement for Keycloak, Hydra or Authentik.** It is a focused implementation of one mechanism those projects leave incomplete.

## Specifications implemented

| Spec | Status |
|---|---|
| RFC 8414 — Authorization Server Metadata | Phase 1a ✅ |
| RFC 7517 / RFC 7638 — JWK, thumbprint key ids | Phase 1a ✅ |
| RFC 7523 — `private_key_jwt` client authentication | Phase 1b ✅ |
| RFC 9068 — JWT profile for access tokens | Phase 2 ✅ |
| RFC 7662 — Introspection | Phase 2 ✅ |
| RFC 7009 — Revocation | Phase 2 ✅ |
| RFC 8707 — Resource indicators (single `resource`) | Phase 2 ✅ |
| RFC 8693 — Token Exchange (delegation only) | Phase 3 ✅ |
| Signed hop assertions, scope attenuation, hash-linked chain | Phase 4 — partial |

## The demo

```powershell
.\.venv\Scripts\python.exe -m demo.run_demo
```

Builds a three-hop chain, verifies the evidence offline, then tampers with one
stored assertion and verifies again — the second run fails and names the broken
link. It is covered by a test, because a demo that has rotted is worse than none.

**It currently demonstrates less than it appears to.** Tamper detection is real,
but until the trust-anchor defect above is fixed the verifier only proves that a
bundle is internally consistent.

## Running it

```powershell
.\.venv\Scripts\python.exe -m uvicorn sts.app:app --reload
```

Then: `http://localhost:8000/.well-known/oauth-authorization-server`, `http://localhost:8000/jwks.json`, `http://localhost:8000/healthz`.

## Tests

The suite is the point, not an afterthought — rejecting correctly is the skill this project is about. `tests/negative/` asserts that bad input is refused, and warnings are errors.

```powershell
.\check.ps1
```

## Layout

```
sts/         the authorization server
  config.py    settings, supported algorithms
  keystore.py  key generation, rotation, JWKS publication
  metadata.py  RFC 8414 document
  app.py       HTTP surface
verifier/    offline chain verifier (Phase 4)
demo/        agent + resource server for the demo (Phase 5)
docs/adr/    architecture decision records
tests/       unit | negative | interop | differential
```
