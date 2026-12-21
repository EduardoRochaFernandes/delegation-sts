# Delegation STS

A Security Token Service for **non-human identities**, with a delegation chain an auditor can verify.

> **Status:** phases 1–4 complete. Each hop of a delegation chain is signed by
> the party that authorised it, the chain is hash-linked, and `verifier/`
> recomputes the whole thing offline — with keys the auditor supplies, not keys
> from the bundle.
>
> **Read [ADR 0007](docs/adr/0007-hop-proofs.md) before describing what it
> proves.** In short: tampering is *detectable*, not impossible; tokens are
> bearer tokens with no sender constraint; and `dlg+jwt` is this project's own
> mechanism, not a standard.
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

What RFC 8693 §4.1 does and does not establish is written out in
[docs/spec-notes.md](docs/spec-notes.md); the requirement this addresses, and the
ones it does not, are mapped in [docs/requirements.md](docs/requirements.md).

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
| Signed hop assertions, scope attenuation, hash-linked chain | Phase 4 ✅ |

## The demo

```powershell
.\.venv\Scripts\python.exe -m demo.run_demo
```

Builds a three-hop chain, verifies the evidence offline, then tampers with one
stored assertion and verifies again — the second run fails and names the broken
link. It is covered by a test, because a demo that has rotted is worse than none.

It runs three cases: a genuine chain verifies, a tampered assertion fails and
names the broken link, and a bundle forged from scratch with the attacker's own
key fails for want of a trusted signer. The third exists because an earlier
version of the verifier accepted exactly that — see
[review 0005](docs/reviews/0005-phase-4.md).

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
docs/reviews/ what each review pass found, and what was accepted rather than fixed
tools/       mutation harness
tests/       unit | negative | interop | differential
```
