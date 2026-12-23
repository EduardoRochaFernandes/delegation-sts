# Delegation STS

A token service for software that acts on behalf of other software, where every
step of a delegation is **signed by the party that authorised it** and the whole
chain can be **verified offline, without trusting the server that issued it**.

[![ci](https://github.com/EduardoRochaFernandes/delegation-sts/actions/workflows/ci.yml/badge.svg)](https://github.com/EduardoRochaFernandes/delegation-sts/actions/workflows/ci.yml)

## The problem

An agent calls a service, which calls another service, which calls a third. By
the time a request reaches the last one, whose authority is it carrying?

OAuth 2.0 Token Exchange ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693))
records the answer in a nested `act` claim. But the RFC is explicit that the
earlier actors in that claim are informational: nothing in the token shows that
service A ever agreed to hand its authority to service B. The token service says
so, and everyone downstream — the resource server, and the auditor reading the
logs after an incident — has to take its word.

This project closes that gap for one case: **machine-to-machine delegation
chains**. It is a small OAuth authorization server in which a hop does not
happen unless the delegator signs for it, and a separate tool that re-checks
every signature afterwards with keys the auditor brings.

It is a reference implementation and a study, not a product. What it leaves out
is listed [below](#what-it-does-not-do) and in the
[threat model](docs/threat-model.md).

## See it work

Requires Python 3.12 or 3.13.

```powershell
git clone https://github.com/EduardoRochaFernandes/delegation-sts
cd delegation-sts
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m demo.live
```

On Linux or macOS the interpreter is `.venv/bin/python`. With Docker and nothing
else: `docker compose up --build`.

`demo.live` starts the server as its own process, runs a three-hop chain against
it over HTTP, asks the server for the evidence, stops the server, and verifies
the evidence in a third process. Abridged output:

```text
3. agent obtains a token              -> HTTP 200
4. exchange WITHOUT a hop proof        -> HTTP 400 invalid_request
5. agent delegates to frontend         -> HTTP 200  act={"sub": "frontend"}
6. frontend delegates to backend       -> HTTP 200  act={"sub": "backend", "act": {"sub": "frontend"}}
7. evidence exported by the server     -> HTTP 200, 3 records
8. Server stopped. Everything from here on is offline.

9. Verifier (separate process, PyJWT, registry file as trust anchor):

       [0] ok   agent obtained a token for agent
                scope: inventory.read inventory.write
       [1] ok   agent -> frontend
                scope: inventory.read
       [2] ok   frontend -> backend
                scope: inventory.read

     PASS - every hop is signed, with a key you supplied, by the party that
            had to authorise it; every link recomputes; scope never widens.

            Taken on the server's word, because no delegator signs them:
            each token's audience and times, whether it was revoked, and
            the scope of the first token.

10. The same bundle with one assertion's scope widened by hand:

       [1] FAIL ? -> ?
                error: bad signature
```

## How it works

```mermaid
sequenceDiagram
    autonumber
    participant A as agent
    participant F as frontend
    participant S as STS
    participant V as verifier (offline)

    A->>S: client_credentials, signed with A's key
    S-->>A: token T1 (sub=agent)
    Note over A,F: A calls F with T1 and a delegation<br/>assertion signed by A: "to F, scope read"
    F->>S: token exchange: T1 + A's assertion, signed with F's key
    S->>S: A's signature valid? A is who the chain says<br/>must authorise? scope within T1, F's limit and the grant?
    S-->>F: token T2 (sub=agent, act=frontend, chain_hash)
    Note over F,S: the next hop repeats this, with F signing
    F->>S: POST /evidence for T2
    S-->>F: bundle: records + the signed assertions
    F->>V: bundle
    Note over V: keys come from the auditor,<br/>never from the bundle
    V->>V: every signature, every link, every scope
```

Three things make a chain checkable:

1. **The delegator signs; the delegatee presents.** A hop needs a short-lived
   JWT (`typ: dlg+jwt`) signed by the party handing authority on, naming who
   receives it, over which subject, with which scope, and for how many further
   hops. Who that signer has to be is decided by the chain itself, never by the
   request, so a client cannot authorise itself.
2. **Scope only narrows.** A token's scope is bounded three times: by the token
   it came from, by what the receiving client is registered for, and by what the
   delegator actually granted.
3. **The chain is hash-linked.** Each token carries
   `chain_hash = SHA-256(previous chain_hash ‖ SHA-256(assertion))`, so an
   assertion cannot be swapped, dropped or moved to another chain unnoticed.

The verifier is deliberately a separate program: it uses a different JOSE
library from the server (PyJWT, not joserfc), reimplements the hash, and imports
nothing from the server. A bug would have to exist twice to cancel out.

```mermaid
flowchart LR
    subgraph server["sts/ — the authorization server"]
        direction TB
        app["app.py<br/>HTTP surface"] --> auth["clientauth.py<br/>private_key_jwt"]
        app --> ex["exchange.py<br/>who may exchange what"]
        ex --> dlg["delegation.py<br/>hop assertions, chain hash"]
        app --> tok["tokens.py<br/>issue, introspect, revoke"]
        tok --> ks["keystore.py<br/>rotation, JWKS"]
        app --> ev["evidence.py<br/>bundle export"]
    end
    reg[("clients.json<br/>public keys only")] --> auth
    ev -- "bundle (no tokens inside)" --> ver["verifier/<br/>verify_chain.py"]
    reg -. "trust anchor,<br/>obtained out of band" .-> ver
```

## What a PASS proves, and what it does not

A PASS means: for every hop, the party that had to authorise it signed for it
with a key you supplied; the hops are in the order the token claims; and no hop
holds more scope than it was given.

It does **not** prove the fields no delegator signs. Each token's audience and
timestamps, whether it was revoked, and the scope of the very first token are
the server's own records; someone able to rewrite a bundle can change them. The
verifier prints this with every PASS, and a test pins the boundary so the
documents cannot drift from the code.

Three more limits to know before describing this to anyone:

- Tampering is **detectable, not impossible**. Someone with the delegators' keys
  can forge; someone without them cannot.
- The tokens are plain **bearer tokens**. Nothing binds one to its holder (no
  DPoP, no mTLS). That is the largest gap against the requirements this project
  maps itself to.
- `dlg+jwt` is **this project's own mechanism**, informed by current IETF drafts
  but conformant to none of them. It is not a standard.

[ADR 0007](docs/adr/0007-hop-proofs.md) argues each of these in full.

## How this differs from what exists

`tests/differential/` sends the same RFC 8693 requests to this server and to a
real **Keycloak 26.8.4**. The two agree wherever the RFC decides. They differ
here:

| | Keycloak 26.8.4 (delegation is a preview feature) | This server |
|---|---|---|
| Who delegates | A user, on a consent screen | A workload, with its own key |
| Evidence of authorisation | A `may_act` claim written by Keycloak | An assertion signed by the delegator |
| Hops | One: a delegated token cannot be exchanged again | Up to 10, each signed |
| Verifiable without the issuer | No | Yes |

Keycloak's model fits "a person lets an assistant act for them" and is the right
tool for that. Service-to-service chains are a different case, and the one this
project takes on. The full comparison, with every observed response, is in
[docs/keycloak-comparison.md](docs/keycloak-comparison.md); macaroons, Biscuit
and SPIFFE are covered in [docs/prior-art.md](docs/prior-art.md).

## What is implemented

| Specification | Scope here |
|---|---|
| [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) Authorization Server Metadata | Built only from routes that exist |
| [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517) / [7638](https://www.rfc-editor.org/rfc/rfc7638) JWK and thumbprints | Staged key rotation; `kid` is the thumbprint |
| [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523) `private_key_jwt` | The only client authentication; no shared secrets |
| [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) JWT access tokens | `at+jwt`, ES256 or RS256 |
| [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) Introspection, [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009) Revocation | Owner-scoped; revoking a token withdraws everything delegated from it |
| [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) Resource indicators | One `resource` per token |
| [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) Token Exchange | Delegation only; impersonation is not implemented |
| Signed hop assertions, hash-linked chain, evidence export, offline verifier | This project's own |

## What it does not do

- **No users.** No authorization code flow, PKCE, refresh tokens, consent
  screen or login. Leaving out the browser-facing half is what keeps this small
  enough to test properly — [ADR 0001](docs/adr/0001-no-authorization-endpoint.md).
- **No persistence.** Keys and stores live in process memory and are lost on
  restart, and the server must run as a **single worker process**.
- **No sender-constrained tokens**, no rate limiting, no dynamic client
  registration.
- It is **not a replacement for Keycloak, Hydra or Authentik**.

## Tests

Rejecting correctly is the skill this project is about, so most of the suite is
about refusals.

| Layer | What it establishes |
|---|---|
| `tests/unit` | Each component does what it says |
| `tests/negative` | Bad input is refused, including property-based tests that state rules ("no altered assertion ever verifies") and let Hypothesis look for counter-examples |
| `tests/interop` | PyJWT, which shares no code with the server, accepts its tokens; both demos run end to end |
| `tests/differential` | Same requests against a real Keycloak |
| `tools/mutate.py` | Removes each protection in turn and checks that a test notices. A test that survives its own mutation is decoration |

```powershell
.\check.ps1                                   # format, lint, every layer
.\.venv\Scripts\python.exe tools\mutate.py    # mutation tests, on a copy of the tree
```

Phases 1 to 4 were each reviewed adversarially before the next began, and Phase
5 records what its own checks turned up. What was found, including the defects
that were embarrassing, is in [docs/reviews/](docs/reviews/).

## Using the pieces

Start the server, then look at what it publishes:

```powershell
$env:STS_CLIENT_REGISTRY_PATH = "clients.json"
$env:STS_RESOURCE_AUDIENCES = '["https://api.example.com/inventory"]'
.\.venv\Scripts\python.exe -m uvicorn sts.app:app
```

`http://localhost:8000/.well-known/oauth-authorization-server` ·
`/jwks.json` · `/healthz`

It refuses to issue anything until it has been told who its clients are and
which resources it serves. Both refusals are deliberate —
[docs/operating.md](docs/operating.md) has every setting and failure mode.

Verify a bundle:

```powershell
.\.venv\Scripts\python.exe -m verifier.verify_chain bundle.json --registry clients.json --issuer https://sts.example.com
```

## Where to read next

| If you want | Read |
|---|---|
| What RFC 8693 does and does not establish | [docs/spec-notes.md](docs/spec-notes.md) |
| Which published requirements this meets, and which it does not | [docs/requirements.md](docs/requirements.md) |
| Why each design decision was made | [docs/adr/](docs/adr/) |
| What is defended, with the test for each, and what is not | [docs/threat-model.md](docs/threat-model.md) |
| How the work was done and checked | [docs/workflow.md](docs/workflow.md), [docs/reviews/](docs/reviews/) |
| The phases and what each delivered | [docs/roadmap.md](docs/roadmap.md) |
| A five-minute walkthrough to present | [docs/demo-script.md](docs/demo-script.md) |

## Layout

```
sts/          the authorization server
verifier/     the offline chain verifier; imports nothing from sts/
demo/         run_demo.py (in-process) and live.py (real processes, real HTTP)
tests/        unit | negative | interop | differential
tools/        mutation harness
docs/         ADRs, threat model, reviews, comparisons
```
