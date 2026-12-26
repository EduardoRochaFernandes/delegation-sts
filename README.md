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

Requires Python 3.12 or newer; tested on 3.12 and 3.13.

```powershell
git clone https://github.com/EduardoRochaFernandes/delegation-sts
cd delegation-sts
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m demo.live
```

On Linux or macOS the interpreter is `.venv/bin/python`. With Docker and nothing
else: `docker compose up --build`.

`demo.live` starts the server as its own process, runs a chain of three parties
(two delegations) against it over HTTP, asks the server for the evidence, stops
the server, and verifies the evidence in a third process. Abridged output:

```text
3. agent obtains a token              -> HTTP 200  token_type=DPoP
4. exchange WITHOUT a hop proof        -> HTTP 400 invalid_request
5. agent delegates to frontend         -> HTTP 200  act={"sub": "frontend"}
6. frontend delegates to backend       -> HTTP 200  act={"sub": "backend", "act": {"sub": "frontend"}}
7. evidence exported by the server     -> HTTP 200, 3 records
8. Server stopped. Everything from here on is offline.

9. Verifier (separate process, PyJWT; trust anchors: the registry file for
   the clients, the service's published keys for the token):

       [0] ok   agent obtained a token for agent
                scope: inventory.read inventory.write
       [1] ok   agent -> frontend
                scope: inventory.read
                limit: to https://api.local/billing https://api.local/orders only
       [2] ok   frontend -> backend
                scope: inventory.read
                limit: to https://api.local/billing only
                token: signed by the token service, and it matches this record

     PASS - every hop is signed, with a key you supplied, by the party that
            had to authorise it; every link recomputes; scope never widens.

            The token service signed the newest token, with a key you
            supplied, and that token names this exact chain: its chain hash
            covers every assertion above, in order. So the service signed
            for this chain, and a bundle put together by hand would have
            no such token.

            Still on the server's word: whether anything was revoked, and,
            for each record not marked as matched by a signed token, its
            identifier, audience, times and exact scope, and the key it is
            bound to, if any.

10. The same bundle with one assertion's scope widened by hand:

       [1] FAIL ? -> ?
                error: bad signature

11. The newest record's audience rewritten, every signature left alone.
    The delegator had signed where its authority could go:

       [2] FAIL ? -> ?
                error: audience outside delegation

12. The newest record's expiry moved two minutes earlier.
    Without the token: PASS - no delegator signs when a token expires.
    With the token the service signed:

     FAIL
       - record … does not match the token the service signed: exp differ

13. The newest token, used at the billing service.
    by the backend, with a proof from its key      -> let in
    a copy, sent as a bearer token                 -> refused - a token bound to a key was presented as a bearer token
    a copy, with a proof from somebody else's key  -> refused - proof was made with a key the token is not bound to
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
    F->>V: bundle, and T2 itself
    Note over V: keys come from the auditor,<br/>never from the bundle
    V->>V: every signature, every link, every scope
    V->>V: T2 is signed by the STS and names this chain
```

Three things make a chain checkable:

1. **The delegator signs; the delegatee presents.** A hop needs a short-lived
   JWT (`typ: dlg+jwt`) signed by the party handing authority on, naming who
   receives it, over which subject, with which scope, and for how many further
   hops. It may also name the one token being delegated and the resources the
   authority may ever reach. Who that signer has to be is decided by the chain itself,
   never by the request, so a client cannot authorise itself to act on someone
   else's token.
2. **Scope only narrows.** A token's scope is bounded three times: by the token
   it came from, by what the receiving client is registered for, and by what the
   delegator actually granted.
3. **The chain is hash-linked.** Each token carries
   `chain_hash = SHA-256(previous chain_hash ‖ SHA-256(assertion))`, so an
   assertion cannot be swapped, dropped or moved to another chain unnoticed.

The verifier is deliberately a separate program: it uses a different JOSE
library from the server (PyJWT, not joserfc), reimplements the hash, and imports
nothing from the server. A bug would have to exist twice to cancel out. (Both
libraries call `cryptography` for the signature itself, so that one layer is
shared.) Two programs can also disagree, so a test makes assertions with odd
things about them and requires that whatever the server issues for them, the verifier
passes.

And each token can be bound to a key its holder proves possession of (DPoP),
so that a copy of a token is not a way into the chain.

A fourth thing ties the chain to the service that issued it. The `chain_hash`
is inside the access token, which the service signs. Given the newest token and
the service's public keys, the verifier checks the bundle against what the
service signed, and not only against what the delegators signed.

```mermaid
flowchart LR
    subgraph server["sts/ — the authorization server"]
        direction TB
        app["app.py<br/>HTTP surface"] --> auth["clientauth.py<br/>private_key_jwt"]
        app --> ex["exchange.py<br/>who may exchange what"]
        ex --> dlg["delegation.py<br/>hop assertions, chain hash"]
        app --> dp["dpop.py<br/>proofs, key binding"]
        app --> tok["tokens.py<br/>issue, introspect, revoke"]
        tok --> ks["keystore.py<br/>rotation, JWKS"]
        app --> ev["evidence.py<br/>bundle export"]
    end
    reg[("clients.json<br/>public keys only")] --> auth
    ev -- "bundle (no tokens inside)" --> ver["verifier/<br/>verify_chain.py"]
    reg -. "trust anchor,<br/>obtained out of band" .-> ver
    tok -. "newest token, from its holder;<br/>JWKS, fetched by the auditor" .-> ver
```

## What a PASS proves, and what it does not

There are two verdicts, and the verifier prints which one it reached.

**From the bundle alone.** For every hop, the party that had to authorise it
signed for it with a key you supplied; the hops are in the order the chain
claims; and no hop holds more scope than it was given. In short, **the
delegators authorised a chain of this shape.** That does *not* mean the server
issued these tokens. A delegator signs who it delegates to, over which subject,
up to which scope, after which earlier hops — and, if it chooses, which token
and which resources the authority may reach. Everything else in a bundle is the
server's own record, and someone able to write a bundle can change it, or type a
bundle by hand around a single genuine assertion from the client that started
the chain, and it still verifies. (A bundle with no delegation in it has nothing
signed and is not passed.)

**With the newest access token and the service's keys.** The token is signed by
the service and carries the chain hash, so the verifier can also say: **the
service signed a token for exactly this chain**, to this client, for this
audience, with this scope, dated as recorded. A record that was rewritten no
longer agrees with the token; a bundle typed by hand has no token to show. The
keys come from the service's `/jwks.json` as the auditor fetched it, never from
whoever supplies the bundle, and a key set that turns out to contain a client's
key is refused ([ADR 0010](docs/adr/0010-token-bound-evidence.md)).

What stays the server's word even then: whether a token was revoked, and the
identifier, audience, times, exact scope and key binding of any earlier record
whose token was not supplied. And nothing here is about *use*: the service issued the token;
what it was used for is the resource server's knowledge.

The verifier prints the applicable list with every PASS, and tests pin both
boundaries.

So the question a PASS answers is "did the parties named here agree to this, and
did the service issue a token for it?", not "what was done with it?". The first
half is the one RFC 8693 leaves unanswerable.

Three more limits to know before describing this to anyone:

- Tampering is **detectable, not impossible**. Someone with the delegators' keys
  can forge a hop; someone with the service's key can sign a token for any chain
  the delegators' signatures allow, dated as they please; someone with neither
  can do neither.
- A token is a **bearer token unless the client asks for more**. With a DPoP
  proof ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)) it is bound to a
  key, and a registry flag or one setting makes that mandatory. But binding is
  the token service's half: a resource server that does not ask for the proof
  treats a bound token as a bearer one, and nothing here can make it ask.
  [ADR 0014](docs/adr/0014-sender-constrained-tokens.md).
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
| [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517) / [7638](https://www.rfc-editor.org/rfc/rfc7638) JWK and thumbprints | The server's `kid` is the thumbprint. Staged rotation, off by default |
| [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523) `private_key_jwt`, as updated by [RFC 10070](https://datatracker.ietf.org/doc/rfc10070/) | The only client authentication; no shared secrets. `aud` must be the issuer, alone |
| [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) JWT access tokens | `at+jwt`, ES256 or RS256 |
| [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) DPoP | Proofs at the token endpoint; tokens bound with `cnf.jkt`; a bound token is never exchanged for a bearer one. Replay by `jti`, no server nonce. A reference check for a resource server is in `demo/` |
| [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) Introspection, [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009) Revocation | Owner-scoped; revoking a token withdraws everything delegated from it |
| [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) Resource indicators | One `resource` per token |
| [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) Token Exchange | Delegation only; impersonation is not implemented |
| Signed hop assertions, hash-linked chain, evidence export, offline verifier | This project's own. A delegator may also name the one token it delegates and the resources its authority may reach, to the end of the chain |
| Client ownership, end dates, per-client audience limits, access review | This project's own: registry fields the server enforces, and `python -m sts.review` |
| JWK `nbf` / `exp` ([OpenID Federation 1.0 §8.7.2](https://openid.net/specs/openid-federation-1_0.html#name-federation-historical-keys-res)) | Read by the verifier only, on client keys and on the service's, for a history of keys. The server's registry refuses them |

## What it does not do

- **No users.** No authorization code flow, PKCE, refresh tokens, consent
  screen or login. Leaving out the browser-facing half is what keeps this small
  enough to test properly — [ADR 0001](docs/adr/0001-no-authorization-endpoint.md).
- **No persistence.** Keys and stores live in process memory and are lost on
  restart, and the server must run as a **single worker process**. When the
  store is full the longest-expired evidence goes, newest hop first, so export
  what you need to keep.
- **No rate limiting, no dynamic client registration, no mTLS.** Tokens can be
  sender-constrained with DPoP; there is no server nonce for it.
- **It is not an identity governance platform.** The registry records who owns
  each client, why, who approved it and until when, and `python -m sts.review`
  prints it as an access review; there is no directory behind those names, no
  joiner-mover-leaver process and no federation.
  [docs/governance.md](docs/governance.md) says where the line is.
- It is **not a replacement for Keycloak, Hydra or Authentik**.

## Tests

Rejecting correctly is the skill this project is about, so most of the suite is
about refusals.

| Layer | What it establishes |
|---|---|
| `tests/unit` | Each component does what it says |
| `tests/negative` | Bad input is refused, including property-based tests that state rules ("no altered assertion ever verifies") and let Hypothesis look for counter-examples |
| `tests/interop` | A different JOSE library accepts the server's tokens; the verifier passes every hop the server issues for a long list of odd assertions; both demos run end to end |
| `tests/differential` | Same requests against a real Keycloak |
| `tools/mutate.py` | Removes a listed set of security checks one at a time — in the verifier, the hop-assertion code, the exchange, client authentication, keys, the token store, the evidence path, the registry's rules, the DPoP checks and the HTTP surface — and requires a test to notice each. A test that survives its own mutation is decoration |

```powershell
.\check.ps1                                   # format, lint, types, every layer   (./check.sh elsewhere)
.\.venv\Scripts\python.exe tools\mutate.py    # mutation tests, on copies of the tree; takes the best part of an hour
```

The mutation list is hand-written and covers what it lists, not every line. Give
it the name of a target, such as `exchange`, to run part of it.

Each phase was reviewed adversarially before the next began, and the published
repository has been read cold, assessed, evaluated hands-on and audited since.
[docs/reviews/](docs/reviews/) has what each pass found, including the defects
that were embarrassing. The [last one](docs/reviews/0009-outside-audit.md) made 50 findings,
and three more when its author came back to check the fixes. It is the place to
see what was wrong most recently, and what was left as it is on purpose.

## Using the pieces by hand

The demo does these steps for you. To do them yourself, with two terminals:

```powershell
# 1. Three throwaway client key pairs. Writes demo-data\clients.json (the public
#    halves, for the server) and demo-data\demo-private-keys.json (for step 3).
.\.venv\Scripts\python.exe -m demo.live prepare --registry-dir demo-data --keys-dir demo-data

# 2. The server. It refuses to issue anything until it knows its clients and its resources.
$env:STS_ISSUER = "http://127.0.0.1:8000"
$env:STS_CLIENT_REGISTRY_PATH = "demo-data\clients.json"
$env:STS_RESOURCE_AUDIENCES = '["https://api.local/inventory","https://api.local/orders","https://api.local/billing"]'
.\.venv\Scripts\python.exe -m uvicorn sts.app:app --port 8000
```

```powershell
# 3. In the second terminal: run the chain against it and keep the evidence.
.\.venv\Scripts\python.exe -m demo.live run --server http://127.0.0.1:8000 --registry-dir demo-data --keys-dir demo-data --out demo-data

# 4. Verify the evidence yourself. --issuer is the deployment you are auditing.
.\.venv\Scripts\python.exe -m verifier.verify_chain demo-data\bundle.json --registry demo-data\clients.json --issuer http://127.0.0.1:8000

# 5. The same, checked against the token the service signed. Step 3 kept the
#    newest token and a copy of the service's published keys next to the bundle.
.\.venv\Scripts\python.exe -m verifier.verify_chain demo-data\bundle.json --registry demo-data\clients.json --issuer http://127.0.0.1:8000 --token demo-data\newest-token.jwt --server-keys demo-data\server-jwks.json
```

While the server runs, `http://127.0.0.1:8000/.well-known/oauth-authorization-server`,
`/jwks.json` and `/healthz` show what it publishes, and its terminal shows the
audit log: a line for each token issued, looked up or revoked and for each
request refused, with the reason that the HTTP response deliberately leaves out.

To write a client of your own, [docs/protocol.md](docs/protocol.md) lists every
parameter and claim, and `demo/parties.py` is a working one in about 140
lines. [docs/operating.md](docs/operating.md) covers the settings and the
failure modes.

## Where to read next

| If you want | Read |
|---|---|
| Every parameter and claim on the wire | [docs/protocol.md](docs/protocol.md) |
| What RFC 8693 does and does not establish | [docs/spec-notes.md](docs/spec-notes.md) |
| Which published requirements this meets, and which it does not | [docs/requirements.md](docs/requirements.md) |
| Why each design decision was made | [docs/adr/](docs/adr/) |
| What is defended, with the test for each, and what is not | [docs/threat-model.md](docs/threat-model.md) |
| Who answers for an identity, how the registry is reviewed, and what that does and does not make true of a control framework | [docs/governance.md](docs/governance.md), [docs/control-mapping.md](docs/control-mapping.md) |
| How the work was done and checked | [docs/workflow.md](docs/workflow.md), [docs/reviews/](docs/reviews/) |
| The phases and what each delivered | [docs/roadmap.md](docs/roadmap.md) |
| A five-minute walkthrough to present | [docs/demo-script.md](docs/demo-script.md) |

## Licence

[Apache License 2.0](LICENSE). Chosen over MIT for its explicit patent grant:
this repository contains a mechanism of its own, and anyone building on it
should not have to wonder. It is also the licence of most of the identity
software this sits beside.

## Layout

```
sts/          the authorization server
verifier/     the offline chain verifier; imports nothing from sts/
demo/         run_demo.py (in-process), live.py (real processes, real HTTP),
              resource_server.py (what a service must check before letting a token in)
tests/        unit | negative | interop | differential
tools/        mutation harness
docs/         ADRs, threat model, reviews, comparisons
```
