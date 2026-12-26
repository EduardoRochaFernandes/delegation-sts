# How it works

The mechanism, the parts, and exactly what a verdict is worth. The
[README](../README.md) has the short version.

## A chain, step by step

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
   assertion cannot be swapped or dropped unnoticed, and from the second hop on
   it fits one place in one chain. The first hop has nothing before it to be
   linked to: its assertion fits any token its delegator holds for the same
   subject, once, unless the delegator names the token (`token_jti`), which a
   deployment can require.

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
key is refused ([ADR 0010](adr/0010-token-bound-evidence.md)).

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
  [ADR 0014](adr/0014-sender-constrained-tokens.md).
- `dlg+jwt` is **this project's own mechanism**, informed by current IETF drafts
  but conformant to none of them. It is not a standard.

[ADR 0007](adr/0007-hop-proofs.md) argues each of these in full.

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
[keycloak-comparison.md](keycloak-comparison.md); macaroons, Biscuit
and SPIFFE are covered in [prior-art.md](prior-art.md).
