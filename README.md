# Delegation STS

When one service acts for another, which acts for a third, **who agreed to that?**
This is an OAuth 2.0 token service in which every delegation is **signed by the
party that made it**, so that an auditor can verify the whole chain **offline,
without trusting the server that issued it**.

[![ci](https://github.com/EduardoRochaFernandes/delegation-sts/actions/workflows/ci.yml/badge.svg)](https://github.com/EduardoRochaFernandes/delegation-sts/actions/workflows/ci.yml)

OAuth Token Exchange ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)) records
who acted, in a nested `act` claim. It does not prove that service A ever agreed
to hand its authority to service B: the token service says so, and after an
incident the token service is one of the things under suspicion.

```mermaid
sequenceDiagram
    participant A as agent
    participant F as frontend
    participant S as token service
    participant V as offline verifier

    A->>F: my token, and "I delegate read access to frontend", signed by agent
    F->>S: exchange these for a token of my own
    S->>S: did the right party sign? does scope only narrow?
    S-->>F: token: frontend, acting for agent
    S-->>F: evidence: every signed statement in the chain
    F->>V: evidence, checked later with the service switched off
```

It is a reference implementation and a study, **not a product**: no persistence, no
users, no login.

## See it work

Python 3.12 or newer. On Linux or macOS the interpreter is `.venv/bin/python`;
with Docker and nothing else, `docker compose up --build`.

```powershell
git clone https://github.com/EduardoRochaFernandes/delegation-sts
cd delegation-sts
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m demo.live
```

It starts the server, runs a chain of three services against it over HTTP, stops
the server, and verifies the evidence in another process. Shortened:

```text
3. agent obtains a token              -> HTTP 200
4. exchange WITHOUT a hop proof        -> HTTP 400 invalid_request
5. agent delegates to frontend         -> HTTP 200  act={"sub": "frontend"}
6. frontend delegates to backend       -> HTTP 200  act={"sub": "backend", "act": {"sub": "frontend"}}
7. evidence exported by the server     -> HTTP 200, 3 records
8. Server stopped. Everything from here on is offline.

9. Verifier (separate process, other JWT library, keys the auditor brings):
     PASS - every hop is signed, with a key you supplied, by the party that
            had to authorise it; every link recomputes; scope never widens.

10. The same bundle with one assertion's scope widened by hand:
       [1] FAIL
                error: bad signature
```

Three more steps rewrite the server's own records and present a stolen copy of a
token. [docs/demo-script.md](docs/demo-script.md) explains each one.

## What this demonstrates

| | |
|---|---|
| **Protocol work from the specifications** | Token exchange, `private_key_jwt`, JWT access tokens, DPoP, introspection, revocation, resource indicators and metadata: [the list, with the scope of each](docs/how-it-works.md#what-is-implemented) |
| **Threat modelling** | [What is defended](docs/threat-model.md), with the test that fails without each defence, and what is not defended |
| **Tests that are themselves tested** | [`tools/mutate.py`](tools/mutate.py) removes over 300 checks one at a time and requires a test to notice. Property-based tests look for counter-examples |
| **Comparison with a real product** | The same requests sent to a real Keycloak, in CI: [where the two agree and differ](docs/keycloak-comparison.md) |
| **Identity governance** | A client's entry records its owner, reason, approver and end date. The server enforces the end date, and a command prints the [access review](docs/governance.md) |

## Three decisions worth a look

**The chain decides who has to sign, not the request.** The delegator is whoever
held the token being exchanged. A client that could name its own delegator could
authorise itself. [ADR 0007](docs/adr/0007-hop-proofs.md)

**The verifier shares no code with the server.** It uses a different JWT library
and applies the rules of the chain again, so that a bug would have to exist twice
to go unnoticed. (Both leave the signature arithmetic to `cryptography`.) The price is
that the two can disagree, and they did: the server issued delegations that no
audit could ever pass. A test now holds each to the other.
[Review 0009](docs/reviews/0009-full-audit.md)

**A passing test proves little until the check it covers is removed.** Early on,
deleting signature verification from token lookup left all 64 token tests green.
The mutation tool exists because of that. [Review 0003](docs/reviews/0003-phase-2.md)

## What a PASS means

That every party that handed authority on signed for it and, when the newest token
is supplied, that the service signed a token for exactly that chain.

It does not say what the token was used for, nor whether it was revoked. Whoever
has a client's private key can sign as that client.
[The exact boundary](docs/how-it-works.md#what-a-pass-proves-and-what-it-does-not)

## What it does not do

- **Nothing survives a restart.** Keys, tokens and evidence are in memory, in one
  process. Disabling a client takes a restart, which loses the evidence about it.
  This is the largest gap, and the first thing a production version would need.
- **The stricter options are off by default**: binding tokens to a key (DPoP),
  binding a delegation to one token, and limiting which resources a client may
  ask for. Each is [one setting](docs/operating.md).
- **The signed delegation format is this project's own.** `dlg+jwt` borrows from
  current IETF drafts and conforms to none.
- **No independent expert has reviewed it.** The [reviews](docs/reviews/) are part
  of how it was built, and show what was found, including the embarrassing parts.
- No users, consent, rate limiting or dynamic registration. It is **not a
  replacement for Keycloak**, which is the right tool when a person delegates.

## Read next

| If you want | Read |
|---|---|
| The mechanism, the parts, and what a verdict is worth | [docs/how-it-works.md](docs/how-it-works.md) |
| To run the server and the verifier yourself | [docs/by-hand.md](docs/by-hand.md) |
| Every parameter and claim on the wire | [docs/protocol.md](docs/protocol.md) |
| What RFC 8693 does and does not establish | [docs/spec-notes.md](docs/spec-notes.md) |
| Which published requirements this meets, and which it does not | [docs/requirements.md](docs/requirements.md) |
| Why each design decision was made | [docs/adr/](docs/adr/) |
| What is defended, with the test for each, and what is not | [docs/threat-model.md](docs/threat-model.md) |
| Who answers for an identity, and which controls this supports | [docs/governance.md](docs/governance.md), [docs/control-mapping.md](docs/control-mapping.md) |
| How the work was done and checked | [docs/workflow.md](docs/workflow.md), [docs/reviews/](docs/reviews/) |
| The phases and what each delivered | [docs/roadmap.md](docs/roadmap.md) |
| A five-minute walkthrough to present | [docs/demo-script.md](docs/demo-script.md) |

`sts/` is the server, `verifier/` the offline verifier, `demo/` the
demonstrations, `tests/` has unit, negative, interoperability and differential
tests. `.\check.ps1` (or `./check.sh`) runs everything.

[Apache License 2.0](LICENSE).
