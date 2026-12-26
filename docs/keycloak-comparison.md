# This server and Keycloak, side by side

Two implementations of RFC 8693 given the same requests. Everything below was
observed on a real server and is asserted by `tests/differential/`; nothing here
is taken from documentation alone.

- **Compared against:** Keycloak **26.8.4**, started with
  `--features=token-exchange-delegation,parameterized-scopes`. Standard token
  exchange is supported and on by default; delegation is a **preview** feature,
  off by default.
- **Recorded:** December 2026. A later Keycloak may answer differently, and the
  tests are there to notice.

## Summary

Keycloak and this server solve neighbouring problems, not the same one.

| | Keycloak 26.8.4 | This server |
|---|---|---|
| Who delegates | A **user**, by consenting on a screen | A **workload**, by signing with its own key |
| Evidence that the hop was authorised | A `may_act` claim that Keycloak writes into the token it issues | A `dlg+jwt` assertion signed by the delegator |
| Who can check that evidence | Anyone who trusts Keycloak | Anyone who holds the delegator's public key |
| Hops | **One.** A delegated token cannot be exchanged again | Up to 10, each one signed |
| What an auditor can verify without the issuer | Nothing beyond the issuer's signature | Who authorised each hop, in what order, within what scope |

Keycloak's model is the right one for "a person lets an assistant act for them".
It has no answer for "service A handed this to service B, which handed it to
service C" because it does not allow that to happen at all. That second case is
the one this project is about.

## Where the RFC decides, the two agree

| Request | Both |
|---|---|
| A valid exchange | `200`, with `access_token`, `issued_token_type` = the access-token URN, `token_type` = Bearer, a positive `expires_in`, and `Cache-Control: no-store` |
| The exchanged token's `sub` | Unchanged: delegation, not impersonation |
| The exchanged token's lifetime | Never longer than the subject token's |
| No `subject_token`, no `subject_token_type`, an unverifiable token, an unsupported `subject_token_type`, an unsupported `requested_token_type` | `400 invalid_request` |
| A scope nobody granted | `400 invalid_scope` |
| A requested audience that is available | The token's `aud` is narrowed to exactly that one |

## Where both refuse, with different answers

The refusal is what matters and it is the same. The codes differ.

| Request | Keycloak | This server | Why this server differs |
|---|---|---|---|
| A client the subject token was not meant for | `403 access_denied`, "Client is not within the token audience" | `400 invalid_request`, identical to the answer for a token that does not exist | A distinct answer tells any registered client which tokens are real. [ADR 0006](adr/0006-who-may-exchange.md) |
| An unknown target | `400 invalid_client`, "Audience not found" | `400 invalid_target` | RFC 8693 §2.2.2 defines `invalid_target` for this. In Keycloak a target is a client, hence its code |
| Failed client authentication | `401 unauthorized_client` | `400 invalid_client` | [ADR 0003](adr/0003-invalid-client-status-code.md). The methods differ too: a shared secret there, `private_key_jwt` only here |

## Where they diverge on purpose

| | Keycloak | This server |
|---|---|---|
| **Standard exchange and `act`** | No `act` claim. The token names its current holder in `azp`; whoever held it before is not recorded | Every exchange records the actor in `act`. There is no way to exchange without one — [ADR 0005](adr/0005-delegation-only.md) |
| **`resource` (RFC 8707)** | Accepted and ignored: the request succeeds and `aud` is unchanged. Its documentation says the parameter is not supported yet. Targets are named with `audience` | Honoured; it is how a target is chosen. `audience` is accepted too, naming one of the same configured identifiers; RFC 8693 treats the two as distinct, and this server has only the one namespace — [ADR 0004](adr/0004-token-audience.md) |
| **`requested_token_type`** | Will issue an ID token on request | Access tokens only |
| **The `act` claim** | `{"sub": "<service account id>", "client_id": "agent"}` | `{"sub": "agent"}`, nested for each earlier hop |
| **Authorising an actor** | The user names it at login (`scope=delegation:client:agent`), consents, and Keycloak mints `may_act` into the subject token. An actor not named there is refused | The delegator signs an assertion naming the delegatee. An assertion naming someone else is refused |
| **A second hop** | Refused. Exchanging a delegated token again returns `400 invalid_request`, as a standard exchange ("Subject token with a delegation claim is not allowed") and as a delegation ("Invalid may_act claim") | Allowed when the current holder signs for the next one. The token then carries the nested `act` and a `chain_hash` over every signed hop |
| **Workload to workload** | Not available: a token from `client_credentials` has no `may_act`, so there is nothing to delegate with | The main case |

## What this does not show

- Keycloak is a complete identity provider. This comparison covers token
  exchange and nothing else; it is not a claim that this server replaces it.
- Keycloak's delegation feature is a preview and is changing. In the issue
  below, a member of the Keycloak project wrote in August 2026, about 26.8.0,
  that multi-agent chains are "feasible now" and that "act claim chaining is
  already supported". That is not what the tests here observe on 26.8.4: the
  second exchange is refused, as recorded above, with the features and the
  client configuration given on this page. Either a configuration exists that
  these tests do not use, or the statement is about something else; if chains do
  work, the last three rows change.
- The comparison used shared-secret client authentication on the Keycloak side
  because it is the simplest to configure. Keycloak also supports
  `private_key_jwt`; that was not exercised here.

## The issue that prompted this

[keycloak/keycloak#50690](https://github.com/keycloak/keycloak/issues/50690),
"Examples for Agentic AI use cases", is a request for documented delegation
examples. It was open when this was written. One of its comments, from December
2026, raises the question this project starts from: what an auditor can
establish afterwards from the records a delegated flow leaves. Nobody had
replied to it when this was written.

## Running the comparison

The differential tests are skipped unless they are told where a Keycloak is.

**With Docker** — as CI does on every push, with the image pinned by digest there:

```bash
docker run -d --name keycloak -p 127.0.0.1:8089:8080 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=labadmin \
  -e KC_BOOTSTRAP_ADMIN_PASSWORD="<choose one>" \
  quay.io/keycloak/keycloak:26.8.4 \
  start-dev --features=token-exchange-delegation,parameterized-scopes
```

**Without Docker** — how it was first run, on Windows: unpack a JDK 21 and the
Keycloak 26.8.4 zip, set `JAVA_HOME`, `KC_BOOTSTRAP_ADMIN_USERNAME`,
`KC_BOOTSTRAP_ADMIN_PASSWORD`, `KC_HTTP_PORT=8089` and
`KC_FEATURES=token-exchange-delegation,parameterized-scopes`, then run
`bin\kc.bat start-dev`. Pass the features through the environment: `cmd` splits
a comma-separated `--features=` argument in two. If Java reports "Unable to
establish loopback connection", `TEMP` is too long a path for the Unix-domain
socket Java opens there; point `TEMP` and `TMP` at a short directory.

Then, in either case:

```powershell
$env:STS_KEYCLOAK_URL = "http://127.0.0.1:8089"
$env:STS_KEYCLOAK_ADMIN = "labadmin"
$env:STS_KEYCLOAK_ADMIN_PASSWORD = "<the one you chose>"
.\.venv\Scripts\python.exe -m pytest tests/differential -q
```

The tests create a realm with a random name, use it, and delete it. The admin
credentials are read from the environment and are not stored anywhere.
