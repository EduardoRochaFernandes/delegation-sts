# Running and configuring it

What the server needs to start, what it refuses to do without, and how it fails.

## Starting it

Install first (`python -m venv .venv`, then
`.\.venv\Scripts\python.exe -m pip install -e ".[dev]"`; on Linux and macOS the
interpreter is `.venv/bin/python`).

```powershell
.\.venv\Scripts\python.exe -m uvicorn sts.app:app
```

It will start with no configuration, but it will not **do** much:

| Without | What happens |
|---|---|
| `STS_CLIENT_REGISTRY_PATH` | The registry is empty, so no client can authenticate. Every request gets `invalid_client` |
| `STS_RESOURCE_AUDIENCES` | `/token` returns `invalid_target`. The server refuses to guess an audience, because `aud` decides where a token can be replayed — [ADR 0004](adr/0004-token-audience.md) |

Both defaults are deliberate: a server that has not been told who it serves
should refuse, not invent.

```powershell
$env:STS_CLIENT_REGISTRY_PATH = "clients.json"
$env:STS_RESOURCE_AUDIENCES = '["https://api.example.com/inventory"]'
.\.venv\Scripts\python.exe -m uvicorn sts.app:app
```

## Single process, and why

**It refuses to run with more than one worker**, and raises on
`WEB_CONCURRENCY`, `UVICORN_WORKERS` or `GUNICORN_WORKERS` above 1.

Signing keys, the replay cache, the token store and the assertion store are all
in process memory. Two workers would each hold a different active signing key, so
the JWKS a client fetched might come from one worker and the token it had to
verify from the other; a token issued by one could not be revoked through the
other; and an assertion rejected as a replay by one would be accepted by the
other.

The guard is **best-effort**: there is no portable way to detect
`uvicorn --workers` from inside a worker, so the real guarantee is this document
and [threat-model.md](threat-model.md), not the check.

Everything is lost on restart. That is a deliberate scope limit, not an
oversight — persistence belongs with a KMS or HSM for the signing keys, and that
is out of scope.

## Configuration

Environment variables, prefixed `STS_`, or a `.env` file. Unrelated entries in a
shared `.env` are ignored rather than fatal.

| Setting | Default | Notes |
|---|---|---|
| `issuer` | `http://localhost:8000` | Must be https, or http on localhost/127.0.0.1/::1. No path, query, fragment or userinfo — a prefix check once let `http://localhost.evil.com` through |
| `signing_alg` | `ES256` | Or `RS256`. No `none`, no `HS*` |
| `access_token_ttl_seconds` | 300 | |
| `clock_skew_seconds` | 60 | |
| `key_retirement_grace_seconds` | 3600 | Must be ≥ `access_token_ttl + clock_skew`, or rotation strands unexpired tokens |
| `key_staging_seconds` | 600 | Must be ≥ `jwks_cache_max_age_seconds`, or a cached verifier will not know a new `kid` |
| `resource_audiences` | *(empty)* | Cannot contain the issuer or this server's own endpoints |
| `require_delegation_assertions` | **true** | Turning it off returns the server to RFC 8693's unproven chain. A weakening, not a neutral option |
| `replay_cache_max_entries(_per_client)` | 50000 / 2000 | Per-client quota exists so one client cannot lock out the rest |
| `token_store_max(_per_client)` | 50000 / 2000 | Same reason. Expired records are kept as evidence until a store is full |

Several of these are validated against each other at startup and will refuse to
load rather than run in an unsafe combination.

## The client registry

JSON, **public keys only** — the server refuses to start if any entry carries
private key material. See [clients.example.json](../clients.example.json).

| Field | Meaning |
|---|---|
| `allowed_scopes` | Ceiling on what this client may ever hold |
| `max_delegation_depth` | 0 means it cannot delegate at all |
| `serves_audiences` | Resources this client **is**, so it may act on tokens addressed to them |
| `may_target_audiences` | Resources it may aim an exchanged token at. Empty means any configured one — opt-in tightening, off by default |
| `may_introspect` | Lets it introspect **other** clients' tokens. A resource server needs it; an agent does not. It does not grant revocation |
| `active` | Must be a real boolean. `"false"` as a string is refused, because `bool("false")` is `True` |

## Getting evidence out, and verifying it

```powershell
# as the client that holds the token, authenticated like any other request
curl.exe -X POST http://localhost:8000/evidence -d "token=<access token>" `
     -d "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer" `
     -d "client_assertion=<signed assertion>" -o bundle.json

.\.venv\Scripts\python.exe -m verifier.verify_chain bundle.json --registry clients.json --issuer https://sts.example.com
```

`POST /evidence` returns the bundle for the chain behind a token: the token
records, the signed assertion for each hop, and the public keys involved. It
contains **no access tokens**. The rule for who may ask is the introspection
rule — the client the token was issued to, or one flagged `may_introspect` —
and everyone else gets the same answer as for a token that does not exist.
[ADR 0008](adr/0008-evidence-export.md) has the reasoning.

Records live in process memory. They are kept after a token expires and are only
discarded when a store is full, but a restart loses them, so **export a bundle
while the server that issued the chain is still running**.

The verifier needs a **trust anchor**, and it must come from somewhere other
than the server being audited:

- `--registry clients.json` — the deployment's client registry, from wherever it
  is kept under change control; or
- `--keys trusted_keys.json` — `{client_id: {"keys": [jwk, ...]}}`, for keys
  obtained from each client directly or from a transparency log.

The bundle carries its own copy of the keys, and the verifier **never uses
them**; it compares them against the trusted set and warns on any difference. An
earlier version read the keys from the bundle, which made the whole exercise
circular: see [review 0005](reviews/0005-phase-4.md).

`--as-of` pins the audit to a time the auditor knows independently. Without it,
each assertion is checked against the issuance time recorded in the bundle, which
only establishes internal consistency.

Exit status: `0` verified, `1` did not verify, `2` the input could not be read.

A PASS covers what the delegators signed. It does not cover each token's
audience or timestamps, revocation, or the first token's scope: those are the
server's records, and the verifier says so with every PASS.

## With Docker

```bash
docker compose up --build
```

Builds one image and runs three containers from it: one generates throwaway
client keys, one is the server (started from the public halves only, read-only
filesystem, no capabilities), one plays the three clients and then verifies the
result offline. Watch the `demo` container's output for `PASS` and then `FAIL`;
it exits 0 when both happened as they should. The server stays up on
`http://127.0.0.1:8000` until you stop it.

## Failure modes worth knowing

| Symptom | Cause |
|---|---|
| Every request is `invalid_client` | Empty registry, or `kid` not in the client's registered keys |
| `/token` returns `invalid_target` | `STS_RESOURCE_AUDIENCES` unset, or more than one configured and no `resource` sent |
| Exchange returns `invalid_request` with no detail | By design: unknown token, not-permitted caller, bad hop proof and inactive actor are deliberately indistinguishable. The real cause is in the audit log as a `reason_code` |
| `503 temporarily_unavailable` | A per-client quota is full. Client-induced, not a server fault |
| Tokens stop verifying after a restart | Keys are regenerated. Expected |
| A revoked token still passes signature checks | Expected, and inherent to self-contained tokens. Anything needing prompt revocation must introspect |

## Development

```powershell
.\check.ps1                                   # format, lint, unit, negative, interop, full
.\.venv\Scripts\python.exe tools\mutate.py    # mutation tests, on a copy of the tree
.\.venv\Scripts\python.exe -m demo.run_demo   # the chain, in one process
.\.venv\Scripts\python.exe -m demo.live       # the chain, over real HTTP
```

Warnings are errors in the test suite. Known third-party deprecations are listed
individually in `pyproject.toml`, so a *new* warning in a security-sensitive
dependency fails the build instead of scrolling past.
