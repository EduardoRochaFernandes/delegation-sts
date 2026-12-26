# Running and configuring it

What the server needs to start, what it refuses to do without, and how it fails.

## Starting it

Install first: `python -m venv .venv`, then
`.\.venv\Scripts\python.exe -m pip install -e ".[dev]"`. On Linux and macOS the
interpreter is `.venv/bin/python` and the gate is `./check.sh`.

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

For a registry with keys you actually hold, and the full sequence of commands,
see "Using the pieces by hand" in the [README](../README.md):

```powershell
.\.venv\Scripts\python.exe -m demo.live prepare --registry-dir demo-data --keys-dir demo-data
$env:STS_ISSUER = "http://127.0.0.1:8000"
$env:STS_CLIENT_REGISTRY_PATH = "demo-data\clients.json"
$env:STS_RESOURCE_AUDIENCES = '["https://api.local/inventory","https://api.local/orders","https://api.local/billing"]'
.\.venv\Scripts\python.exe -m uvicorn sts.app:app --port 8000
```

`STS_ISSUER` must be the address clients use, exactly: it is the `iss` of every
token and the only `aud` a client assertion may carry.

## The audit log

Wire errors are deliberately uninformative: an unknown token, a caller with no
right to it, a bad hop proof and a revoked ancestor all look the same to the
client. The reason is written to the `sts.audit` logger, on stderr:

```text
INFO sts.audit token_exchanged actor=frontend subject=agent jti=… from_jti=… depth=1 aud=… scope=… bound=…
INFO sts.audit request_refused error=invalid_request reason=delegation_missing client='frontend' authenticated=yes path='/token'
```

There is a line for each token issued, exchanged, introspected or revoked, for
each bundle exported, for each hop discarded to make room, and for each refusal
by one of those endpoints, with its `reason`. A path or method that does not exist is logged as
`request_unroutable`. Reading the metadata, the keys or `/healthz` is not logged.

`client` is the authenticated caller when there is one; otherwise it is the
identity the request claimed, which proves nothing, and `authenticated=no` says
so. `STS_LOG_LEVEL` sets the level. If you embed the app instead of running
`sts.app:app` (which is built on first use, not on import), call `sts.app.configure_logging()` or attach your own handler to
the `sts` logger; without either, these lines go nowhere.

This is ordinary logging: not signed, not hash-linked, not shipped anywhere.
One event is one line: anything in a line that is not printable, a line break
above all, is written as an escape, and a request's path is quoted and cut at
200 characters. A caller cannot make the log say something on a line of its own.

## Single process, and why

**Run one worker.** When `WEB_CONCURRENCY`, `UVICORN_WORKERS` or
`GUNICORN_WORKERS` asks for more than one, the server **refuses to serve**:
every request, `/healthz` included, is answered `503 temporarily_unavailable`,
no key is generated, and the reason is logged at `CRITICAL` once per worker. It
does not exit, because under a process supervisor exiting is not refusing:
`uvicorn` restarts a worker that dies at start-up, for ever. Any value but `1`, `0` included, is read as asking for more. It cannot detect `uvicorn --workers 2`, which starts and then misbehaves.

Signing keys, the replay cache and the token store, which holds the evidence, are
all in process memory. Two workers would each hold a different active signing key, so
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
shared `.env` are ignored rather than fatal. A name that begins with `STS_` and
is not a setting is a different matter: it is logged as a warning at
start-up, with the setting it was probably meant to be, because
`STS_REQUIRE_DPOPS=true` looks to whoever wrote it like a server that requires
DPoP. Which of the `require_…` settings are on is logged too.

A setting that cannot be used stops the server, with exit status 1 and one line
that names it.

| Setting | Default | Notes |
|---|---|---|
| `issuer` | `http://localhost:8000` | Must be https, or http on localhost/127.0.0.1/::1. No path, query, fragment, userinfo or space, and a possible host and port — a prefix check once let `http://localhost.evil.com` through |
| `signing_alg` | `ES256` | Or `RS256`. No `none`, no `HS*` |
| `access_token_ttl_seconds` | 300 | |
| `clock_skew_seconds` | 60 | |
| `key_retirement_grace_seconds` | 3600 | Must be ≥ `access_token_ttl + clock_skew`, or rotation strands unexpired tokens |
| `key_staging_seconds` | 600 | How long a new key is published before it signs. Must be ≥ `jwks_cache_max_age_seconds`, or a cached verifier will not know a new `kid` |
| `key_rotation_interval_seconds` | 0 | 0 means the key is never rotated while the process runs (a restart replaces it anyway). When set, a successor is published this long after the active key started signing and takes over `key_staging_seconds` later. Must be longer than `key_staging_seconds`, and at least half of `access_token_ttl + clock_skew`, so a key cannot leave the four-key JWKS while tokens it signed are still valid. Rotation is driven by incoming requests, not a timer |
| `jwks_cache_max_age_seconds` | 300 | `Cache-Control` on `/jwks.json` |
| `metadata_cache_max_age_seconds` | 3600 | `Cache-Control` on the metadata document |
| `service_documentation` | the repository URL | Advertised in the metadata |
| `log_level` | `INFO` | Level of the `sts` logger, including the audit trail |
| `client_registry_path` | *(none)* | The registry file |
| `resource_audiences` | *(empty)* | A JSON list. Cannot contain the issuer or this server's own endpoints (compared without regard to case, a default port or a final slash), a value with a fragment or a space in it, or a URL with no possible host or port. URLs are what RFC 8707 has in mind; a plain name such as `inventory` is accepted, because RFC 8693's `audience` allows one and both parameters name the same list |
| `require_delegation_assertions` | **true** | Turning it off returns the server to RFC 8693's unproven chain. A weakening, not a neutral option |
| `require_token_bound_delegation` | false | When true, every hop assertion must name the token it delegates (`dlg.token_jti`). A delegator may always send it, and then it is enforced. Off by default because it breaks clients that do not |
| `require_audience_entitlements` | false | When true, a client with no `may_request_audiences` or `may_target_audiences` list may have no resource, where by default it may have any. Turns the registry into an allow-list |
| `require_dpop` | false | When true, every token request must carry a DPoP proof, so no bearer token is ever issued. A single client can be held to the same with `dpop_bound_access_tokens` in the registry |
| `dpop_proof_max_age_seconds` | 60 | How long after its `iat` a proof is accepted, with `clock_skew_seconds` added on both sides: three minutes in all at the defaults. Between 1 and 300. Each proof costs the client one entry of its `replay_cache_max_entries_per_client` for that long, as each of its assertions does |
| `require_client_governance` | false | When true, the server refuses a registry in which any client lacks an `owner`, a `purpose` or an `approved_by` |
| `replay_cache_max_entries(_per_client)` | 50000 / 2000 | Per-client quota exists so one client cannot lock out the rest. Every client assertion, DPoP proof and hop assertion a client presents is an entry in its one allowance until it could no longer be accepted: its remaining lifetime plus the clock tolerance. An ordinary client reaches 503 at roughly 2000 ÷ (assertion lifetime + 60) requests a second: about 16 with 60-second assertions, under 6 with 300-second ones, and half that if it sends a DPoP proof each time. It is not a rate limit, since an assertion used at the very end of its life costs almost nothing. A resource server that introspects on every call should use short assertions or a larger quota |
| `token_store_max(_per_client)` | 50000 / 2000 | Same reason, and it bounds what one client can be issued: 2000 unexpired tokens. Expired records are kept as evidence until space is needed, and then the longest-expired of the tokens nobody delegated goes first, never one that a recorded token was derived from. A client at its own quota displaces only tokens it asked for itself. It may hold as many hops signed by other clients again, and those give way only to newer ones; when the whole store is full, anybody's can go ([ADR 0015](adr/0015-evidence-is-part-of-the-token.md)) |

Several of these are validated against each other at startup and will refuse to
load rather than run in an unsafe combination.

## The client registry

JSON, **public keys only** — the server refuses to start if any entry carries
private key material. See [clients.example.json](../clients.example.json).

| Field | Meaning |
|---|---|
| `jwks` | The client's public keys, as JWKs, each with a `kid`. EC P-256 with coordinates of exactly 32 bytes, or RSA of 2048 to 4096 bits; base64url without padding; `use` absent or `sig`, and `key_ops`, if there, with `verify` in it. Anything else is refused. A key may belong to one client only, and may not carry `iat`, `nbf`, `exp` or `revoked`: the server does not enforce a validity period. Required |
| `name`, `kind` | A label, and one of `agent`, `service`, `human-proxy`. Informational |
| `allowed_scopes` | Ceiling on what this client may ever hold |
| `max_delegation_depth` | The deepest position in a chain at which this client may **receive** authority: 1 lets it take a first hop, 0 means it can never be delegated to. It does not limit what the client may delegate onward — the client that starts a chain needs only 0 |
| `serves_audiences` | Resources this client **is**, so it may act on tokens addressed to them |
| `may_request_audiences` | Resources it may ask a token for in its own name, including by exchanging a token it holds itself. Absent, or `null`, means any configured one; a list that is written is the list, and an empty list means none |
| `may_target_audiences` | Resources it may aim an *exchanged* token at. Absent, or `null`, means any configured one; an empty list means none. **Changed:** an empty list used to mean any |
| `may_introspect_audiences` | Lets it introspect, and export evidence for, tokens **addressed to these resources**, whoever holds them. What a resource server needs. It does not grant revocation |
| `may_introspect` | The global form of the same right: every client's tokens, for every resource. Prefer the list above; `sts.review` reports every client that has this |
| `dpop_bound_access_tokens` | This client always uses DPoP (RFC 9449 §5.2): a token request from it without a proof is refused, so it can never be issued a bearer token |
| `owner`, `purpose`, `approved_by` | Who answers for this identity, why it exists and who agreed to it. One line of text each. Optional unless `require_client_governance` is set; `owner` and `approved_by` may never be the same party |
| `valid_until` | An ISO 8601 date or date and time, UTC unless it says otherwise. A bare date is the last day the client works, to the end of that day. After it the client cannot authenticate, its assertions are no longer accepted, and no chain that acts for it or through a token it holds can be extended — as if it were inactive. Checked on every request. It does not revoke tokens already issued, and a client that has expired cannot revoke its own |
| `active` | Must be a real boolean. `"false"` as a string is refused, because `bool("false")` is `True` |

Any other field is refused, so a misspelt one cannot be silently ignored, and a client id may not begin with `dlg:` or `dpop:`. A member written twice in one object is refused, where a JSON parser would quietly keep the second. Names are one line of printable text and a resource has no whitespace in it, so that nothing in the file can be mistaken for something else when it is printed.

A list that names a resource the server does not serve is not an error, but it
refuses everything for that client and looks on the wire like any other
refusal. The server logs a warning for each at start-up.

**Upgrading a registry written for an earlier version:** `"may_target_audiences": []`
used to mean "any resource" and now means "none". Remove the member to keep the
old behaviour.

### Reviewing the registry

```powershell
.\.venv\Scripts\python.exe -m sts.review clients.json
.\.venv\Scripts\python.exe -m sts.review clients.json --expiring-within 60 --fail-on-findings
```

Prints the registry as an access review: for each client, who owns it and
everything it may do, and under it what a reviewer should be told. No owner,
purpose or approver; no end date, or one that has passed or is near; a client
switched off and still registered; more than one key; global introspection; an
audience list nobody wrote; introspection of a resource it does not serve.

It uses the server's own loader, so a registry it cannot read is one the server
would not start from, and it contacts nothing. (A server run with
`require_client_governance` refuses a little more: a client with no owner,
purpose or approver, which here is a finding.) `--json` is for a script;
`--fail-on-findings` exits 1 when there is anything to report, which makes it a
check for the pipeline that changes the file. What it produces is the list a
reviewer reads, not evidence that anyone read it:
[governance.md](governance.md) says where that line is.

## Getting evidence out, and verifying it

`POST /evidence` with a token returns the bundle for the chain behind it: the
token records, the signed assertion for each hop, and the public keys involved.
It contains **no access tokens**. The caller authenticates like any other
request, and must be the client the token was issued to, one whose
`may_introspect_audiences` names the resource the token is addressed to, or one
flagged `may_introspect`; everyone else gets the same answer as for a token that
does not exist. A bundle is the whole chain behind the token, so a reader
entitled to the last token sees the records of the earlier ones too, including
ones addressed elsewhere. [ADR 0008](adr/0008-evidence-export.md) has the reasoning, and
`demo.live` shows the call being made.

Records live in process memory. They are kept after a token expires, until
space is needed, but a restart loses them, so **export a bundle while the
server that issued the chain is still running**.

When a hop is discarded to make room, the audit log says so:

```text
INFO sts.audit evidence_discarded jti=… chain_hash=… delegator=agent client_id=frontend reason=newer_hops for_client=frontend
```

`client_id` held the hop, and `for_client` is whose request needed the room.
`reason` is `newer_hops` (its holder was handed more than it may keep), `store_full`, or
`client_quota` (a hop the client had signed to itself). Together with the
`chain_linked` line from when the hop was made, it shows that there was a hop and
that its evidence is gone; it does not replace the evidence. If these lines
appear before bundles have been exported, export sooner or raise the limits. A
restart loses everything and logs none of them.

Two more things are worth keeping, because the verifier can check a bundle
against what the service itself signed and neither can be recovered afterwards:

- **The newest access token of the chain.** The server does not keep tokens.
  The client that received it has it, and so does the resource server it was
  presented to. It is a credential until it expires (300 seconds by default), so
  store it accordingly, or store it only once it has. Save it as plain text, one
  token in the file. UTF-8 with or without a byte-order mark is read; Windows
  PowerShell's `>` writes UTF-16, which is not — use `Set-Content`. The verifier
  says so if it is given one.
- **The service's published keys.** `GET /jwks.json`, saved whenever it changes.
  A signing key lives as long as the process and leaves the document after a
  rotation; a token cannot be checked later against a key nobody kept. Fetch it
  yourself, over a connection you trust: a key set that arrives with the bundle
  proves nothing.

```powershell
Invoke-RestMethod http://127.0.0.1:8000/jwks.json | ConvertTo-Json -Depth 5 | Set-Content server-jwks.json
```

```powershell
.\.venv\Scripts\python.exe -m verifier.verify_chain bundle.json --registry clients.json --issuer http://127.0.0.1:8000
.\.venv\Scripts\python.exe -m verifier.verify_chain bundle.json --registry clients.json --issuer http://127.0.0.1:8000 --token newest-token.jwt --server-keys server-jwks.json
```

| Option | |
|---|---|
| `--registry FILE` | The trust anchor: the deployment's client registry, taken from wherever it is kept under change control, **not** from the server being audited. A client it marks inactive is not trusted as a signer, nobody inactive or unregistered may hold the newest token, no record may give a client a scope it does not allow, no client may stand deeper in a chain than its `max_delegation_depth` (0 when absent, as for the server), and no hop may involve a client whose `valid_until` had passed when the hop's token was issued |
| `--keys FILE` | The alternative anchor: `{client_id: {"keys": [jwk, …]}}`, for keys obtained from each client directly. A key may carry `nbf` and `exp`; see "When a client rotates its key" below |
| `--token FILE` | An access token from the chain, as its holder received it. Give the newest to learn whether the service issued a token for this chain; repeat the option for earlier ones. Needs `--server-keys` |
| `--server-keys FILE` | The service's JWK Set, as **you** saved it from `/jwks.json`. Needs `--token`. A set that contains one of the clients' keys is refused |
| `--require-bound` | Fail unless the newest record is matched by a token the service signed. Without it, a run given only earlier tokens still exits 0, and says so in words |
| `--issuer URL` | **Required.** The deployment being audited. A bundle names its own issuer, so one from somewhere else is consistent with itself |
| `--as-of TIME` | A moment at which you independently know the newest token was in use. Nothing in the chain may be dated later, and the moment must fall within that token's recorded life |
| `--skew SECONDS` | Clock tolerance, 60 by default. Use the server's `clock_skew_seconds` |
| `--include-inactive` | With `--registry`: accept clients it marks inactive too, as signers and as the last holder, to audit a chain from before one was disabled |
| `--json` | Machine-readable output |

The bundle carries its own copy of the keys, and the verifier **never uses
them**; it compares them against the trusted set and warns on any difference. An
earlier version read the keys from the bundle, which made the whole exercise
circular: see [review 0005](reviews/0005-phase-4.md).

Exit status: `0` verified, `1` did not verify, `2` the input could not be read.
A check that raises is reported as a failure, never as a pass.

**From the bundle alone, a PASS says the delegators authorised a chain of this
shape. It does not say the server issued these tokens.** Token identifiers,
audiences, timestamps, revocation, the first token's scope and each later
token's exact scope are the server's records, and the verifier lists them with
every PASS.

**With `--token` and `--server-keys`, a PASS also says the service issued a
token for this exact chain**, and the record that token matches is fixed in
every claim the service signs. Revocation is still nobody's signature: a revoked
record is flagged in the output but does not turn a PASS into a FAIL.

### When a client rotates its key

On the server, rotation is two registry changes: add the new key to the client's
`jwks`, and later remove the old one. A key in the registry authenticates until
it is removed; the registry does not accept dates on keys.

For auditing, the question is which key counted when. There are two ways to
answer it:

- With `--registry`, verify against the revision of the registry that was in
  force when the chain was made. The file is under change control, so that
  revision exists.
- With `--keys`, keep both keys in the client's entry and date them, so that the
  old key verifies old chains and nothing newer:

```json
{"frontend": {"keys": [
  {"kty": "EC", "crv": "P-256", "kid": "old", "x": "…", "y": "…", "exp": 1798761600},
  {"kty": "EC", "crv": "P-256", "kid": "new", "x": "…", "y": "…", "nbf": 1798761600}
]}}
```

`nbf` and `exp` are seconds since the epoch, compared with the time the hop's
token was issued, within `--skew`. A date that is not a usable number fails the
hop, as does a period that ends before it begins. If the client kept the same
`kid` for both keys, the entry valid at that moment is the one used.
The time compared is the record's, which is the server's word unless that
record's token is supplied too ([ADR 0011](adr/0011-key-validity-periods.md)).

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
| Exchange returns `invalid_request` with no detail | By design: unknown token, not-permitted caller, bad hop proof and inactive actor are deliberately indistinguishable. The real cause is in the audit log as `reason=` |
| `503 temporarily_unavailable` | A quota or a store is full: the client's own replay or token quota, or the whole token store holding nothing that has expired. Retry after the interval given, with a new client assertion and DPoP proof |
| `delegation_member_unknown` in the audit log | The delegator put a member in `dlg` that this server does not know, such as `resources` for `resource`. It is refused because the limit would not be enforced |
| `delegation_crit_unsupported`, `assertion_crit_unsupported` or `dpop_crit_unsupported` | The JWT's header has a `crit`. This server implements no extensions |
| A hop proof is refused as replayed | An assertion authorises one exchange. A request that is refused, or accepted and then answered 503 because a store or quota was full, does not spend it; an exchange that issued a token does |
| `400 invalid_request` before anything else is looked at | The body is not `application/x-www-form-urlencoded`, or is larger than 64 KiB, or repeats a parameter, or has more than 100, or the request sends `Content-Type` or `Content-Length` twice |
| `401` with a `WWW-Authenticate` header | The client sent an `Authorization` header. This server authenticates a client only by `client_assertion` in the body |
| `invalid_client` from a client that worked against another server | Its assertion's `aud` is the token endpoint URL. It must be the issuer identifier, alone — [ADR 0009](adr/0009-assertion-audience.md) |
| Tokens stop verifying after a restart | Keys are regenerated. Expected |
| Every request, health check included, is `503`, and the log says `STS is NOT serving` | An environment variable asks for more than one worker. Run one |
| A revoked token still passes signature checks | Expected, and inherent to self-contained tokens. Anything needing prompt revocation must introspect |
| A client that worked yesterday is `invalid_client` today, and the audit log says `client_unknown_or_inactive` | Its `valid_until` has passed. `python -m sts.review` shows it as expired |
| `invalid_target` for a resource that exists | The client's `may_request_audiences` or `may_target_audiences` does not list it, or the deployment requires those lists and the client has none. The answer is deliberately the same as for an unknown resource; the audit log tells them apart, as `reason=target_not_entitled` and `reason=target_unknown` |
| An exchange is refused and the audit log says `subject_party_inactive` | The client the chain acts for, or the one holding the token, has been switched off or has passed its `valid_until` |
| A hop proof is refused and the audit log says `delegation_token_mismatch` or `delegation_resource_not_granted` | The delegator named a token, or a destination, and the exchange used another |
| `invalid_dpop_proof` | The `DPoP` header is not acceptable, or is missing where the client or the deployment requires one, or the token being exchanged is bound and the request is not. The audit log's `reason` says which: `dpop_htu_mismatch` (the proof names another URL — it must be the token endpoint as the metadata gives it), `dpop_too_old`, `dpop_replayed`, `dpop_proof_required`, `dpop_required_by_chain` |
| A token works at this server and is refused by a resource server | It is bound to a key and was sent as `Authorization: Bearer`, or without a proof. See `demo/resource_server.py` |
| The registry is refused with "does not enforce a key's validity period" | A JWK in it carries `iat`, `nbf`, `exp` or `revoked`. Those belong in the auditor's `--keys` file |
| The verifier says a token "is signed with key …, which is not among the token service's keys" | The key set was saved after that key left `/jwks.json`, or before a restart replaced it, or it is another deployment's |
| The verifier says a token "is signed with a key that is also" a client's | The file given as `--server-keys` holds a client's key. Fetch `/jwks.json` again, yourself |
| The verifier says a record "does not match the token the service signed" | The bundle was altered after export, or the token belongs to a different record than the one it was filed with. The message names the claims that differ |

## Development

```powershell
.\check.ps1                                   # format, lint, types, unit, negative, interop, full
.\.venv\Scripts\python.exe tools\mutate.py    # mutation tests, on a copy of the tree
.\.venv\Scripts\python.exe -m demo.run_demo   # the chain, in one process
.\.venv\Scripts\python.exe -m demo.live       # the chain, over real HTTP
```

Warnings are errors in the test suite. Known third-party deprecations are listed
individually in `pyproject.toml`, so a *new* warning in a security-sensitive
dependency fails the build instead of scrolling past.
