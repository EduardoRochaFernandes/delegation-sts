# Specification notes

What the relevant specifications actually say, and where this implementation
agrees, diverges, or goes beyond them. Written so that a design decision can be
traced back to the text that motivated it.

**Status of these notes.** Sections marked ✅ were written from the
specification text. Sections marked ◻ summarise the parts of a specification this
implementation relies on, but the full document has not been read end to end;
treat those as working notes, not as authority. Nothing here should be quoted as
"the RFC says" without checking the section cited.

---

## RFC 8693 — OAuth 2.0 Token Exchange ✅

The document this project exists because of.

### §1.1 — delegation vs impersonation

The specification defines two outcomes:

- **Impersonation**: the issued token is indistinguishable from one the subject
  obtained itself. The acting party leaves no trace.
- **Delegation**: `sub` stays the subject and the acting party appears in `act`.

Both are permitted; the choice is the deployment's. This implementation refuses
impersonation outright — see [ADR 0005](adr/0005-delegation-only.md).

### §4.1 — the `act` claim, and exactly what it does not establish

`act` is a JSON object whose `sub` names the current actor, nesting the previous
actor beneath it, most recent outermost:

```json
"act": { "sub": "backend", "act": { "sub": "frontend" } }
```

**What a resource server can conclude from this:** that the authorization server
asserts this sequence of actors. Nothing more.

**What it cannot conclude:** that `frontend` ever agreed to `backend` acting. The
earlier entries are informational. There is no signature from `frontend` in the
token, so the chain is exactly as trustworthy as the authorization server that
emitted it — and no more. An auditor reading the token afterwards is in the same
position.

That single paragraph is the whole motivation for Phase 4. The same question —
what an auditor can establish afterwards — is raised in a comment on Keycloak
issue [#50690](https://github.com/keycloak/keycloak/issues/50690), a request for
delegation examples, and had no reply when this was written.

### §2.1, §2.2 — request and response

Required in the request: `grant_type`, `subject_token`, `subject_token_type`.
Optional: `resource`, `audience`, `scope`, `requested_token_type`, `actor_token`,
`actor_token_type` — with `actor_token_type` required whenever `actor_token` is
present and forbidden otherwise, both of which this implementation enforces.
`resource` is a URI and `audience` a logical name, and the RFC allows both at
once; this server has a single namespace of targets and accepts either
parameter as naming one of them.

`issued_token_type` is **required** in the response. This matters: it is why the
generic `urn:...:token-type:jwt` was removed from the issuable set rather than
accepted-and-answered-as-`access_token`. Answering with something other than what
was asked is a small lie in precisely the field that exists to prevent it.

### What the specification leaves open, and this project decides

| Open question | Decision | Record |
|---|---|---|
| Who may exchange a given subject token | Owner, or a client that serves the token's audience | [ADR 0006](adr/0006-who-may-exchange.md) |
| Whether hops may be re-delegated, and how deep | Yes, bounded; smallest `max_depth` in the chain wins | ADR 0006, ADR 0007 |
| Whether anything proves a hop was authorised | Signed assertion from the delegator | [ADR 0007](adr/0007-hop-proofs.md) |

---

## RFC 9068 — JWT profile for access tokens ◻

Used for: the `at+jwt` header type and the required claim set (`iss`, `exp`,
`aud`, `sub`, `client_id`, `iat`, `jti`). §2.2 is why `sub` is the client id
for `client_credentials` — with no resource owner, the client is the subject.

The explicit `typ` is the reason a client assertion cannot be presented as an
access token, or the reverse. Phase 4 relies on the same trick a third time with
`dlg+jwt`: three artefact types that can never be substituted for one another.

---

## RFC 7523 — JWT client authentication ◻

Used for: `private_key_jwt`. Two points the specification leaves to the
implementer, both of which this project had to decide:

- **Replay.** §3 item 7 makes `jti` optional and says the server **MAY** keep
  used values to prevent replay; §6 says outright that replay protection is not
  mandated. This server requires a `jti` and refuses a reused one, which is
  stricter than the RFC asks. Here: an in-memory cache with a per-client
  quota, retained until `exp + skew` rather than `exp` — see
  [review 0002](reviews/0002-phase-1b.md), where retaining only to `exp` left a
  window in which an expired-but-still-accepted assertion replayed indefinitely.
- **Audience.** §3 item 3 requires "a value that identifies the authorization
  server" and says the token endpoint URL MAY be used; OpenID Connect Core §9
  says it SHOULD be the token endpoint URL. **RFC 10070 (November 2026) replaced
  this for client authentication:** the issuer identifier MUST be the sole
  value, and the token endpoint URL MUST NOT be used. This server follows RFC
  10070 — see [ADR 0009](adr/0009-assertion-audience.md), which supersedes an
  earlier decision that accepted both and misquoted OIDC Core. RFC 10070 §4 also
  recommends the header `typ: client-authentication+jwt` and advises against
  rejecting untyped assertions; the server accepts both.

§3 item 4 notes that a server may reject an assertion whose `exp` is
unreasonably far in the future (item 6 says the same of an `iat` far in the
past). This one does, at 300 seconds, which is stricter than most and will
break a conforming client that mints hour-long assertions.

---

## RFC 8414 — Authorization Server Metadata ◻

`authorization_endpoint` is required *unless no supported grant type uses it*,
which is the case here. `response_types_supported` is required with no such
carve-out, which is a genuine tension for a server with no front channel — see
[ADR 0001](adr/0001-no-authorization-endpoint.md).

The trap worth remembering: omitting `grant_types_supported` does **not** mean
"none". §2 defaults it to `["authorization_code", "implicit"]`, so staying silent
advertises two flows this server does not have. It is emitted explicitly, even
when empty.

---

## RFC 7517 / RFC 7638 — JWK and thumbprints ◻

The **server's** key ids are RFC 7638 thumbprints rather than assigned names, so
two parties can compute the same `kid` for the same key independently. Clients'
key ids are whatever the registry says; a thumbprint is a good choice and the
examples use one, but the server only needs them unique per client, and the
offline verifier simply looks up the `kid` an assertion names.

RFC 7638 §3.1's published RSA vector is pinned in
`tests/unit/test_keystore.py::test_rfc7638_helper_matches_the_published_vector`,
so the test helper that recomputes thumbprints is itself checked against the
specification rather than against the library under test.

---

## RFC 6749 / RFC 7662 / RFC 7009 ◻

- **6749 §5.2**: `invalid_client` returns **400**, not 401 — 401 is required only
  for `Authorization`-header authentication, and RFC 9110 §15.5.2 would then
  demand a `WWW-Authenticate` challenge naming a scheme that does not apply. See
  [ADR 0003](adr/0003-invalid-client-status-code.md).
- **6749 §3.3**: a server default for `scope` is permitted when the parameter is
  *omitted*. **§3.2** adds that a parameter sent without a value "MUST be treated
  as if [it] were omitted", so `scope=` over HTTP gets the default like no
  `scope` at all; the framework delivers it that way. The stricter check inside
  the server, which refuses an empty scope, guards callers of the function, not
  the wire. §3.2 also forbids repeating a parameter, which is refused.
- **7662 §2.2**: for an inactive token the server SHOULD NOT say anything beyond
  `active: false` (§4 explains why introspection is otherwise a way to fish for
  tokens). Expired, revoked, never-existed and belonging-to-someone-else all
  answer `{"active": false}`.
- **7009 §2.1**: a revocation request for a token issued to another client "is
  refused and the client is informed". This server does not inform: it answers
  200 and changes nothing, because any other answer confirms that the token
  exists. A deliberate deviation.
- **7009 §2.1**: `token_type_hint` is a hint. Refusing an unknown one broke
  conforming clients that always send `refresh_token`; unknown hints are now
  logged and ignored.

---

## RFC 8707 — Resource Indicators ◻

`resource` selects the token's audience from a configured allowlist. Multiple
`resource` parameters are **not** supported, so a client needing two services
requests two tokens. That is a reduction in function, not just a simplification —
[ADR 0004](adr/0004-token-audience.md).

---

## The agent-delegation drafts ✅

### `draft-cea-list-vaultys-oauth-agent-deleg-reqs-gaps-00`

Requirements **R0–R14** for a delegation model, scored against the existing RFCs.
**R12 (Delegation Provenance) has 5 of 7 sub-requirements classified as RFC
gaps**, and R12(a) describes almost exactly what Phase 4 builds: per-artefact
audit metadata plus the history of successive actors, "together with the
integrity, verification, and traversal procedures applicable to that history".

The full mapping is in [requirements.md](requirements.md).

### `draft-oauth-ai-agents-on-behalf-of-user-01`

**Solves a different problem.** It extends the *authorization code* flow so a
**user** can consent, through the front channel, to an agent acting for them,
introducing `requested_actor` at the authorization endpoint and `actor_token` at
the token endpoint. It does not define signed hop assertions or chain hashing.

This project is back-channel and machine-to-machine with no user present, so it
is **not aligned with that draft** and must not claim to be. The version read
is -01, which stated it expired on 9 November 2025; a -02 has since been posted
and has not been read.

---

## Reading still outstanding

- RFC 8693 §§2.3–5 in full (only §1.1, §2.1, §2.2 and §4.1 have been read closely)
- RFC 9068 and RFC 7523 end to end, and RFC 10070, of which only the audience
  rule has been read
- The macaroons paper and the biscuit specification — see
  [prior-art.md](prior-art.md), where two comparison claims depend on them
- ~~Keycloak's token exchange in practice~~ — done; see
  [keycloak-comparison.md](keycloak-comparison.md)
