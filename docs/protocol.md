# The protocol, in one place

Everything a client or an auditor has to produce or read, without opening the
source. The standard parts are cited; the parts marked **(own)** are this
project's and are not a standard.

All requests are `application/x-www-form-urlencoded` POSTs of at most 64 KiB;
anything else is refused before it is parsed. A parameter may appear once
(RFC 6749 §3.2). Every POST endpoint authenticates its caller the
same way.

## 1. Authenticating: the client assertion

RFC 7523 `private_key_jwt`, with the audience rule of RFC 10070.

```
client_assertion_type = urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion      = <JWT signed with the client's registered key>
```

| Header | |
|---|---|
| `alg` | `ES256` or `RS256` |
| `kid` | Required. Selects exactly one of the client's registered keys |
| `typ` | `client-authentication+jwt` (what RFC 10070 recommends), `JWT`, or absent |

| Claim | |
|---|---|
| `iss`, `sub` | Both the client id |
| `aud` | The server's issuer identifier, **alone**. Not the token endpoint URL ([ADR 0009](adr/0009-assertion-audience.md)) |
| `exp` | Required. At most 300 seconds after `iat` |
| `iat` | Optional; if present, not in the future beyond the clock tolerance |
| `jti` | Required, at most 128 characters, single use |

Failures all return `400 invalid_client` with the same body ([ADR 0003](adr/0003-invalid-client-status-code.md)).

## 2. Getting a token for yourself

```
POST /token
grant_type = client_credentials
resource   = <one of the server's configured resource identifiers>   (RFC 8707)
scope      = <optional, space-separated; must be within the client's allowed_scopes>
```

`resource` may be omitted only when the server serves exactly one. The answer is
RFC 6749 §5.1: `access_token`, `token_type: Bearer`, `expires_in`, `scope`.

The token is an RFC 9068 JWT (`typ: at+jwt`) with `iss`, `sub` and `client_id`
(both the client id), `aud`, `exp`, `iat`, `jti`, `scope`.

## 3. Delegating: the hop assertion **(own)**

To let another client act on a token, the party currently holding the authority
signs a short statement and hands it over with the token.

| Header | |
|---|---|
| `alg`, `kid` | As for a client assertion, with the **delegator's** key |
| `typ` | `dlg+jwt` — so it can never be taken for an access token or a client assertion |

| Claim | |
|---|---|
| `iss` | The delegator's client id |
| `sub` | The subject of the token being delegated (unchanged down the chain) |
| `aud` | The server's issuer identifier, alone |
| `iat`, `exp` | Both required. At most 300 seconds apart |
| `nbf` | Optional. If present, the assertion is not accepted before it |
| `jti` | Required, single use: one assertion authorises one exchange |
| `dlg.to` | The client id being delegated to |
| `dlg.scope` | Space-separated ceiling on what the new token may carry |
| `dlg.max_depth` | How many hops deep the chain may ever go, counted from the first. The smallest value in a chain wins |
| `dlg.parent_hash` | The `chain_hash` of the token being delegated. Omitted on the first hop. Binds the assertion to one position in one chain |

**Who must sign** is decided by the chain, never by the request: for the first
hop, the client the token was issued to; after that, the most recent actor.

## 4. Exchanging

RFC 8693, with one extra parameter.

```
POST /token
grant_type           = urn:ietf:params:oauth:grant-type:token-exchange
subject_token        = <the token being acted on>
subject_token_type   = urn:ietf:params:oauth:token-type:access_token
resource             = <where the new token is for>     (or `audience`, same namespace)
delegation_assertion = <the dlg+jwt from §3>            (own)
scope                = <optional; must be within every ceiling>
```

The caller must either hold the subject token or serve its audience
([ADR 0006](adr/0006-who-may-exchange.md)). `actor_token` is accepted only if it
is the caller's own live token, and changes nothing. `requested_token_type`, if
sent, must be the access-token type.

The new token's scope is the smallest of: the subject token's scope, the
caller's `allowed_scopes`, and `dlg.scope`. If nothing is left, the exchange is
refused: there is no such thing as a delegated token with no scope.

The answer adds `issued_token_type`. The new token carries, in addition to §2:

| Claim | |
|---|---|
| `act` | RFC 8693 §4.1: `{"sub": "<actor>", "act": {…earlier actors…}}`, newest outermost |
| `chain_hash` **(own)** | `b64url(SHA-256(parent_chain_hash + "|" + b64url(SHA-256(assertion))))`, with an empty string for the parent on the first hop, and the assertion hashed exactly as it was presented |

Refusals that would tell a caller something about a token it has no right to —
unknown, expired, revoked, not yours, wrong proof — all return the same
`400 invalid_request`. The specific reason is in the server's audit log.

## 5. Introspection, revocation

`POST /introspect` (RFC 7662) and `POST /revoke` (RFC 7009), each with `token`.
A token is visible to the client it was issued to, and to clients the registry
flags `may_introspect`; only the holder can revoke. Revoking a token withdraws
every token derived from it. A call about someone else's token is answered as if
the token did not exist: `{"active": false}`, or `200` with nothing changed.
That last one departs from RFC 7009 §2.1, which says such a request "is refused
and the client is informed"; saying so would confirm the token exists.

## 6. Evidence **(own)**

```
POST /evidence
token = <an access token you hold, or any token if you may_introspect>
```

Returns the bundle for the chain behind that token:

```json
{
  "version": 1,
  "issuer": "https://sts.example.com",
  "subject_jti": "<jti of the token asked about>",
  "hops": [
    {
      "jti": "…", "parent_jti": "…",
      "client_id": "backend", "subject": "agent",
      "audience": "…", "scope": ["read"],
      "act": {"sub": "backend", "act": {"sub": "frontend"}},
      "chain_hash": "…",
      "assertion": "<the dlg+jwt that authorised this hop>",
      "issued_at": "…", "expires_at": "…", "revoked_at": null
    }
  ],
  "client_keys": {"backend": {"keys": [ … ]}}
}
```

`hops` is newest first and ends with the root token, which has no `assertion`,
`chain_hash`, `parent_jti` or `act`, and whose `subject` is its own `client_id`. There are **no access tokens** in a bundle.
`client_keys` is a convenience copy and is never used to verify anything.

## 7. Verifying

```
python -m verifier.verify_chain bundle.json --registry clients.json --issuer https://sts.example.com
```

A bundle with only a root record describes a token that was never delegated;
nothing in it is signed, and the verifier says so instead of passing it.

For each hop, oldest first, the verifier requires that: the assertion is a
`dlg+jwt`; it is signed, under a key **you** supplied, by the party the chain
says had to authorise the hop; its audience is exactly the issuer you named; its
subject is the chain's subject; it names the client the record says received the
token; its `parent_hash` is the previous link; it was valid when the record says
the token was issued; the chain is no deeper than every `max_depth` allows; the
`chain_hash` recomputes; the recorded scope is within the grant and no wider
than the previous hop; and the `act` chain matches the hops walked.

What that proves, and the considerable list of what it does not, is in
[threat-model.md](threat-model.md) and is printed with every PASS.

## Discovery

`GET /.well-known/oauth-authorization-server` (RFC 8414) lists the endpoints and
algorithms and the scopes registered clients can hold. Several members are this
project's own and not RFC 8414's: `evidence_endpoint` with its two
`…_auth_…_supported` companions, `subject_token_types_supported`,
`delegation_assertion_required`, `delegation_assertion_typ` and
`delegation_assertion_signing_alg_values_supported`. `GET /jwks.json` has the
server's public keys.

`demo/parties.py` is a complete client in under a hundred lines.
