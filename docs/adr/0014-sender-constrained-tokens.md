# ADR 0014 — Tokens can be bound to a key (DPoP)

**Status:** accepted · **Date:** 2026-12-24

## Context

Every token this server issued was a bearer token: whoever held a copy could
use it. That was the first item under "not done" from the start, the largest
gap against the requirements the project maps itself to
([requirements.md](../requirements.md), R9), and the first design weakness a
hands-on evaluation of the published project listed.

The rest of the project is about showing *who authorised what*. A stolen token
makes that beside the point: the chain behind it verifies perfectly, and the
party using it is nobody in the chain.

[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) (DPoP) is the standard
answer for clients that already hold keys, which every client here does. The
client signs a small JWT for each request with a key of its own choosing. The
token service writes that key's thumbprint into the token. A resource server
then asks for a fresh proof with every use, so a copy of the token is useless
without the private key.

## Decision

### At the token endpoint

A token request may carry a `DPoP` header. If it does, the proof is checked as
RFC 9449 §4.3 requires and the token is bound to its key:

- the access token carries `cnf: {"jkt": "<RFC 7638 thumbprint>"}` (§6.1);
- the response says `token_type: DPoP` (§5);
- introspection returns the same `cnf` and `token_type: DPoP` (§6.2);
- the metadata lists `dpop_signing_alg_values_supported` (§5.1).

The checks, in the RFC's numbering: one header field (1); a well-formed JWT
(2); `jti`, `htm`, `htu` and `iat` present (3); `typ` is `dpop+jwt` (4); `alg`
is ES256 or RS256, never `none` or symmetric (5); the signature verifies with
the `jwk` in the header (6); which holds no private key (7); `htm` is `POST`
(8); `htu` is this server's token endpoint (9); and `iat` is recent (11).
Checks 10 and 12 are about a server nonce and about a proof presented with an
access token; neither arises here.

A bad proof is `400 invalid_dpop_proof`, with one description for every cause
and the reason in the audit log.

### When a proof is required

| | A request with no proof |
|---|---|
| By default | is answered with a bearer token, as before |
| A client the registry marks `dpop_bound_access_tokens` (§5.2) | is refused |
| `STS_REQUIRE_DPOP=true` | is refused, for every client |
| An exchange whose subject token is bound | is refused |

The RFC says a client that always uses DPoP MUST have such a request rejected
and names no error for it; `invalid_dpop_proof` is used.

### Down a chain

**An exchanged token is bound to the key of the party it is issued to**, not to
the key of the token it came from. The frontend does not hold the agent's key
and has no need to: what lets it exchange the agent's token was never
possession of the token. It is its own authentication, the fact that the token
is addressed to it, and the agent's signed assertion naming it.

**A bound token is never exchanged for a bearer one.** If the subject token is
bound, the exchange must carry a proof, so the new token is bound too.
Otherwise the constraint would end at the first hop, and everything delegated
from a bound token would be usable by whoever copied it. A bearer token may
become a bound one at any hop; from there the chain stays bound.

That rule is asked only of a caller already shown to be entitled to the subject
token, so the answer tells nobody else that the token is bound.

### What is this server's choice, and not the RFC's

- **`htu` is compared with the configured token endpoint**, not with the
  request's own URL. Behind a proxy the two differ, and the one the client was
  told about is the one in the metadata. Scheme and host are compared without
  regard to case and a default port equals none. That is part of the
  normalisation the RFC says a server SHOULD apply, not all of it: the path is
  compared as written, so `/%74oken` is not `/token` here. A URI with a user in
  it, or a space or control character anywhere, names something else.
- **Replay is prevented by remembering `jti`, not by a server nonce.** The RFC
  allows either (§11.1). A proof is accepted while its `iat` is at most 60
  seconds old, with the clock tolerance on both sides — three minutes in all at
  the defaults — and remembered for exactly as long as it would be accepted.
- **A proof is unique for the whole server and charged to the client that sent
  it.** Unique for the server, so that a proof one client has spent does not
  work for another. Charged to the authenticated client, in the same allowance
  as its own assertions, and not to the proof's key: the key is whatever the
  caller generated a moment ago, and a quota per key would be a quota per
  nothing.
- **A key has one way of being written.** The thumbprint is a hash of the key's
  numbers as they appear in the proof (RFC 7638). A coordinate or a modulus with
  a leading zero byte is the same key under a different thumbprint, and an RSA
  modulus padded with zeros *measures* larger than it is. So the numbers must be
  in the one encoding RFC 7518 gives, and the size checked is the size of the
  number.
- **A proof is looked at only after the client has authenticated**, so an
  outsider cannot make the server verify signatures or remember identifiers.
  And it is spent when it is accepted, even if the request then fails: a client
  makes a new one for every request anyway.

### The resource server's half

Binding a token achieves nothing unless the service the token is for asks for
the proof. That service is not part of this project, and the project cannot
make it do so. What it can do is show the check and test against it:
`demo/resource_server.py` is one function, written with PyJWT and importing
nothing from the server, that does what RFC 9449 §7.1 and §4.3 ask of a
resource server, including the two halves of check 12: the proof was made for
*this* token (`ath`), by the key the token is bound to. It refuses a bound
token sent as `Bearer`, with or without a proof attached.

Both demos end with it: the newest token let in from the backend with a proof
made by its key, and refused as a copy sent as a bearer token and as a copy
with a proof made by somebody else's key.

### In the evidence

A record carries `cnf_jkt`. The verifier holds a bundle to the rule that a
binding is never dropped down a chain and, when the token itself is supplied,
to the `cnf.jkt` the service signed. A `cnf` it cannot read matches no record;
it is never taken for a bearer token.

## Honest limitations

- **Off by default.** A client that sends no proof gets a bearer token, and a
  deployment that sets neither switch has exactly the gap it had.
  `test_without_a_proof_the_token_is_a_bearer_token_as_before` pins it.
- **Nothing here makes a resource server check.** A service that verifies only
  the token's signature treats a bound token as a bearer token. The reference
  check is a reference. This is the limit that matters most, and it is outside
  the project.
- **No server nonce.** Without one, a proof made in advance for a future
  moment cannot be ruled out beyond the clock tolerance, and replay protection
  is in memory, single-process, like everything else: a restart while a proof
  is still acceptable allows one replay of it. The RFC's `use_dpop_nonce` error
  is never sent.
- **The memory of proofs shares a cache with everything else.** A client that
  uses up its own allowance locks out only itself. The cache as a whole can
  still be filled by enough clients acting together, and it fails closed for
  everyone when it is: that was so before DPoP, and DPoP entries are now part of
  what fills it.
- **A proof covers the method and the address, not the body.** That is the
  RFC's design (§4.2): "just enough" of the request. A proof captured in
  transit, with the token, can be replayed against the same address within its
  window by someone who can also get ahead of the genuine request.
- **Where the DPoP key lives is the client's business.** A key in a file next
  to the token is stolen with the token. The constraint is as good as the key
  storage on the client.
- **The binding in a record is the server's word unless the token is
  supplied.** No delegator signs which key a token was bound to. A bundle with
  every binding stripped describes a chain of bearer tokens, consistently, and
  verifies without the tokens. Two tests pin both sides of that.
- **A bundle cannot show that proofs were asked for when a token was used.**
  That is the resource server's log.
- **mTLS (RFC 8705) is not implemented.** It is the other standard way to do
  this and suits deployments that already have client certificates.

## Consequences

- `sts/dpop.py` holds the proof checks; `sts/app.py` calls them after client
  authentication; `IssuedToken.dpop_jkt` carries the binding.
- The registry gains `dpop_bound_access_tokens`; settings gain `require_dpop`
  and `dpop_proof_max_age_seconds`. Client ids beginning `dpop:` are reserved.
- Writing the tests found three defects and the adversarial review a fourth
  in the same place: an RSA key's size was measured by the length of its
  encoding, so a 512-bit modulus padded with zero bytes passed as 2048.
  [Review 0008](../reviews/0008-phase-6.md) has all of them.
- `tests/negative/test_dpop.py` has one test per check;
  `tests/interop/test_dpop_resource.py` runs real tokens through the reference
  resource-server check; `tools/mutate.py` has a target for both.
