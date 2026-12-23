# ADR 0009 — The audience of an assertion is the issuer, alone

**Status:** accepted · **Date:** 2026-12-23 · **Supersedes:** [ADR 0002](0002-client-assertion-audience.md)

## Context

ADR 0002 accepted either the issuer identifier or the token endpoint URL in the
`aud` of a client assertion, and accepted an array as long as one member
matched. It justified the issuer by saying OpenID Connect Core §9 uses it. That
was wrong: OIDC Core §9 says the audience "SHOULD be the URL of the
Authorization Server's Token Endpoint".

Checking that citation turned up something more important. RFC 7523 §3 only
asked for "a value that identifies the authorization server", and
[RFC 10070](https://datatracker.ietf.org/doc/rfc10070/) (November 2026) replaced
that for client authentication:

> the "aud" (audience) claim value MUST use the issuer identifier of the
> authorization server as its sole value

and the token endpoint URL "MUST NOT be used as an audience value". The server
must reject anything else.

The reason is audience injection. If a client can be led to believe that some
other server's endpoint is where it should authenticate, an assertion it mints
for that endpoint may also be acceptable to the real server, when the real
server accepts several values or any member of an array. Requiring one value
that the client knows from the server's own metadata removes the room for that.

## Decision

`aud` must be exactly this server's issuer identifier: that string, or an array
containing that string and nothing else. The token endpoint URL is refused. So
is the issuer accompanied by any other value.

The same rule applies to a delegation assertion (`dlg+jwt`) and is re-checked by
the offline verifier, since a hop assertion that also named another deployment
could have been collected there.

RFC 10070 §4 also says a client assertion SHOULD be explicitly typed
`client-authentication+jwt`, and that rejecting untyped ones is NOT
RECOMMENDED. The server accepts that type, `JWT`, and no `typ` at all. (When this
ADR was first written the recommended type was refused, which a second read of
the repository pointed out: the audience rule had been adopted and the rest of
the section not read.)

## Consequences

- A client written against RFC 7523 or OIDC Core that sends the token endpoint
  URL is refused, with the usual uninformative `invalid_client`. The reason is in
  the audit log as `audience_mismatch`.
- This is one rule in three places, and they share an implementation
  (`sts.clientauth.names_only_this_issuer`) except in the verifier, which
  restates it on purpose because it imports nothing from the server.

## Honest limitation

OIDC Core has not been revised to match, so the two specifications currently
disagree, and a client conforming to one fails against a server conforming to
the other. This server follows the newer and stricter text. RFC 10070 was read
through the IETF datatracker's rendering of it, in the course of checking a
citation, not studied end to end; only its audience and `typ` rules for client
authentication are relied on here.
