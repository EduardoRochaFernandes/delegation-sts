# ADR 0001 — No authorization endpoint, and what that does to the metadata document

**Status:** accepted · **Date:** 2026-12-19 · **Phase:** 1a

## Context

This STS issues tokens to software: agents, services, scheduled jobs. None of them has a browser, so none of them can complete a redirect-based flow. The supported grant types are `client_credentials` and `urn:ietf:params:oauth:grant-type:token-exchange`, and neither uses the authorization endpoint.

RFC 8414 §2 says `authorization_endpoint` is REQUIRED "unless no grant type is supported that uses the authorization endpoint", so omitting it is explicitly permitted here.

The same section, however, lists `response_types_supported` as REQUIRED without any such carve-out — even though response types only have meaning at an authorization endpoint this server does not have.

## Decision

1. Omit `authorization_endpoint` entirely.
2. Include `response_types_supported` as an **empty array** rather than omitting it.
3. ~~Include `response_modes_supported` and `code_challenge_methods_supported` as empty arrays too, for the same reason.~~ Changed on 2026-12-26: they are left out. The reason never applied to them, since RFC 8414 makes both optional, and its §3.2 says that "claims with zero elements MUST be omitted from the response". An empty `scopes_supported` is left out for the same reason.

## Rationale

Omitting a member the RFC marks REQUIRED risks breaking strict metadata parsers that check for its presence before checking its contents. Serving `[]` satisfies the presence requirement while stating the truth: this server supports no response types.

Serving a non-empty value such as `["code"]` would be worse than either option — it would advertise a capability that does not exist and that no endpoint backs.

## Honest limitation

This is a judgement call, not a conformance claim. For this one member the RFC gives two instructions that a server with no response types cannot both follow: §2 makes it REQUIRED, and §3.2 forbids a member with nothing in it. Whichever is chosen, the document breaks the other. A client that checks for required members is likelier to exist, and fails harder, than one that rejects an empty list. **Do not describe this server as "RFC 8414 conformant" without qualification.** Describe it as implementing RFC 8414 metadata for an authorization server with no front channel, and point at this ADR.

Not checked, and still worth checking: whether any published profile (for example an OAuth 2.0 security BCP or a workload-identity profile) addresses metadata for authorization servers without an authorization endpoint. If one does, follow it and supersede this ADR.

## Consequences

- `tests/unit/test_metadata.py::test_no_authorization_endpoint_is_advertised` locks this in.
- If the stretch goal of adding authorization code + PKCE is ever taken up, this ADR must be superseded, not edited.
