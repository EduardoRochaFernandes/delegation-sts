"""RFC 8414 Authorization Server Metadata.

Two decisions are encoded here.

**No authorization endpoint.** This STS serves software, not browsers: no
redirect, no consent screen, no front channel. RFC 8414 §2 permits omitting
``authorization_endpoint`` when no supported grant type uses it. See
``docs/adr/0001-no-authorization-endpoint.md``.

**Nothing is advertised that is not served.** The document is built from the set
of endpoints the application actually registered, so a half-built server
describes itself honestly. Advertising a ``token_endpoint`` that returns 404 is
worse than advertising nothing: a client would treat the server as usable.
Per-endpoint authentication members are emitted only alongside their endpoint,
which is also what RFC 8414 requires when ``private_key_jwt`` is offered.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from typing import Any

from .config import SUPPORTED_SIGNING_ALGS, Settings

#: Token type identifiers from RFC 8693 §3.
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105
JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"  # noqa: S105

#: Endpoint members whose presence requires companion authentication members,
#: mapped to the prefix RFC 8414 uses for those members.
_AUTHENTICATED_ENDPOINTS: Mapping[str, str] = {
    "token_endpoint": "token_endpoint",
    "introspection_endpoint": "introspection_endpoint",
    "revocation_endpoint": "revocation_endpoint",
    # Not an RFC 8414 member: this server's own endpoint for exporting the
    # evidence bundle behind a token. Advertised so a client can discover it.
    "evidence_endpoint": "evidence_endpoint",
}

#: The only client authentication method this STS will ever offer. Shared
#: secrets are precisely what the project exists to avoid.
CLIENT_AUTH_METHODS: tuple[str, ...] = ("private_key_jwt",)


def authorization_server_metadata(
    settings: Settings,
    *,
    endpoints: Mapping[str, str],
    grant_types: Sequence[str] | None = None,
    scopes: Collection[str] = (),
) -> dict[str, Any]:
    """Build the metadata document.

    :param endpoints: metadata member name -> URL, for endpoints that are
        actually registered and serving. ``jwks_uri`` is expected here too.
    :param grant_types: grant types the token endpoint actually implements.
        Required, and emitted even when empty, whenever a ``token_endpoint`` is
        registered -- RFC 8414 §2 says that omitting ``grant_types_supported``
        means the default ``["authorization_code", "implicit"]``, so staying
        silent would advertise two flows this server does not have. Must be
        ``None`` when there is no token endpoint.
    """
    has_token_endpoint = "token_endpoint" in endpoints

    if grant_types is not None and not has_token_endpoint:
        raise ValueError("cannot advertise grant types without a token_endpoint")
    if has_token_endpoint and grant_types is None:
        raise ValueError(
            "grant_types must be given (possibly empty) when a token_endpoint is "
            "registered, because RFC 8414 defaults the member to "
            "['authorization_code', 'implicit'] when it is omitted"
        )

    doc: dict[str, Any] = {
        "issuer": settings.issuer,
        # Empty, not absent: there is no front channel, but RFC 8414 s2 lists
        # this member as REQUIRED. s3.2 says that a claim with zero elements
        # MUST be omitted. Both cannot be obeyed here, and a client that finds a
        # required member missing may refuse the document; see ADR 0001. Every
        # other member with nothing in it is left out.
        "response_types_supported": [],
        "service_documentation": settings.service_documentation,
    }

    if scopes:
        # The scopes some registered client may actually hold, not a wish list.
        doc["scopes_supported"] = sorted(scopes)

    doc.update(dict(endpoints))

    if has_token_endpoint:
        # Emitted even when empty: see the note on the parameter above.
        doc["grant_types_supported"] = list(grant_types or ())
        # RFC 9449 s5.1: this is how a client learns that DPoP is supported at
        # all, and with which algorithms.
        doc["dpop_signing_alg_values_supported"] = list(SUPPORTED_SIGNING_ALGS)

    for member, prefix in _AUTHENTICATED_ENDPOINTS.items():
        if member in endpoints:
            doc[f"{prefix}_auth_methods_supported"] = list(CLIENT_AUTH_METHODS)
            # Required by RFC 8414 whenever private_key_jwt or client_secret_jwt
            # appears in the corresponding auth methods member.
            doc[f"{prefix}_auth_signing_alg_values_supported"] = list(SUPPORTED_SIGNING_ALGS)

    if "token_endpoint" in endpoints:
        # Informational, not defined by RFC 8414: which RFC 8693 token types the
        # exchange endpoint accepts as subject or actor tokens.
        doc["subject_token_types_supported"] = [ACCESS_TOKEN_TYPE, JWT_TOKEN_TYPE]
        # Also this server's own, so that a client can discover that an exchange
        # needs a signed hop assertion, and what kind (docs/protocol.md).
        doc["delegation_assertion_required"] = settings.require_delegation_assertions
        doc["delegation_assertion_token_binding_required"] = settings.require_token_bound_delegation
        doc["delegation_assertion_typ"] = "dlg+jwt"
        doc["delegation_assertion_signing_alg_values_supported"] = list(SUPPORTED_SIGNING_ALGS)
        doc["actor_token_types_supported"] = [ACCESS_TOKEN_TYPE, JWT_TOKEN_TYPE]

    return doc
