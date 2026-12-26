"""OAuth 2.0 error responses (RFC 6749 §5.2).

Errors carry a machine-readable ``reason_code`` alongside the wire-level
``error``. The wire error is deliberately coarse -- a client that fails
authentication is told ``invalid_client`` and nothing more, so the response
cannot be used to probe which clients exist or why a key was rejected. The
``reason_code`` is what goes in the audit log, where the detail belongs.
"""

from __future__ import annotations

import re
from typing import Any

from fastapi.responses import JSONResponse

#: RFC 6749 s5.2: the characters an ``error_description`` may hold.
_NOT_ALLOWED_IN_DESCRIPTION = re.compile(r"[^\x20\x21\x23-\x5B\x5D-\x7E]")


def _describable(text: str) -> str:
    """A description in the characters the RFC allows.

    Several descriptions quote what the caller sent, which can hold anything.
    """
    return _NOT_ALLOWED_IN_DESCRIPTION.sub("?", text.replace('"', "'"))


class OAuthError(Exception):
    """An error that maps onto an RFC 6749 §5.2 error response."""

    def __init__(
        self,
        error: str,
        description: str,
        *,
        status_code: int = 400,
        reason_code: str | None = None,
    ) -> None:
        super().__init__(f"{error}: {description}")
        self.error = error
        self.description = description
        self.status_code = status_code
        #: Fine-grained cause, for the audit log. Never sent to the client.
        self.reason_code = reason_code or error
        #: The client id the request *claimed*, when one was parsed. Attacker
        #: controlled, so it is truncated and quoted before being logged; it is
        #: recorded only so repeated failures against one id are visible.
        self.claimed_client_id: str | None = None

    def to_response(self) -> JSONResponse:
        body: dict[str, Any] = {
            "error": self.error,
            "error_description": _describable(self.description),
        }
        return JSONResponse(
            body,
            status_code=self.status_code,
            # RFC 6749 §5.1 requires this of any response with a token or other
            # sensitive information in it. The error example in §5.2 carries it
            # too, and there is no error here worth caching.
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )


class InvalidRequest(OAuthError):
    def __init__(self, description: str, *, reason_code: str | None = None) -> None:
        super().__init__("invalid_request", description, status_code=400, reason_code=reason_code)


class InvalidClient(OAuthError):
    """Client authentication failed.

    The description is intentionally uniform across every cause: unknown client,
    inactive client, bad signature, replayed assertion and wrong audience all
    look identical from outside. ``description`` is for the few that are about
    the request alone, such as a missing parameter.

    Status 400, not 401. RFC 6749 §5.2 requires 401 only when the client
    attempted to authenticate via the ``Authorization`` header, and says the
    server "MAY" use 401 otherwise. A client assertion arrives in the request
    body, so there is no authentication scheme to challenge -- and RFC 9110
    §15.5.2 requires every 401 to carry a ``WWW-Authenticate`` header, which
    would have to name a scheme that does not apply here. See
    ``docs/adr/0003-invalid-client-status-code.md``.
    """

    def __init__(self, reason_code: str, description: str = "client authentication failed") -> None:
        super().__init__(
            "invalid_client",
            description,
            status_code=400,
            reason_code=reason_code,
        )


class UnsupportedAuthenticationScheme(OAuthError):
    """The client tried to authenticate with the ``Authorization`` header.

    The one case where RFC 6749 §5.2 requires a 401, with a ``WWW-Authenticate``
    that matches the scheme the client used. The challenge names a scheme this
    server does not offer, because the RFC asks for the client's own; what it
    does offer is in the metadata, and the description says so.
    """

    def __init__(self, scheme: str) -> None:
        super().__init__(
            "invalid_client",
            "HTTP authentication is not supported here; authenticate with private_key_jwt "
            "(client_assertion_type and client_assertion in the request body)",
            status_code=401,
            reason_code="authorization_header_unsupported",
        )
        token = scheme.split(" ")[0]
        self.scheme = token if re.fullmatch(r"[A-Za-z0-9-]{1,32}", token) else "Basic"

    def to_response(self) -> JSONResponse:
        response = super().to_response()
        response.headers["WWW-Authenticate"] = f'{self.scheme} realm="token service"'
        return response


class InvalidScope(OAuthError):
    """RFC 6749 §5.2: the requested scope is invalid or exceeds what is granted."""

    def __init__(self, description: str, *, reason_code: str = "invalid_scope") -> None:
        super().__init__("invalid_scope", description, status_code=400, reason_code=reason_code)


class InvalidSubjectToken(OAuthError):
    """RFC 8693 §2.2.2 maps a bad subject token to ``invalid_request``.

    The description is uniform with every other subject-token failure, including
    "the token exists but you may not exchange it": a caller must not learn that
    a token exists but belongs to someone else.
    """

    def __init__(self, description: str, *, reason_code: str = "subject_token_invalid") -> None:
        super().__init__("invalid_request", description, status_code=400, reason_code=reason_code)


class InvalidTarget(OAuthError):
    """RFC 8707 §2: the requested resource is unknown or ambiguous."""

    def __init__(self, description: str, *, reason_code: str = "target_unknown") -> None:
        # One answer on the wire for a resource that does not exist and one the
        # caller may not have; the audit log is where an operator tells them apart.
        super().__init__("invalid_target", description, status_code=400, reason_code=reason_code)


class UnsupportedGrantType(OAuthError):
    def __init__(self, grant_type: str) -> None:
        super().__init__(
            "unsupported_grant_type",
            f"grant type {grant_type!r} is not supported by this authorization server",
            status_code=400,
            reason_code="unsupported_grant_type",
        )


class TemporarilyUnavailable(OAuthError):
    """A capacity limit was reached that the client can retry past.

    503, not 500: a client exhausting its own replay or token quota is an
    expected condition, and reporting it as a server fault both misleads the
    client and fills the operator's error alerting with other people's
    behaviour.
    """

    def __init__(self, reason_code: str, retry_after_seconds: int = 60) -> None:
        super().__init__(
            "temporarily_unavailable",
            "a capacity limit was reached; retry shortly",
            status_code=503,
            reason_code=reason_code,
        )
        self.retry_after_seconds = retry_after_seconds

    def to_response(self) -> JSONResponse:
        response = super().to_response()
        response.headers["Retry-After"] = str(self.retry_after_seconds)
        return response


class ServerError(OAuthError):
    def __init__(self, reason_code: str) -> None:
        super().__init__(
            "server_error",
            "the authorization server encountered an unexpected condition",
            status_code=500,
            reason_code=reason_code,
        )
