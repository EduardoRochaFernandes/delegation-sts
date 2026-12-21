"""OAuth 2.0 error responses (RFC 6749 §5.2).

Errors carry a machine-readable ``reason_code`` alongside the wire-level
``error``. The wire error is deliberately coarse -- a client that fails
authentication is told ``invalid_client`` and nothing more, so the response
cannot be used to probe which clients exist or why a key was rejected. The
``reason_code`` is what goes in the audit log, where the detail belongs.
"""

from __future__ import annotations

from typing import Any

from fastapi.responses import JSONResponse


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
        body: dict[str, Any] = {"error": self.error, "error_description": self.description}
        return JSONResponse(
            body,
            status_code=self.status_code,
            # RFC 6749 §5.1: error responses must not be cached.
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )


class InvalidRequest(OAuthError):
    def __init__(self, description: str, *, reason_code: str | None = None) -> None:
        super().__init__("invalid_request", description, status_code=400, reason_code=reason_code)


class InvalidClient(OAuthError):
    """Client authentication failed.

    The description is intentionally uniform across every cause: unknown client,
    inactive client, bad signature, replayed assertion and wrong audience all
    look identical from outside.

    Status 400, not 401. RFC 6749 §5.2 requires 401 only when the client
    attempted to authenticate via the ``Authorization`` header, and says the
    server "MAY" use 401 otherwise. A client assertion arrives in the request
    body, so there is no authentication scheme to challenge -- and RFC 9110
    §15.5.2 requires every 401 to carry a ``WWW-Authenticate`` header, which
    would have to name a scheme that does not apply here. See
    ``docs/adr/0003-invalid-client-status-code.md``.
    """

    def __init__(self, reason_code: str) -> None:
        super().__init__(
            "invalid_client",
            "client authentication failed",
            status_code=400,
            reason_code=reason_code,
        )


class InvalidScope(OAuthError):
    """RFC 6749 §5.2: the requested scope is invalid or exceeds what is granted."""

    def __init__(self, description: str) -> None:
        super().__init__("invalid_scope", description, status_code=400, reason_code="invalid_scope")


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

    def __init__(self, description: str) -> None:
        super().__init__(
            "invalid_target", description, status_code=400, reason_code="invalid_target"
        )


class UnsupportedTokenType(OAuthError):
    """RFC 7009 §2.2.1: the server does not support revoking this token type."""

    def __init__(self, description: str) -> None:
        super().__init__(
            "unsupported_token_type",
            description,
            status_code=400,
            reason_code="unsupported_token_type",
        )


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
