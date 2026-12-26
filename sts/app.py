"""The HTTP surface.

    GET  /.well-known/oauth-authorization-server   RFC 8414 metadata
    GET  /jwks.json                                the server's public keys
    POST /token        client_credentials, and RFC 8693 token exchange
    POST /introspect   RFC 7662
    POST /revoke       RFC 7009
    POST /evidence     the evidence bundle behind a token (ADR 0008)
    GET  /healthz      counters; read-only

Every POST endpoint authenticates its caller with ``private_key_jwt``. The
metadata document is built from the endpoints registered here and the grant
types actually implemented, so it cannot describe capabilities the server does
not have.
"""

from __future__ import annotations

import logging
import os
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import Depends, FastAPI, Form, Request, Response
from fastapi.exception_handlers import http_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic_settings import SettingsError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import __version__
from .clientauth import authenticate_client
from .clients import Client, ClientRegistry
from .config import TOKEN_EXCHANGE_GRANT, Settings, explain, unknown_variables
from .delegation import release_delegation_assertion
from .dpop import DPOP_TOKEN_TYPE, InvalidDPoPProof, consume_dpop_proof, verify_dpop_proof
from .errors import (
    InvalidClient,
    InvalidRequest,
    InvalidTarget,
    OAuthError,
    ServerError,
    UnsupportedAuthenticationScheme,
    UnsupportedGrantType,
)
from .evidence import EvidenceIncomplete, build_bundle
from .exchange import validate_exchange
from .keystore import KeyStore
from .metadata import ACCESS_TOKEN_TYPE, authorization_server_metadata
from .replay import JtiCache
from .tokens import (
    IssuedToken,
    TokenStore,
    introspection_response,
    issue_access_token,
    issue_exchanged_token,
    lookup_token,
    resolve_audience,
    resolve_scope,
)

#: RFC 8414 §3 defines this path for OAuth authorization server metadata.
METADATA_PATH = "/.well-known/oauth-authorization-server"

CLIENT_CREDENTIALS_GRANT = "client_credentials"  # noqa: S105

#: Grant types actually implemented.
SUPPORTED_GRANT_TYPES: tuple[str, ...] = (CLIENT_CREDENTIALS_GRANT, TOKEN_EXCHANGE_GRANT)

#: Token type hints this server understands (RFC 7009 §2.1). A hint is only a
#: hint: an unrecognised one is logged and the token is looked up anyway.
SUPPORTED_TOKEN_TYPE_HINTS: tuple[str, ...] = ("access_token",)

logger = logging.getLogger("sts")
audit = logging.getLogger("sts.audit")


class _OneLinePerEvent(logging.Filter):
    """An audit line is one event, whatever a caller put in it.

    Some of what is logged comes straight from a request: the path, most of
    all, which an unauthenticated caller chooses freely and which arrives
    percent-decoded. A line break in it used to end the real line and start one
    the caller wrote, timestamp and all: ``token_issued client_id=admin``, in the
    log, from someone who had authenticated as nobody.

    Escaping where each value is logged would work until the next value was
    added. This is applied to the finished message instead, so it holds for
    every audit line there is and every one written later.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        if not message.isprintable():
            record.msg = "".join(
                ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii")
                for ch in message
            )
            record.args = None
        return True


if not any(isinstance(existing, _OneLinePerEvent) for existing in audit.filters):
    audit.addFilter(_OneLinePerEvent())

#: RFC 9110 s9.1: a general-purpose server MUST support GET *and* HEAD. The
#: framework registers only the one it is told about.
_READ = ["GET", "HEAD"]

#: Longest request path written to the audit log.
MAX_LOGGED_PATH = 200

_WORKER_COUNT_VARS = ("WEB_CONCURRENCY", "UVICORN_WORKERS", "GUNICORN_WORKERS")


def _warn_if_multiprocess() -> None:
    """Signing keys, the replay cache and the token store are all in memory.

    Two workers means two different active keys, two independent replay caches
    and two token stores -- so a token issued by one worker could not be revoked
    through the other. There is no portable way to detect ``uvicorn --workers``
    from inside a worker, so this is best-effort and the guarantee is documented.
    """
    for var in _WORKER_COUNT_VARS:
        raw = os.environ.get(var)
        if raw and raw.strip() not in ("", "1"):
            raise RuntimeError(
                f"{var}={raw} indicates multiple worker processes. Signing keys, the replay "
                "cache and the token store are held in process memory, so workers would "
                "disagree about all three and revocation would not work. Run a single "
                "worker, or implement shared state first (see docs/threat-model.md)."
            )


def configure_logging(level: str = "INFO") -> None:
    """Give the ``sts`` logger somewhere to write.

    The wire errors are deliberately uninformative, and the reason for each
    refusal is in ``sts.audit``. Under a bare ``uvicorn sts.app:app`` nothing
    configures that logger, so every audit line was silently dropped: the
    documents pointed operators at a log that did not exist. Only the ``sts``
    logger is touched, and only if nobody has configured it already.
    """
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        logger.addHandler(handler)
        logger.propagate = False
    logger.setLevel(level.upper())


#: Largest request body read. A request here is a handful of short parameters and
#: at most three JWTs of a few kilobytes each.
MAX_BODY_BYTES = 64 * 1024

#: Most form parameters read. The longest request this server defines has
#: fifteen. The framework has a limit of its own, of a thousand, and only in its
#: later versions.
MAX_PARAMETERS = 100

_FORM = b"application/x-www-form-urlencoded"
_TOO_LARGE = "sts.body_too_large"


def _log_refusal(exc: OAuthError, path: str, client: str | None, authenticated: bool) -> None:
    audit.info(
        "request_refused error=%s reason=%s client=%s authenticated=%s path=%s",
        exc.error,
        exc.reason_code,
        repr(client[:64]) if client else "-",
        "yes" if authenticated else "no",
        # Chosen by the caller, and by one who may not have authenticated.
        repr(path[:MAX_LOGGED_PATH]),
    )


class _RequestGuard:
    """Refuses a POST that is not a small urlencoded form, before parsing it.

    RFC 6749 only ever asks for ``application/x-www-form-urlencoded``. Without
    this the framework would happily spool a multipart upload of any size to
    disk for a caller who had not authenticated, and answer malformed bodies
    with its own error format instead of an OAuth one.
    """

    def __init__(self, app: ASGIApp, max_body_bytes: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] != "POST":
            await self.app(scope, receive, send)
            return

        headers = dict(scope["headers"])
        # A dict keeps the last of two headers with one name, and the framework
        # behind this guard reads the first: the guard would approve one body
        # type and another would be parsed.
        names = [name for name, _ in scope["headers"]]
        repeated = names.count(b"content-type") > 1 or names.count(b"content-length") > 1
        content_type = headers.get(b"content-type", b"").split(b";")[0].strip().lower()
        declared = headers.get(b"content-length")
        has_body = b"transfer-encoding" in headers or declared not in (None, b"0")

        refusal: InvalidRequest | None = None
        if repeated:
            refusal = InvalidRequest(
                "Content-Type and Content-Length may be sent once each",
                reason_code="header_repeated",
            )
        elif has_body and content_type != _FORM:
            refusal = InvalidRequest(
                "the request body must be application/x-www-form-urlencoded",
                reason_code="content_type_unsupported",
            )
        elif declared is not None and (
            not declared.isdigit() or int(declared) > self.max_body_bytes
        ):
            refusal = InvalidRequest("the request body is too large", reason_code="body_too_large")
        if refusal is not None:
            _log_refusal(refusal, scope["path"], None, authenticated=False)
            await refusal.to_response()(scope, receive, send)
            return

        received = 0

        async def limited() -> Message:
            # A body sent without a length is cut off at the limit and the
            # request marked, so the refusal still comes out OAuth-shaped.
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body_bytes:
                    scope[_TOO_LARGE] = True
                    return {"type": "http.request", "body": b"", "more_body": False}
            return message

        await self.app(scope, limited, send)


async def _check_form(request: Request) -> None:
    """What RFC 6749 says about any request, before one parameter is read.

    s3.2: request parameters MUST NOT be included more than once. Without this
    the last value silently won, so two parties reading the same request could
    disagree about which resource or token it named.

    s2.3: a client MUST NOT use more than one authentication method in a
    request, and s5.2 says what the answer is. This server used to ignore an
    ``Authorization`` header and a ``client_secret``, so a client that sent a
    secret by mistake was told only that an assertion was missing, or was
    authenticated by the assertion while its secret went on travelling.
    """
    if request.method != "POST":
        return
    form = await request.form()
    if request.scope.get(_TOO_LARGE):
        raise InvalidRequest("the request body is too large", reason_code="body_too_large")
    keys = Counter(key for key, _ in form.multi_items())
    if keys.total() > MAX_PARAMETERS:
        raise InvalidRequest("too many parameters", reason_code="parameters_too_many")
    repeated = sorted(key for key, times in keys.items() if times > 1)
    if repeated:
        raise InvalidRequest(
            f"parameter(s) sent more than once: {', '.join(repeated)}",
            reason_code="parameter_repeated",
        )
    authorization = request.headers.get("authorization")
    methods = sum((authorization is not None, "client_secret" in keys, "client_assertion" in keys))
    if methods > 1:
        raise InvalidRequest(
            "more than one client authentication method was used; send only client_assertion",
            reason_code="client_auth_methods_multiple",
        )
    if authorization is not None:
        raise UnsupportedAuthenticationScheme(authorization)
    if "client_secret" in keys:
        raise InvalidClient(
            "client_secret_unsupported",
            "client_secret is not supported; authenticate with private_key_jwt",
        )


def create_app(
    settings: Settings | None = None,
    keystore: KeyStore | None = None,
    registry: ClientRegistry | None = None,
    jti_cache: JtiCache | None = None,
    token_store: TokenStore | None = None,
) -> FastAPI:
    """Build the application. Every dependency is injectable for tests."""
    if settings is None:
        settings = Settings()
    # `is None`, never `or`: JtiCache, TokenStore and ClientRegistry all define
    # __len__, so an *empty* one is falsy. `x or default()` silently discarded an
    # injected empty store and built a fresh one instead -- which made the token
    # quota tests pass against a store the caller never saw.
    if keystore is None:
        keystore = KeyStore(
            alg=settings.signing_alg,
            retirement_grace_seconds=settings.key_retirement_grace_seconds,
        )
    if registry is None:
        registry = (
            ClientRegistry.from_file(
                settings.client_registry_path,
                require_governance=settings.require_client_governance,
            )
            if settings.client_registry_path
            else ClientRegistry.empty()
        )
    if jti_cache is None:
        jti_cache = JtiCache(
            max_entries=settings.replay_cache_max_entries,
            max_entries_per_client=settings.replay_cache_max_entries_per_client,
        )
    if token_store is None:
        token_store = TokenStore(
            max_tokens=settings.token_store_max,
            max_tokens_per_client=settings.token_store_max_per_client,
        )

    app = FastAPI(
        title="Delegation STS",
        version=__version__,
        description="A Security Token Service for non-human identities.",
        # No interactive documentation or schema on a token service: it is
        # unauthenticated surface that describes every parameter to anyone.
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        dependencies=[Depends(_check_form)],
    )
    rotation_interval = timedelta(seconds=settings.key_rotation_interval_seconds)
    staging = timedelta(seconds=settings.key_staging_seconds)

    def _maintain_keys() -> None:
        done = keystore.maintain(rotation_interval=rotation_interval, staging=staging)
        if done:
            audit.info("signing_key_%s active_kid=%s", done, keystore.active().kid)

    app.state.settings = settings
    app.state.keystore = keystore
    app.state.registry = registry

    # A list that names a resource this server does not serve limits nothing and
    # refuses everything, and on the wire that looks like any other refusal. It
    # is nearly always a typing mistake, so say so once, where an operator looks.
    configured = set(settings.resource_audiences)
    for known_id in registry.client_ids():
        known = registry.get(known_id)
        if known is None:  # unreachable: the id came from the registry
            continue
        for field, named in (
            ("serves_audiences", known.serves_audiences),
            ("may_request_audiences", known.may_request_audiences or frozenset()),
            ("may_target_audiences", known.may_target_audiences or frozenset()),
            ("may_introspect_audiences", known.may_introspect_audiences),
        ):
            for stray in sorted(named - configured):
                logger.warning(
                    "registry: client %s lists %s in %s, which is not one of this server's "
                    "resource audiences",
                    known_id,
                    repr(stray),
                    field,
                )
    app.state.jti_cache = jti_cache
    app.state.token_store = token_store

    endpoints = {
        "jwks_uri": settings.jwks_uri,
        "token_endpoint": settings.token_endpoint,
        "introspection_endpoint": settings.introspection_endpoint,
        "revocation_endpoint": settings.revocation_endpoint,
        "evidence_endpoint": settings.evidence_endpoint,
    }

    def _authenticate(
        request: Request,
        client_assertion: str | None,
        client_assertion_type: str | None,
        client_id: str | None,
    ) -> Client:
        client = authenticate_client(
            client_assertion=client_assertion,
            client_assertion_type=client_assertion_type,
            registry=registry,
            jti_cache=jti_cache,
            settings=settings,
            client_id=client_id,
        )
        # So that a refusal later in the request is logged against who made it.
        request.state.client_id = client.client_id
        return client

    @app.exception_handler(OAuthError)
    async def _oauth_error_handler(request: Request, exc: OAuthError) -> JSONResponse:
        # The wire answer is deliberately uninformative; this line is where the
        # reason lives. `client` is the authenticated caller when there is one,
        # otherwise whatever identity the request claimed, which proves nothing.
        authenticated = getattr(request.state, "client_id", None)
        _log_refusal(
            exc,
            request.url.path,
            authenticated or exc.claimed_client_id,
            authenticated=bool(authenticated),
        )
        return exc.to_response()

    # Anything the framework itself rejects is answered in the same shape, and
    # logged, instead of with a validation dump that describes its internals.
    @app.exception_handler(RequestValidationError)
    async def _validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        return await _oauth_error_handler(
            request, InvalidRequest("the request is malformed", reason_code="request_malformed")
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_error_handler(request: Request, exc: StarletteHTTPException) -> Response:
        if exc.status_code == 400:
            return await _oauth_error_handler(
                request, InvalidRequest("the request is malformed", reason_code="request_malformed")
            )
        audit.info(
            "request_unroutable status=%d method=%s path=%s",
            exc.status_code,
            repr(request.method[:16]),
            repr(request.url.path[:MAX_LOGGED_PATH]),
        )
        return await http_exception_handler(request, exc)

    app.add_middleware(_RequestGuard)

    @app.api_route(METADATA_PATH, methods=_READ)
    def metadata() -> JSONResponse:
        return JSONResponse(
            authorization_server_metadata(
                settings,
                endpoints=endpoints,
                grant_types=SUPPORTED_GRANT_TYPES,
                scopes={
                    scope
                    for client_id in registry.client_ids()
                    for scope in registry.get(client_id).allowed_scopes  # type: ignore[union-attr]
                },
            ),
            headers={"Cache-Control": f"public, max-age={settings.metadata_cache_max_age_seconds}"},
        )

    @app.api_route("/jwks.json", methods=_READ)
    def jwks() -> JSONResponse:
        _maintain_keys()
        keystore.expire_due()
        return JSONResponse(
            keystore.public_jwks(),
            headers={"Cache-Control": f"public, max-age={settings.jwks_cache_max_age_seconds}"},
        )

    @app.post("/token")
    def token(
        request: Request,
        grant_type: Annotated[str | None, Form()] = None,
        client_assertion: Annotated[str | None, Form()] = None,
        client_assertion_type: Annotated[str | None, Form()] = None,
        client_id: Annotated[str | None, Form()] = None,
        scope: Annotated[str | None, Form()] = None,
        resource: Annotated[str | None, Form()] = None,
        audience: Annotated[str | None, Form()] = None,
        subject_token: Annotated[str | None, Form()] = None,
        subject_token_type: Annotated[str | None, Form()] = None,
        actor_token: Annotated[str | None, Form()] = None,
        actor_token_type: Annotated[str | None, Form()] = None,
        requested_token_type: Annotated[str | None, Form()] = None,
        delegation_assertion: Annotated[str | None, Form()] = None,
    ) -> JSONResponse:
        """Issue an access token, directly or by delegation.

        Authentication runs before the grant check: an unauthenticated caller
        must not be able to learn which grants exist by probing.
        """
        client = _authenticate(request, client_assertion, client_assertion_type, client_id)
        _maintain_keys()

        # A DPoP proof, if the request carries one (RFC 9449 s5). Looked at only
        # for a caller that has authenticated, so that nobody else can make the
        # server verify signatures or remember identifiers.
        now = datetime.now(UTC)
        proof = verify_dpop_proof(
            header_values=request.headers.getlist("dpop"),
            method=request.method,
            endpoint=settings.token_endpoint,
            settings=settings,
            now=now,
        )
        if proof is None and (settings.require_dpop or client.dpop_bound_access_tokens):
            # s5.2: "MUST reject token requests from the client that do not
            # contain the DPoP header".
            raise InvalidDPoPProof("dpop_proof_required")
        if proof is not None:
            consume_dpop_proof(
                proof, client_id=client.client_id, jti_cache=jti_cache, settings=settings, now=now
            )
        dpop_jkt = proof.jkt if proof is not None else None

        if grant_type == TOKEN_EXCHANGE_GRANT:
            return _exchange(
                actor=client,
                subject_token=subject_token,
                subject_token_type=subject_token_type,
                actor_token=actor_token,
                actor_token_type=actor_token_type,
                requested_token_type=requested_token_type,
                scope=scope,
                resource=resource,
                audience=audience,
                delegation_assertion=delegation_assertion,
                dpop_jkt=dpop_jkt,
            )

        if not grant_type:
            # RFC 6749 s5.2: a missing required parameter is `invalid_request`.
            raise InvalidRequest("grant_type is required", reason_code="grant_type_missing")
        if grant_type != CLIENT_CREDENTIALS_GRANT:
            raise UnsupportedGrantType(grant_type)

        granted = resolve_scope(client, scope)
        target = resolve_audience(settings, resource)
        # The same answer as for a resource that does not exist: a client is not
        # told which resources there are that it may not have.
        if not client.may_request(target, strict=settings.require_audience_entitlements):
            raise InvalidTarget("unknown resource", reason_code="target_not_entitled")
        access_token, record = issue_access_token(
            settings=settings,
            keystore=keystore,
            store=token_store,
            client=client,
            scope=granted,
            audience=target,
            dpop_jkt=dpop_jkt,
        )
        audit.info(
            "token_issued client_id=%s jti=%s aud=%s scope=%s bound=%s",
            record.client_id,
            record.jti,
            record.audience,
            " ".join(sorted(record.scope)),
            record.dpop_jkt or "-",
        )

        body: dict[str, object] = {
            "access_token": access_token,
            # RFC 9449 s5: DPoP "MUST be included ... to signal to the client that
            # the access token was bound to its DPoP key".
            "token_type": DPOP_TOKEN_TYPE if record.dpop_jkt else "Bearer",
            "expires_in": settings.access_token_ttl_seconds,
        }
        if record.scope:
            body["scope"] = " ".join(sorted(record.scope))
        # RFC 6749 §5.1: token responses must not be cached.
        return JSONResponse(body, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})

    def _presented(token: str | None) -> IssuedToken | None:
        """The record of the token a request is about, if there is one.

        A token this server does not know is an ordinary answer. A request that
        names none is a mistake, and at ``/revoke`` a dangerous one: a client
        that misspelt the parameter was told 200, and its token went on working.
        """
        if not token:
            raise InvalidRequest("token is required", reason_code="token_missing")
        return lookup_token(token, settings=settings, keystore=keystore, store=token_store)

    def _exchange(
        *,
        actor: Client,
        subject_token: str | None,
        subject_token_type: str | None,
        actor_token: str | None,
        actor_token_type: str | None,
        requested_token_type: str | None,
        scope: str | None,
        resource: str | None,
        audience: str | None,
        delegation_assertion: str | None = None,
        dpop_jkt: str | None = None,
    ) -> JSONResponse:
        """RFC 8693 token exchange, delegation only."""
        now = datetime.now(UTC)
        request = validate_exchange(
            actor=actor,
            subject_token=subject_token,
            subject_token_type=subject_token_type,
            actor_token=actor_token,
            actor_token_type=actor_token_type,
            requested_token_type=requested_token_type,
            scope=scope,
            resource=resource,
            audience=audience,
            settings=settings,
            keystore=keystore,
            store=token_store,
            registry=registry,
            now=now,
            delegation_assertion=delegation_assertion,
            jti_cache=jti_cache,
            dpop_jkt=dpop_jkt,
        )
        # From here the delegator's single-use assertion has been spent. If the
        # token cannot be issued after all - the store or a quota is full - the
        # request is answered 503 "retry", so the assertion is made usable
        # again. Without this a 503 burned the signature it told the client to
        # retry with. The evidence is part of the token's record, so a hop that
        # did not happen leaves none.
        try:
            access_token, record = issue_exchanged_token(
                settings=settings,
                keystore=keystore,
                store=token_store,
                subject=request.subject,
                actor_client_id=request.actor.client_id,
                act_chain=request.act_chain,
                scope=request.scope,
                audience=request.audience,
                chain_hash=request.chain_hash,
                depth_limit=request.depth_limit,
                resource_limit=request.resource_limit,
                dpop_jkt=dpop_jkt,
                assertion=request.assertion.raw if request.assertion else None,
                delegator=request.assertion.delegator if request.assertion else None,
                now=now,
            )
        except OAuthError:
            if request.assertion is not None:
                release_delegation_assertion(request.assertion, jti_cache=jti_cache)
            raise
        audit.info(
            "token_exchanged actor=%s subject=%s jti=%s from_jti=%s depth=%d aud=%s scope=%s "
            "bound=%s",
            record.client_id,
            record.subject,
            record.jti,
            request.subject.jti,
            request.depth,
            record.audience,
            " ".join(sorted(record.scope)),
            record.dpop_jkt or "-",
        )
        if record.chain_hash:
            audit.info(
                "chain_linked jti=%s chain_hash=%s delegator=%s",
                record.jti,
                record.chain_hash,
                request.assertion.delegator if request.assertion else "-",
            )

        body: dict[str, object] = {
            "access_token": access_token,
            # RFC 8693 §2.2.1 makes issued_token_type REQUIRED.
            "issued_token_type": ACCESS_TOKEN_TYPE,
            "token_type": DPOP_TOKEN_TYPE if record.dpop_jkt else "Bearer",
            "expires_in": max(0, int((record.expires_at - now).total_seconds())),
        }
        if record.scope:
            body["scope"] = " ".join(sorted(record.scope))
        return JSONResponse(body, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})

    @app.post("/introspect")
    def introspect(
        request: Request,
        token: Annotated[str | None, Form()] = None,
        token_type_hint: Annotated[str | None, Form()] = None,
        client_assertion: Annotated[str | None, Form()] = None,
        client_assertion_type: Annotated[str | None, Form()] = None,
        client_id: Annotated[str | None, Form()] = None,
    ) -> JSONResponse:
        """RFC 7662 introspection, restricted to the token's own client and to
        clients the registry lets read it: by the resource it is addressed to
        (``may_introspect_audiences``) or globally (``may_introspect``).

        A client that is neither the token's owner nor explicitly allowed to
        introspect gets ``{"active": false}`` rather than an error. RFC 7662 §2.2
        recommends saying nothing more about an inactive token, and §4 explains
        why: a richer answer makes this endpoint an oracle for other clients'
        tokens.
        """
        caller = _authenticate(request, client_assertion, client_assertion_type, client_id)

        record = _presented(token)
        if record is None:
            audit.info("introspection_unknown caller=%s", caller.client_id)
        elif not caller.may_read(record.client_id, record.audience):
            audit.info(
                "introspection_denied caller=%s owner=%s", caller.client_id, record.client_id
            )
            record = None

        answer = introspection_response(record, settings=settings, store=token_store)
        if record is not None:
            audit.info(
                "token_introspected caller=%s owner=%s jti=%s active=%s",
                caller.client_id,
                record.client_id,
                record.jti,
                "yes" if answer["active"] else "no",
            )
        return JSONResponse(
            answer,
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    @app.post("/revoke")
    def revoke(
        request: Request,
        token: Annotated[str | None, Form()] = None,
        token_type_hint: Annotated[str | None, Form()] = None,
        client_assertion: Annotated[str | None, Form()] = None,
        client_assertion_type: Annotated[str | None, Form()] = None,
        client_id: Annotated[str | None, Form()] = None,
    ) -> Response:
        """RFC 7009 revocation.

        Answers 200 for any token it is sent, including an unknown one or one
        belonging to another client. RFC 7009 §2.2 requires it for an invalid token. For
        someone else's token §2.1 says the request "is refused and the client is
        informed"; this server deliberately does not inform, because doing so
        would confirm that the token exists.
        """
        caller = _authenticate(request, client_assertion, client_assertion_type, client_id)

        # token_type_hint is only a hint. RFC 7009 §2.1 requires the server to
        # extend its search beyond it rather than refuse, so a stock client that
        # always sends "refresh_token" can still revoke its access token.
        if token_type_hint is not None and token_type_hint not in SUPPORTED_TOKEN_TYPE_HINTS:
            audit.info("revocation_hint_ignored hint=%s", repr(token_type_hint[:32]))

        record = _presented(token)
        if record is None:
            audit.info("revocation_unknown caller=%s", caller.client_id)
        elif record.client_id == caller.client_id:
            changed = token_store.revoke(record.jti)
            audit.info(
                "%s client_id=%s jti=%s",
                "token_revoked" if changed else "token_already_revoked",
                caller.client_id,
                record.jti,
            )
        else:
            audit.info("revocation_denied caller=%s owner=%s", caller.client_id, record.client_id)

        return Response(status_code=200, headers={"Cache-Control": "no-store"})

    @app.post("/evidence")
    def evidence(
        request: Request,
        token: Annotated[str | None, Form()] = None,
        client_assertion: Annotated[str | None, Form()] = None,
        client_assertion_type: Annotated[str | None, Form()] = None,
        client_id: Annotated[str | None, Form()] = None,
    ) -> JSONResponse:
        """Export the evidence bundle for the chain behind a token.

        The bundle holds the token records along the chain, the signed delegation
        assertion for each hop, and the public keys involved. It holds **no
        access tokens**. Hand it to ``verifier/verify_chain.py`` together with
        keys obtained somewhere other than this server.

        Authorisation is the introspection rule: the client the token was issued
        to, one whose ``may_introspect_audiences`` names the resource the token is
        addressed to, or one flagged ``may_introspect``. Everyone else gets the same answer
        as for a token that does not exist, so the endpoint cannot be used to
        discover whose chain a token belongs to.

        Available for as long as the token record is retained, and complete for
        as long as it is available: ``TokenStore`` never discards a record that
        another was derived from. Records live in process memory and are dropped
        once expired and under capacity pressure, so an auditor who needs a
        bundle later should export it while the chain is live. That is the same
        missing persistence as the signing keys, and is recorded in
        docs/threat-model.md.
        """
        caller = _authenticate(request, client_assertion, client_assertion_type, client_id)

        record = _presented(token)
        if record is None or not caller.may_read(record.client_id, record.audience):
            if record is not None:
                audit.info("evidence_denied caller=%s owner=%s", caller.client_id, record.client_id)
            raise InvalidRequest("token is not valid", reason_code="evidence_not_available")

        try:
            bundle = build_bundle(
                record.jti, store=token_store, registry=registry, settings=settings
            )
        except EvidenceIncomplete as exc:
            raise ServerError("evidence_incomplete") from exc
        except KeyError as exc:
            # Discarded since it was looked up, to make room for another.
            raise InvalidRequest(
                "token is not valid", reason_code="evidence_not_available"
            ) from exc
        audit.info(
            "evidence_exported caller=%s jti=%s hops=%d",
            caller.client_id,
            record.jti,
            len(bundle["hops"]),
        )
        return JSONResponse(bundle, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})

    @app.api_route("/healthz", methods=_READ)
    def healthz(response: Response) -> dict[str, str | int]:
        response.headers["Cache-Control"] = "no-store"
        now = datetime.now(UTC)
        # Read-only on purpose: a health probe that purged the token store would
        # let anyone who can reach it destroy audit evidence.
        return {
            "status": "ok",
            "active_kid": keystore.active().kid,
            "published_keys": len(keystore.published(now)),
            "registered_clients": len(registry),
            "live_tokens": token_store.live_count(now),
            "recorded_hops": token_store.recorded_hops,
        }

    # The options that make the server refuse more. One that was meant to be on
    # and is not looks, from outside, exactly like one that is.
    enforced = [name for name in type(settings).model_fields if name.startswith("require_")]
    logger.info(
        "STS requires: %s; does not require: %s",
        " ".join(n.removeprefix("require_") for n in enforced if getattr(settings, n)) or "-",
        " ".join(n.removeprefix("require_") for n in enforced if not getattr(settings, n)) or "-",
    )
    logger.info(
        "STS ready: issuer=%s alg=%s active_kid=%s clients=%d audiences=%d pid=%s",
        settings.issuer,
        keystore.alg,
        keystore.active().kid,
        len(registry),
        len(settings.resource_audiences),
        os.getpid(),
    )
    return app


def _refusing_app(reason: str) -> ASGIApp:
    """An application that serves nothing, for a deployment that must not run.

    Raising at import is the obvious way to refuse, and under a process
    supervisor it does not work: ``uvicorn`` with several workers starts each
    one, watches it die on the exception, and starts another, for ever. The
    server never serves and never exits, and the only sign is a traceback
    scrolling past. Refusing to *serve* is what was meant. Every request, the
    health check included, gets the same 503, so an orchestrator sees an
    unhealthy instance; nothing is configured, no key is generated, and the
    reason is in the log once per worker.
    """
    configure_logging()
    logger.critical("STS is NOT serving, and will not until this is fixed: %s", reason)
    refusal = JSONResponse(
        {
            "error": "temporarily_unavailable",
            "error_description": "this server is misconfigured and is refusing to serve; "
            "the reason is in its log",
        },
        status_code=503,
        headers={"Cache-Control": "no-store"},
    )

    async def refuse(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        elif scope["type"] == "http":
            await refusal(scope, receive, send)

    return refuse


def _default_app() -> ASGIApp:
    try:
        _warn_if_multiprocess()
    except RuntimeError as misconfigured:
        return _refusing_app(str(misconfigured))
    configure_logging()
    try:
        settings = Settings()
        configure_logging(settings.log_level)
        for name, meant in unknown_variables().items():
            logger.warning(
                "%s is set and is not a setting of this server, so it does nothing%s",
                name,
                f"; did you mean {meant}?" if meant else "",
            )
        return create_app(settings)
    except (ValueError, SettingsError) as exc:
        # An operator's mistake, not a bug: say what it is, and exit. Raised as
        # it was, it arrived at the end of sixty lines of the framework's own
        # frames.
        raise SystemExit(f"STS cannot start: {explain(exc)}") from None


def __getattr__(name: str) -> ASGIApp:
    """``sts.app:app`` for ``uvicorn``, built on first use and not on import.

    Building it at import time meant that merely importing this module read the
    environment, created signing keys and logged a start-up line: a stray
    ``STS_*`` variable could break a test run that never touched the default app.
    """
    if name == "app":
        built = _default_app()
        globals()["app"] = built
        return built
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "CLIENT_CREDENTIALS_GRANT",
    "MAX_BODY_BYTES",
    "METADATA_PATH",
    "SUPPORTED_GRANT_TYPES",
    "TOKEN_EXCHANGE_GRANT",
    "app",  # noqa: F822 - provided lazily by __getattr__ above
    "configure_logging",
    "create_app",
]
