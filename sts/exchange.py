"""RFC 8693 Token Exchange — delegation with an auditable actor chain.

What this implements, and what it deliberately does not
------------------------------------------------------
**Delegation only. Impersonation is refused.** RFC 8693 §1.1 distinguishes the
two: under impersonation the issued token is indistinguishable from one the
subject obtained itself, and the acting party vanishes. That is the exact
property this project exists to prevent, so a request that asks for it
(``requested_token_type`` aiming at an impersonation token, or any request that
would drop ``act``) is rejected rather than quietly downgraded. See
``docs/adr/0005-delegation-only.md``.

**Who may exchange a token.** RFC 8693 does not say. Allowing any authenticated
client to exchange any valid token is a confused deputy: a client would be able
to turn someone else's token into authority for itself. A caller may exchange a
subject token only when:

* the token was issued to that caller (``client_id`` matches), or
* the token's ``aud`` names a resource the caller *serves*
  (``serves_audiences`` in the registry), which is the ordinary delegation shape
  — a service receives a token addressed to it and calls onward.

That second rule is the audience-to-client mapping review 0003 found missing.
Without it, `aud` is only a replay guard and cannot answer the question
delegation turns on. See ``docs/adr/0006-who-may-exchange.md``.

**Scope can only narrow.** The issued scope is bounded by the subject token's
scope *and* by what the acting client is registered for. Nothing is re-added.

**Every hop is proven.** RFC 8693 §4.1 leaves the ``act`` chain informational:
it records who acted, and nothing shows that each hop authorised the next. Here
an exchange also needs a delegation assertion signed by the party the chain says
must authorise it (``sts/delegation.py``, ADR 0007), unless the server has been
configured not to require one.

**Order of checks.** Everything that can be decided without the delegator's
signature is decided first, and the assertion is marked as used last, so a
request refused for an unrelated reason does not spend it. If the token then
cannot be issued, the caller in ``sts/app.py`` gives the assertion back.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .clients import Client, ClientRegistry
from .config import Settings
from .delegation import (
    DelegationAssertion,
    InvalidDelegation,
    consume_delegation_assertion,
    link_hash,
    verify_delegation_assertion,
)
from .dpop import InvalidDPoPProof
from .errors import (
    InvalidRequest,
    InvalidScope,
    InvalidSubjectToken,
    InvalidTarget,
    OAuthError,
    ServerError,
)
from .keystore import KeyStore
from .metadata import ACCESS_TOKEN_TYPE, JWT_TOKEN_TYPE
from .replay import JtiCache
from .scopes import split_scope
from .tokens import IssuedToken, TokenStore, lookup_token, not_before

#: Types this server accepts as a ``subject_token`` or ``actor_token``.
ACCEPTED_TOKEN_TYPES: frozenset[str] = frozenset({ACCESS_TOKEN_TYPE, JWT_TOKEN_TYPE})
#: Types this server will issue. Access tokens only, so the ``issued_token_type``
#: in the response is always truthful. Accepting the generic JWT type and then
#: answering ``access_token`` would be a small lie in a field RFC 8693 §2.2.1
#: makes required precisely so the client knows what it got.
ISSUABLE_TOKEN_TYPES: frozenset[str] = frozenset({ACCESS_TOKEN_TYPE})

#: Hard ceiling regardless of per-client configuration, so a registry mistake
#: cannot produce an unbounded chain.
MAX_CHAIN_DEPTH = 10


class TooManyHops(OAuthError):
    """The delegation chain would exceed the permitted depth."""

    def __init__(self, description: str) -> None:
        super().__init__(
            "invalid_request", description, status_code=400, reason_code="delegation_too_deep"
        )


@dataclass(frozen=True)
class ExchangeRequest:
    """The validated inputs of one exchange."""

    subject: IssuedToken
    actor: Client
    scope: frozenset[str]
    audience: str
    act_chain: dict[str, Any]
    depth: int
    #: Smallest max_depth any assertion in the chain permitted, carried forward.
    depth_limit: int | None = None
    #: The hop that authorised this exchange, when assertions are required.
    assertion: DelegationAssertion | None = None
    #: Chain hash for the token about to be issued.
    chain_hash: str | None = None
    #: Where the delegators so far allow this authority to go, carried forward.
    resource_limit: frozenset[str] | None = None


def _actor_chain_of(subject: IssuedToken) -> dict[str, Any] | None:
    """The ``act`` claim the subject token already carried, if any."""
    return subject.act_chain


def chain_depth(act: dict[str, Any] | None) -> int:
    """How many actors are recorded in an ``act`` chain."""
    depth = 0
    node = act
    while isinstance(node, dict):
        depth += 1
        node = node.get("act")
    return depth


def chain_actors(act: dict[str, Any] | None) -> list[str]:
    """Actor subjects, outermost (most recent) first."""
    actors: list[str] = []
    node = act
    while isinstance(node, dict):
        sub = node.get("sub")
        if isinstance(sub, str):
            actors.append(sub)
        node = node.get("act")
    return actors


def build_act_chain(actor_id: str, previous: dict[str, Any] | None) -> dict[str, Any]:
    """Nest a new actor over the existing chain, per RFC 8693 §4.1.

    The most recent actor is outermost. The previous chain is nested beneath it
    unchanged, so the whole history travels with the token.
    """
    node: dict[str, Any] = {"sub": actor_id}
    if previous is not None:
        node["act"] = previous
    return node


def _check_token_type(name: str, value: str | None, *, required: bool) -> None:
    if value is None:
        if required:
            raise InvalidRequest(f"{name} is required", reason_code=f"{name}_missing")
        return
    if value not in ACCEPTED_TOKEN_TYPES:
        raise InvalidRequest(
            f"{name} {value!r} is not supported; this server accepts "
            f"{sorted(ACCEPTED_TOKEN_TYPES)}",
            reason_code=f"{name}_unsupported",
        )


def _may_exchange(actor: Client, subject: IssuedToken) -> bool:
    """Whether ``actor`` is entitled to act on ``subject``. See ADR 0006."""
    if subject.client_id == actor.client_id:
        return True
    return subject.audience in actor.serves_audiences


def _narrow_scope(
    actor: Client,
    subject: IssuedToken,
    requested: str | None,
    assertion: DelegationAssertion | None = None,
) -> frozenset[str]:
    """Bound the issued scope by every ceiling that applies.

    Three of them, and scope may only ever narrow: what the subject token carries,
    what the acting client is registered for, and -- when a hop proof is required
    -- what the delegator actually delegated.
    """
    ceiling = subject.scope & actor.allowed_scopes
    if assertion is not None:
        ceiling &= assertion.scope
    if not ceiling:
        # Nothing survives all three ceilings: the delegator granted nothing this
        # client may hold on this token. Issuing a token with no scope would
        # extend the chain while authorising nothing, so it is refused.
        raise InvalidScope("no scope is left to delegate once every limit is applied")
    if requested is None:
        return ceiling
    if not requested.strip():
        raise InvalidScope("scope was supplied but empty; omit it to request the default")

    asked = split_scope(requested)
    if asked is None:
        raise InvalidScope("scope contains characters RFC 6749 s3.3 does not allow")
    if assertion is not None and (undelegated := asked - assertion.scope):
        # Its own message: the remedy is a different assertion, not a different
        # registration, and the caller holds the assertion it presented.
        raise InvalidScope(
            "requested scope exceeds what the delegation assertion grants: "
            f"{' '.join(sorted(undelegated))}",
            reason_code="scope_not_delegated",
        )
    excess = asked - ceiling
    if excess:
        raise InvalidScope(
            "requested scope exceeds what the subject token carries or what the acting "
            f"client may hold: {' '.join(sorted(excess))}"
        )
    return asked


def validate_exchange(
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
    settings: Settings,
    keystore: KeyStore,
    store: TokenStore,
    registry: ClientRegistry,
    now: datetime,
    delegation_assertion: str | None = None,
    jti_cache: JtiCache | None = None,
    dpop_jkt: str | None = None,
) -> ExchangeRequest:
    """Validate an RFC 8693 request, or raise an ``OAuthError``."""
    if not subject_token:
        raise InvalidRequest("subject_token is required", reason_code="subject_token_missing")
    _check_token_type("subject_token_type", subject_token_type, required=True)
    _check_token_type("actor_token_type", actor_token_type, required=actor_token is not None)
    if actor_token is None and actor_token_type is not None:
        # RFC 8693 s2.1: actor_token_type "MUST NOT be included otherwise".
        raise InvalidRequest(
            "actor_token_type was sent without an actor_token",
            reason_code="actor_token_type_without_token",
        )

    if requested_token_type is not None and requested_token_type not in ISSUABLE_TOKEN_TYPES:
        raise InvalidRequest(
            f"requested_token_type {requested_token_type!r} is not issued by this server; "
            "it issues delegated access tokens only (see ADR 0005)",
            reason_code="requested_token_type_unsupported",
        )

    subject = lookup_token(subject_token, settings=settings, keystore=keystore, store=store)
    # `store.is_active` walks the whole ancestry: a token derived from a revoked
    # or expired one is dead too. Checking only the token's own record here let a
    # child of a revoked root go on minting new tokens, while introspection
    # correctly reported that same child as inactive.
    if subject is not None:
        now = not_before(subject, now)
    if subject is None or not store.is_active(subject.jti, now):
        # Indistinguishable from a token that never existed.
        raise InvalidSubjectToken("subject_token is not valid")

    # A chain acts for its subject and through whoever holds the token. If
    # either has been switched off or has passed its end date, the chain stops
    # here. Without this only the *delegator* was looked at, so a chain went on
    # growing between two services after the identity it acted for had ended.
    for party in {subject.subject, subject.client_id}:
        registered = registry.get(party)
        if registered is None or not registered.usable_at(now):
            raise InvalidSubjectToken(
                "subject_token is not valid", reason_code="subject_party_inactive"
            )

    # Entitlement before anything else is said about the request. Checking the
    # actor token first gave a caller with no right to the subject token a
    # different answer for a live token than for a dead one.
    if not _may_exchange(actor, subject):
        # Deliberately the same answer as an invalid subject token: a caller must
        # not learn that a token exists but belongs to someone else.
        raise InvalidSubjectToken(
            "subject_token is not valid", reason_code="exchange_not_permitted"
        )

    # Sender constraint does not weaken down a chain. A token bound to a key was
    # obtained by a party that proved it held one; exchanging it for a bearer
    # token would hand everything after this hop to whoever copies that token.
    # Asked only of a caller already shown to be entitled to the subject token,
    # so the answer tells nobody else that the token is bound.
    if subject.dpop_jkt is not None and dpop_jkt is None:
        raise InvalidDPoPProof("dpop_required_by_chain")

    if actor_token is not None:
        # Supported only when it names the caller itself. Accepting an arbitrary
        # actor token would let a client nominate someone else as the actor,
        # which is the forgery the chain is supposed to prevent.
        presented = lookup_token(actor_token, settings=settings, keystore=keystore, store=store)
        if (
            presented is None
            or not store.is_active(presented.jti, now)
            or presented.client_id != actor.client_id
        ):
            raise InvalidRequest(
                "actor_token must be a valid token issued to the authenticated client",
                reason_code="actor_token_mismatch",
            )

    if not actor.usable_at(now):
        raise InvalidSubjectToken("subject_token is not valid", reason_code="actor_inactive")

    previous = _actor_chain_of(subject)
    depth = chain_depth(previous) + 1
    ceiling = min(actor.max_delegation_depth or 0, MAX_CHAIN_DEPTH)
    if actor.max_delegation_depth <= 0:
        raise TooManyHops(
            "the acting client may not receive a delegation (its max_delegation_depth is 0)"
        )
    if depth > ceiling:
        raise TooManyHops(
            f"the chain would be {depth} hops deep, above the limit of {ceiling} "
            "for the acting client"
        )

    # A client must not appear twice: a cycle would let two services pass a token
    # back and forth to keep extending it.
    actors = chain_actors(previous)
    if actor.client_id in actors:
        raise TooManyHops(
            f"{actor.client_id} already appears in the delegation chain; cycles are refused"
        )
    # The original subject reappearing as an actor further down its own chain is
    # the same cycle wearing a different hat: "agent acting on behalf of agent".
    # Only refused once the token has actually been delegated, so that a client
    # narrowing its own freshly issued token is still allowed.
    if previous is not None and actor.client_id == subject.subject:
        raise TooManyHops(
            f"{actor.client_id} is the subject of this delegated token and cannot also act on it"
        )

    # RFC 8693 s2.1 defines `resource` as a URI and `audience` as a logical name,
    # and allows both together. This server has one namespace of targets, the
    # configured resource identifiers, and accepts either parameter as naming
    # one of them - but not two different ones, to avoid guessing which wins.
    #
    # Resolved before the hop proof is looked at, so that a mistyped target does
    # not cost the delegator's single-use signature.
    if resource is not None and audience is not None and resource != audience:
        raise InvalidTarget(
            "resource and audience disagree; send only one", reason_code="target_ambiguous"
        )
    target = resource if resource is not None else audience
    allowed = tuple(settings.resource_audiences)
    if target is None:
        raise InvalidTarget(
            "an exchange must name the resource the new token is for; the subject "
            "token's audience is not reused",
            reason_code="target_missing",
        )
    if target not in allowed:
        raise InvalidTarget("unknown resource")
    # Opt-in tightening: when a client declares which audiences it may call, it is
    # held to that list. With no list written, any configured audience is
    # permitted, which is the behaviour before this existed -- so an existing
    # registry keeps working, and a careful one can be narrowed.
    strict = settings.require_audience_entitlements
    if not actor.may_target(target, strict=strict):
        raise InvalidTarget("unknown resource", reason_code="target_not_entitled")
    # A client exchanging a token it holds itself is asking for a token of its
    # own by another door, so the limit on that door applies as well. Without
    # this a client held to one resource reached any other in two requests.
    if subject.client_id == actor.client_id and not actor.may_request(target, strict=strict):
        raise InvalidTarget("unknown resource", reason_code="target_not_entitled")

    # --- the hop proof -------------------------------------------------------
    # Who must have signed is decided by the chain, never by the request: for the
    # first hop it is whoever the subject token was issued to; afterwards it is
    # the outermost actor already recorded.
    expected_delegator = actors[0] if actors else subject.client_id
    assertion: DelegationAssertion | None = None
    chain_hash: str | None = None
    depth_limit: int | None = None
    resource_limit: frozenset[str] | None = subject.resource_limit

    if settings.require_delegation_assertions:
        if jti_cache is None:
            raise ServerError("replay_cache_missing")
        assertion = verify_delegation_assertion(
            assertion=delegation_assertion,
            expected_delegator=expected_delegator,
            expected_delegatee=actor.client_id,
            expected_subject=subject.subject,
            expected_parent_hash=subject.chain_hash,
            expected_token_jti=subject.jti,
            target=target,
            registry=registry,
            settings=settings,
            now=now,
        )
        # The *smallest* cap in the chain wins. Comparing only against the newest
        # assertion let a later delegator widen what an earlier one allowed: an
        # agent signing max_depth=1 was overruled by the next hop signing 9.
        effective_cap = assertion.max_depth
        if subject.depth_limit is not None:
            effective_cap = min(effective_cap, subject.depth_limit)
        if depth > effective_cap:
            raise TooManyHops(
                f"the delegation assertions in this chain permit {effective_cap} "
                f"hops; this would be {depth}"
            )
        depth_limit = effective_cap
        chain_hash = link_hash(subject.chain_hash, assertion.raw)
        # Where the authority may go narrows down a chain as scope and depth do:
        # what an earlier delegator allowed, a later one cannot widen by saying
        # nothing. The assertion's own list was checked when it was verified.
        if assertion.resources is not None:
            resource_limit = (
                assertion.resources
                if resource_limit is None
                else resource_limit & assertion.resources
            )
    elif delegation_assertion is not None:
        # Refuse rather than ignore: silently discarding a proof the client went
        # to the trouble of producing is how a misconfiguration goes unnoticed.
        raise InvalidRequest(
            "this server is configured not to require delegation assertions and will "
            "not accept one",
            reason_code="delegation_not_configured",
        )

    if resource_limit is not None and target not in resource_limit:
        raise InvalidDelegation("delegation_resource_not_granted")

    granted = _narrow_scope(actor, subject, scope, assertion=assertion)

    # Last: everything about the request is acceptable, so now the assertion is
    # spent. A replay is refused here.
    if assertion is not None and jti_cache is not None:
        consume_delegation_assertion(assertion, jti_cache=jti_cache, settings=settings, now=now)

    return ExchangeRequest(
        subject=subject,
        actor=actor,
        scope=granted,
        audience=target,
        act_chain=build_act_chain(actor.client_id, previous),
        depth=depth,
        assertion=assertion,
        chain_hash=chain_hash,
        depth_limit=depth_limit,
        resource_limit=resource_limit,
    )
