"""Access token issuance, introspection and revocation.

Tokens are JWTs following RFC 9068 (the JWT profile for OAuth 2.0 access
tokens), signed with the STS's active key and verifiable by any resource server
using only the published JWKS.

Why a token store exists at all
-------------------------------
A self-contained JWT needs no server-side state to *verify*. It does need state
to **revoke** (RFC 7009) and to answer introspection (RFC 7662) truthfully. The
store holds one small record per issued token until it expires.

That store is bounded, and — applying the lesson from review 0002 before a
reviewer has to point it out again — bounded **per client as well as globally**,
so one client cannot exhaust it and take issuance down for everyone. Issuance
fails closed when a token cannot be recorded: issuing a token that could never
afterwards be revoked would be worse than refusing.

It is also the evidence store. The signed assertion behind a hop is part of the
record of the token that hop produced, and a record is never discarded while a
token derived from it is still recorded. Evidence therefore leaves from the
newest end of a chain, one whole hop at a time, and what is left always reaches
the root. A client cannot discard a hop that another client signed by asking for
tokens of its own, and every hop that is discarded is named in the audit log
(ADR 0015).
"""

from __future__ import annotations

import logging
import threading
import uuid
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from joserfc import jwt

from .clients import Client
from .config import SUPPORTED_SIGNING_ALGS, Settings
from .errors import InvalidScope, InvalidSubjectToken, InvalidTarget, TemporarilyUnavailable
from .expiry import ExpiryQueue
from .keystore import KeyStore
from .scopes import split_scope

audit = logging.getLogger("sts.audit")

#: RFC 9068 §2.1: the media type that distinguishes an access token from any
#: other JWT. Phase 1b refuses this value in a *client assertion* for exactly
#: this reason -- without the distinction the two are interchangeable.
ACCESS_TOKEN_TYP = "at+jwt"  # noqa: S105

#: Defaults, mirroring the replay cache.
DEFAULT_MAX_TOKENS = 50_000
DEFAULT_MAX_TOKENS_PER_CLIENT = 2_000


class TokenStoreFull(RuntimeError):
    """A token could not be recorded, so it could never be revoked."""


@dataclass(frozen=True)
class IssuedToken:
    """What the server remembers about a token it issued."""

    jti: str
    client_id: str
    subject: str
    audience: str
    scope: frozenset[str]
    issued_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None
    #: RFC 8693 §4.1 actor chain, most recent actor outermost. ``None`` for a
    #: token obtained directly rather than through an exchange.
    act_chain: dict[str, Any] | None = None
    #: Hash linking this token to the delegation assertion that authorised it and
    #: to every hop before it. ``None`` for a token obtained directly.
    chain_hash: str | None = None
    #: The smallest ``max_depth`` any assertion in this chain permitted. Carried
    #: forward so a later delegator cannot widen what an earlier one allowed.
    depth_limit: int | None = None
    #: RFC 7638 thumbprint of the DPoP key this token is bound to (RFC 9449
    #: s6.1), or ``None`` for a bearer token.
    dpop_jkt: str | None = None
    #: The resources every delegator so far allowed this authority to reach,
    #: intersected. ``None`` while no delegator has named any. Carried forward
    #: like the depth limit, and for the same reason.
    resource_limit: frozenset[str] | None = None
    #: The ``jti`` this token was derived from, for a token obtained by exchange.
    #: Revocation is checked along this link, so revoking a token also withdraws
    #: everything delegated from it -- without it, revoking the token at the root
    #: of a chain left every downstream token usable, which would make an
    #: "auditable chain" one that cannot actually be withdrawn.
    parent_jti: str | None = None
    #: The delegation assertion that authorised this token, exactly as presented,
    #: and who signed it. ``None`` for a token obtained directly.
    assertion: str | None = None
    delegator: str | None = None

    def is_active_at(self, now: datetime) -> bool:
        return self.revoked_at is None and self.expires_at > now

    @property
    def signed_by_another(self) -> bool:
        """Whether this is evidence that another client handed authority to the
        one holding it, and so not only the holder's to give up."""
        return self.assertion is not None and self.delegator != self.client_id


@dataclass
class _Holding:
    """One client's records, as far as its quota is concerned.

    A record is in one of these queues, or in none if it is an expired ancestor.
    """

    #: Records that count against the quota.
    counted: int = 0
    #: Records nothing was derived from and no other client signed for: tokens
    #: the client asked for itself. Once expired they prove nothing about
    #: anybody else, and are the first to go.
    own: ExpiryQueue[str] = field(default_factory=ExpiryQueue)
    #: Hops another client signed, that nothing was derived from.
    signed: ExpiryQueue[str] = field(default_factory=ExpiryQueue)
    #: The same, expired, and no longer counted against the quota. These and
    #: ``signed`` together have a limit of their own.
    evidence: ExpiryQueue[str] = field(default_factory=ExpiryQueue)
    #: Records something still recorded was derived from. Once expired they are
    #: kept only as part of somebody's chain, and stop counting.
    ancestors: ExpiryQueue[str] = field(default_factory=ExpiryQueue)


class TokenStore:
    """Bounded, in-memory record of issued tokens, and the evidence behind them.

    **What is discarded, and when.** Nothing, while there is room. When a client
    is at its quota, the longest-expired of the tokens it asked for itself goes.
    When the whole store is full, the longest-expired such token of any client
    goes, and a hop only when there is none. A record that is not expired is
    never discarded: the request is refused instead.

    **A hop another client signed is not discarded to make room for its holder's
    own tokens.** The holder is the one whose conduct the hop is evidence of, and
    could otherwise erase it by asking for tokens. Once expired, such hops stop
    counting against the quota when the client needs the room. They cannot be
    kept without a limit, or one client would fill the store and push out
    everybody's: a client holds as many as its quota, besides the ones others
    were derived from, and it is receiving one more, and nothing else, that
    makes the longest-expired go.

    **A record with recorded descendants is not discarded.** It is part of their
    evidence, and they may belong to somebody else: whoever started a chain could
    otherwise erase its beginning by requesting tokens until their own quota was
    full. Such a record stops counting against its own client's quota once it
    has expired, or a client that delegates a lot would fill its quota with
    records it cannot get rid of. It is held by the records derived from it,
    which are limited, for the clients that hold them. So what a client can keep
    in here is its quota, as many hops again, and the ancestors of both; and,
    until it is next handed a hop, those of its hops that were ancestors until
    other clients' records went.

    :param max_tokens: everything recorded, by all clients.
    :param max_tokens_per_client: a client's unexpired records and its own
        expired tokens; and, separately, the hops others signed for it that
        nothing was derived from.
    """

    def __init__(
        self,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        max_tokens_per_client: int = DEFAULT_MAX_TOKENS_PER_CLIENT,
    ) -> None:
        if max_tokens < 1:
            raise ValueError("max_tokens must be at least 1")
        if max_tokens_per_client < 1:
            raise ValueError("max_tokens_per_client must be at least 1")
        self._max = max_tokens
        self._max_per_client = min(max_tokens_per_client, max_tokens)
        self._tokens: dict[str, IssuedToken] = {}
        self._holdings: dict[str, _Holding] = {}
        #: Every client's ``own``, and every client's ``signed`` and ``evidence``.
        self._own: ExpiryQueue[str] = ExpiryQueue()
        self._signed: ExpiryQueue[str] = ExpiryQueue()
        #: How many recorded tokens were derived directly from this one.
        self._children: dict[str, int] = {}
        #: Expired ancestors and expired hops, which no longer count against
        #: anybody's quota.
        self._uncounted: set[str] = set()
        #: Hops discarded by the request in progress, and why.
        self._discarded: list[tuple[IssuedToken, str]] = []
        self._hops = 0
        self._lock = threading.Lock()

    def __len__(self) -> int:
        with self._lock:
            return len(self._tokens)

    @property
    def max_tokens_per_client(self) -> int:
        return self._max_per_client

    @property
    def recorded_hops(self) -> int:
        """How many records carry the assertion that authorised them."""
        with self._lock:
            return self._hops

    def count_for(self, client_id: str) -> int:
        with self._lock:
            holding = self._holdings.get(client_id)
            return holding.counted if holding else 0

    def live_count(self, now: datetime | None = None) -> int:
        """How many recorded tokens are unexpired and unrevoked. Read-only."""
        now = now or datetime.now(UTC)
        with self._lock:
            return sum(1 for record_ in self._tokens.values() if record_.is_active_at(now))

    def _became_an_end_locked(self, record_: IssuedToken) -> None:
        """Nothing recorded is derived from this one any more, or yet."""
        holding = self._holdings.setdefault(record_.client_id, _Holding())
        holding.ancestors.remove(record_.jti)
        if record_.signed_by_another:
            holding.signed.add(record_.jti, record_.expires_at)
            self._signed.add(record_.jti, record_.expires_at)
        else:
            holding.own.add(record_.jti, record_.expires_at)
            self._own.add(record_.jti, record_.expires_at)
        if record_.jti in self._uncounted:
            self._uncounted.discard(record_.jti)
            holding.counted += 1

    def _is_no_end_locked(self, record_: IssuedToken) -> _Holding:
        """Take it out of every queue it could be discarded from."""
        holding = self._holdings[record_.client_id]
        for queue in (holding.own, holding.signed, holding.evidence, self._own, self._signed):
            queue.remove(record_.jti)
        return holding

    def _became_an_ancestor_locked(self, record_: IssuedToken) -> None:
        holding = self._is_no_end_locked(record_)
        # One that no longer counts was expired, by a clock that has been set
        # back since. It is not to stop counting a second time.
        if record_.jti not in self._uncounted:
            holding.ancestors.add(record_.jti, record_.expires_at)

    def _drop_locked(self, jti: str, reason: str) -> None:
        record_ = self._tokens.pop(jti)
        holding = self._is_no_end_locked(record_)
        if jti in self._uncounted:
            self._uncounted.discard(jti)
        else:
            holding.counted -= 1
        if record_.assertion is not None:
            self._hops -= 1
            self._discarded.append((record_, reason))
        parent = self._tokens.get(record_.parent_jti) if record_.parent_jti else None
        if parent is not None:
            self._children[parent.jti] -= 1
            if not self._children[parent.jti]:
                del self._children[parent.jti]
                self._became_an_end_locked(parent)
        if not holding.counted and not len(holding.ancestors) and not len(holding.evidence):
            del self._holdings[record_.client_id]

    def _make_room_locked(self, token: IssuedToken) -> None:
        """Discard as little as will let one more record in, or raise.

        The client's own first: what it gives up may be all the store needs.
        Then again after each record the whole store gives up, because that one
        may have been the last thing holding an ancestor of the client's, which
        counts against the client once more and can itself go.

        A hop for a client that has as many as it may hold costs that client its
        oldest in any case, so in a full store that one goes, and nobody else's.
        """
        client_id, now = token.client_id, token.issued_at
        while True:
            self._make_room_in_quota_locked(client_id, now)
            holding = self._holdings.get(client_id)
            if len(self._tokens) >= self._max and token.signed_by_another and holding:
                self._make_place_for_hops_locked(holding, now, coming=1)
            if len(self._tokens) < self._max:
                return
            jti = self._own.pop_expired(now)
            if jti is None:
                jti = self._signed.pop_expired(now)
            if jti is None:
                raise TokenStoreFull(
                    f"token store holds {len(self._tokens)} unexpired tokens (limit {self._max})"
                )
            self._drop_locked(jti, "store_full")

    def _make_room_in_quota_locked(self, client_id: str, now: datetime) -> None:
        holding = self._holdings.get(client_id)
        if holding is None:
            return
        while holding.counted >= self._max_per_client:
            self._stop_counting_locked(holding, now)
            if holding.counted < self._max_per_client:
                return
            if (jti := holding.own.pop_expired(now)) is None:
                raise TokenStoreFull(
                    f"client {client_id!r} holds {holding.counted} unexpired tokens "
                    f"(per-client limit {self._max_per_client})"
                )
            self._drop_locked(jti, "client_quota")

    def _stop_counting_locked(self, holding: _Holding, now: datetime) -> None:
        """Take out of a client's quota what has expired and is not only its own."""
        while (jti := holding.ancestors.pop_expired(now)) is not None:
            self._uncounted.add(jti)
            holding.counted -= 1
        while (jti := holding.signed.pop_expired(now)) is not None:
            self._uncounted.add(jti)
            holding.counted -= 1
            holding.evidence.add(jti, self._tokens[jti].expires_at)

    def _make_place_for_hops_locked(
        self, holding: _Holding, now: datetime, *, coming: int = 0
    ) -> None:
        """Hold a client that is being handed a hop to its limit of them.

        Here and not when it needs room for something else, or its own requests
        would decide when the older ones go.
        """
        while len(holding.signed) + len(holding.evidence) + coming > self._max_per_client:
            self._stop_counting_locked(holding, now)
            if (jti := holding.evidence.pop_expired(now)) is None:
                return
            self._drop_locked(jti, "newer_hops")

    def record(self, token: IssuedToken) -> None:
        """Record a token, or raise :class:`TokenStoreFull`.

        Whichever it is, the hops discarded on the way are written to the audit
        log: after this, the log is all this server still says about them.
        """
        try:
            with self._lock:
                try:
                    self._record_locked(token)
                finally:
                    discarded, self._discarded = self._discarded, []
        finally:
            for hop, reason in discarded:
                audit.info(
                    "evidence_discarded jti=%s chain_hash=%s delegator=%s client_id=%s "
                    "reason=%s for_client=%s",
                    hop.jti,
                    hop.chain_hash,
                    hop.delegator,
                    hop.client_id,
                    reason,
                    token.client_id,
                )

    def _record_locked(self, token: IssuedToken) -> None:
        if token.jti in self._tokens:
            raise TokenStoreFull(f"duplicate jti {token.jti!r}")
        self._make_room_locked(token)
        parent = None
        if token.parent_jti is not None:
            parent = self._tokens.get(token.parent_jti)
            if parent is None:
                raise TokenStoreFull(
                    f"{token.jti!r} was derived from {token.parent_jti!r}, which is no "
                    "longer recorded; its chain could not be shown to anybody"
                )

        self._tokens[token.jti] = token
        self._hops += token.assertion is not None
        self._became_an_end_locked(token)
        self._holdings[token.client_id].counted += 1
        if parent is not None:
            if parent.jti not in self._children:
                self._became_an_ancestor_locked(parent)
            self._children[parent.jti] = self._children.get(parent.jti, 0) + 1
        if token.signed_by_another:
            self._make_place_for_hops_locked(self._holdings[token.client_id], token.issued_at)

    def get(self, jti: str) -> IssuedToken | None:
        with self._lock:
            return self._tokens.get(jti)

    def is_active(self, jti: str, now: datetime) -> bool:
        """Whether this token *and every token it was derived from* is still live.

        A delegated token carries no more authority than the token it came from,
        so revoking an ancestor withdraws the whole subtree. Fails closed: a
        missing ancestor counts as inactive.
        """
        with self._lock:
            seen: set[str] = set()
            current = self._tokens.get(jti)
            while current is not None:
                if current.jti in seen:
                    # Impossible via issuance, but a loop must not hang a request.
                    return False
                seen.add(current.jti)
                if not current.is_active_at(now):
                    return False
                if current.parent_jti is None:
                    return True
                current = self._tokens.get(current.parent_jti)
            return False

    def revoke(self, jti: str, now: datetime | None = None) -> bool:
        """Mark a token revoked. Returns whether anything changed."""
        now = now or datetime.now(UTC)
        with self._lock:
            record_ = self._tokens.get(jti)
            if record_ is None or record_.revoked_at is not None:
                return False
            self._tokens[jti] = replace(record_, revoked_at=now)
            return True


def resolve_scope(client: Client, requested: str | None) -> frozenset[str]:
    """Narrow the requested scope against what the client is allowed.

    An absent ``scope`` grants everything the client is registered for, which is
    what RFC 6749 §3.3 permits when the server defines a default.
    """
    if requested is None:
        # RFC 6749 §3.3 permits a server default only when the parameter is
        # *omitted*. An empty string is a client that computed an empty set, and
        # answering it with the full entitlement is the opposite of what it asked.
        return client.allowed_scopes
    if not requested.strip():
        raise InvalidScope("scope was supplied but empty; omit it to request the default")

    granted = split_scope(requested)
    if granted is None:
        raise InvalidScope("scope contains characters RFC 6749 s3.3 does not allow")
    unknown = granted - client.allowed_scopes
    if unknown:
        # Names the scopes, not the client's full entitlement: a client already
        # knows what it asked for, and should not learn what else exists.
        raise InvalidScope(f"scope not permitted for this client: {' '.join(sorted(unknown))}")
    return granted


def resolve_audience(settings: Settings, resource: str | None) -> str:
    """Pick the token's ``aud`` from the RFC 8707 ``resource`` parameter.

    RFC 9068 requires ``aud``, and a token with an audience the resource server
    does not recognise is a token that can be replayed at the wrong service. The
    server therefore refuses to guess.
    """
    allowed = tuple(settings.resource_audiences)
    if not allowed:
        raise InvalidTarget(
            "this authorization server has no resource audiences configured, so it "
            "cannot issue an access token; set STS_RESOURCE_AUDIENCES",
            reason_code="target_none_configured",
        )
    if resource is None:
        if len(allowed) == 1:
            return allowed[0]
        raise InvalidTarget(
            "the resource parameter is required because this server serves more than "
            "one resource audience",
            reason_code="target_missing",
        )
    if resource not in allowed:
        raise InvalidTarget("unknown resource")
    return resource


def _sign(
    *,
    settings: Settings,
    keystore: KeyStore,
    record_: IssuedToken,
) -> str:
    """Sign the JWT for an already-recorded token."""
    # One lock acquisition: kid, alg and key must come from the same instant.
    signing = keystore.signing_material()
    claims: dict[str, Any] = {
        "iss": settings.issuer,
        "sub": record_.subject,
        "aud": record_.audience,
        "client_id": record_.client_id,
        "iat": int(record_.issued_at.timestamp()),
        "exp": int(record_.expires_at.timestamp()),
        "jti": record_.jti,
    }
    if record_.scope:
        claims["scope"] = " ".join(sorted(record_.scope))
    if record_.act_chain is not None:
        claims["act"] = record_.act_chain
    if record_.dpop_jkt is not None:
        # RFC 9449 s6.1. With this in it the token is no longer a bearer token:
        # a resource server has to see a proof made with this key.
        claims["cnf"] = {"jkt": record_.dpop_jkt}
    if record_.chain_hash is not None:
        # Not a standard claim. It lets a resource server hand the verifier an
        # exact chain to check, instead of trusting this server's summary of it.
        claims["chain_hash"] = record_.chain_hash
    return jwt.encode(
        {"alg": signing.alg, "kid": signing.kid, "typ": ACCESS_TOKEN_TYP},
        claims,
        signing.private_key,
    )


def not_before(subject: IssuedToken, now: datetime) -> datetime:
    """The current time for a request about this token.

    A clock that is corrected can go backwards, and then the token was issued
    later than "now". A token derived from it at that moment would be recorded
    as older than its parent, and evidence that says so does not verify.
    """
    return max(now, subject.issued_at)


def issue_exchanged_token(
    *,
    settings: Settings,
    keystore: KeyStore,
    store: TokenStore,
    subject: IssuedToken,
    actor_client_id: str,
    act_chain: dict[str, Any],
    scope: frozenset[str],
    audience: str,
    chain_hash: str | None = None,
    depth_limit: int | None = None,
    resource_limit: frozenset[str] | None = None,
    dpop_jkt: str | None = None,
    assertion: str | None = None,
    delegator: str | None = None,
    now: datetime | None = None,
) -> tuple[str, IssuedToken]:
    """Mint a delegated token: the subject is preserved, the actor is recorded.

    ``sub`` stays the original subject -- that is what makes this delegation and
    not a fresh token for the actor -- while ``act`` names who is acting. The
    ``client_id`` is the *acting* client, because that is who authenticated.
    """
    now = not_before(subject, now or datetime.now(UTC))
    expires_at = now + timedelta(seconds=settings.access_token_ttl_seconds)
    # Never outlive the token it was derived from: a chain must not be a way to
    # extend a credential's life indefinitely.
    expires_at = min(expires_at, subject.expires_at)
    if expires_at <= now:
        raise InvalidSubjectToken("subject_token is not valid")

    record_ = IssuedToken(
        jti=str(uuid.uuid4()),
        client_id=actor_client_id,
        subject=subject.subject,
        audience=audience,
        scope=frozenset(scope),
        issued_at=now,
        expires_at=expires_at,
        act_chain=act_chain,
        chain_hash=chain_hash,
        depth_limit=depth_limit,
        resource_limit=resource_limit,
        dpop_jkt=dpop_jkt,
        parent_jti=subject.jti,
        assertion=assertion,
        delegator=delegator,
    )
    try:
        store.record(record_)
    except TokenStoreFull as exc:
        raise TemporarilyUnavailable("token_store_full") from exc

    return _sign(settings=settings, keystore=keystore, record_=record_), record_


def issue_access_token(
    *,
    settings: Settings,
    keystore: KeyStore,
    store: TokenStore,
    client: Client,
    scope: frozenset[str],
    audience: str,
    dpop_jkt: str | None = None,
    now: datetime | None = None,
) -> tuple[str, IssuedToken]:
    """Mint and record an RFC 9068 access token."""
    now = now or datetime.now(UTC)
    expires_at = now + timedelta(seconds=settings.access_token_ttl_seconds)
    jti = str(uuid.uuid4())

    record_ = IssuedToken(
        jti=jti,
        client_id=client.client_id,
        # RFC 9068 §2.2: with no resource owner, sub identifies the client.
        subject=client.client_id,
        audience=audience,
        scope=frozenset(scope),
        issued_at=now,
        expires_at=expires_at,
        dpop_jkt=dpop_jkt,
    )

    # Recorded before the token exists on the wire: a token that cannot be
    # tracked cannot be revoked, and must therefore not be issued.
    try:
        store.record(record_)
    except TokenStoreFull as exc:
        raise TemporarilyUnavailable("token_store_full") from exc

    return _sign(settings=settings, keystore=keystore, record_=record_), record_


def lookup_token(
    token: str,
    *,
    settings: Settings,
    keystore: KeyStore,
    store: TokenStore,
) -> IssuedToken | None:
    """Resolve a presented token to its record, or ``None``.

    Verifies the signature against the STS's own published keys before trusting
    any claim in it, then looks the ``jti`` up. A token this server did not sign,
    or whose record has expired out of the store, resolves to ``None``.
    """
    if not token:
        return None

    # Verified against every key still remembered, not only the published ones.
    # A key that has left the JWKS -- retired, or evicted by the publication cap
    # -- still signed the tokens it signed, and those must stay introspectable
    # and revocable until they expire. Verifying only against published keys made
    # them silently report inactive while remaining unrevoked.
    try:
        decoded = jwt.decode(
            token,
            keystore.all_known_key_set(),
            algorithms=list(SUPPORTED_SIGNING_ALGS),
        )
    except Exception:  # noqa: BLE001 - anything unverifiable is simply not ours
        return None

    # RFC 9068 §2.1: only an access token may be introspected as one. From Phase 3
    # this server signs other JWTs too, and without this check they would be
    # interchangeable.
    if decoded.header.get("typ") != ACCESS_TOKEN_TYP:
        return None

    claims = decoded.claims
    if claims.get("iss") != settings.issuer:
        return None
    jti = claims.get("jti")
    if not isinstance(jti, str):
        return None
    return store.get(jti)


def introspection_response(
    record_: IssuedToken | None,
    *,
    settings: Settings,
    store: TokenStore,
    now: datetime | None = None,
) -> dict[str, object]:
    """Build an RFC 7662 §2.2 response.

    An inactive token yields ``{"active": false}`` and nothing else, as RFC 7662
    §2.2 recommends; §4 explains how extra detail turns introspection into an
    oracle.
    """
    now = now or datetime.now(UTC)
    # Checked along the parent chain, not just on this record: a token derived
    # from a revoked one is not active, whatever its own state says.
    if record_ is None or not store.is_active(record_.jti, now):
        return {"active": False}
    return (
        {
            "active": True,
            "scope": " ".join(sorted(record_.scope)),
            "client_id": record_.client_id,
            # RFC 9449 s6.2: for a bound token this MUST be DPoP.
            "token_type": "DPoP" if record_.dpop_jkt else "Bearer",
            "exp": int(record_.expires_at.timestamp()),
            "iat": int(record_.issued_at.timestamp()),
            "sub": record_.subject,
            "aud": record_.audience,
            "iss": settings.issuer,
            "jti": record_.jti,
        }
        | ({"act": record_.act_chain} if record_.act_chain is not None else {})
        | ({"chain_hash": record_.chain_hash} if record_.chain_hash is not None else {})
        # RFC 9449 s6.2: the resource server checks the binding itself, with this.
        | ({"cnf": {"jkt": record_.dpop_jkt}} if record_.dpop_jkt is not None else {})
    )
