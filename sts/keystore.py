"""Signing key management and JWKS publication.

Key states
----------
``PENDING``   published in the JWKS but **not** signing yet. A new key waits here
              for at least the JWKS cache lifetime, so that verifiers holding a
              cached copy learn the new ``kid`` before any token uses it.
``ACTIVE``    signs new tokens, published. Exactly one at any time.
``RETIRING``  no longer signs, still published until ``retiring_until``, so
              tokens issued before rotation stay verifiable.
``RETIRED``   not published.

Why staged rotation
-------------------
Promoting a brand-new key straight to ACTIVE is the classic JWKS rotation bug: a
relying party that fetched the JWKS a minute ago has no entry for the new ``kid``
and rejects perfectly valid tokens until its cache expires. ``publish_next()``
then ``promote_next()`` separates "the world can learn about this key" from "this
key signs things". ``rotate_immediately()`` exists for bootstrap and tests and
says plainly that it is unsafe against cached verifiers.

Key ids are RFC 7638 JWK thumbprints, so a ``kid`` is derived from the public key
rather than assigned. Two parties can therefore compute the same ``kid`` for the
same key independently.

Security note
-------------
Private key material lives in process memory only and never leaves this module:
``KeyRecord`` snapshots carry a **public-only** key object, and only
``signing_key()`` and ``signing_material()`` return private material. There is
deliberately no persistence.
See ``docs/threat-model.md`` for what that costs, including the fact that running
more than one worker process gives each worker a different key.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from joserfc.jwk import ECKey, KeySet, RSAKey, import_key

from .config import SUPPORTED_SIGNING_ALGS

#: JWK members that carry private key material, per RFC 7517/7518. Any of these
#: appearing in published JWKS output is a critical defect.
PRIVATE_JWK_MEMBERS: frozenset[str] = frozenset(
    {"d", "p", "q", "dp", "dq", "qi", "k", "oth", "r", "t"}
)

_RSA_KEY_SIZE = 2048

#: Upper bound on how many keys the JWKS may carry: the active key, a staged
#: successor, and two predecessors still inside their grace period. Without a
#: cap, frequent rotation grows the document without bound, which both slows
#: every verifier (it may try each key in turn) and makes the endpoint a cheap
#: amplification target.
DEFAULT_MAX_PUBLISHED_KEYS = 4

#: How many already-retired keys are remembered, so ``get()`` can still explain a
#: recently seen ``kid``. Bounds memory under frequent rotation.
_RETIRED_HISTORY = 16

AnyKey = ECKey | RSAKey


class KeyStatus(StrEnum):
    PENDING = "pending"
    ACTIVE = "active"
    RETIRING = "retiring"
    RETIRED = "retired"


#: Statuses whose keys belong in the public JWKS, subject to ``retiring_until``.
PUBLISHED_STATUSES: frozenset[KeyStatus] = frozenset(
    {KeyStatus.PENDING, KeyStatus.ACTIVE, KeyStatus.RETIRING}
)


class KeyStoreError(RuntimeError):
    """Raised when the key store is in a state that cannot satisfy a request."""


class UnsupportedAlgorithmError(ValueError):
    """Raised for a configuration error: an algorithm this STS will not use."""


@dataclass(frozen=True)
class KeyRecord:
    """An immutable snapshot of one key's state.

    ``key`` is public-only. Callers cannot mutate store state through a snapshot,
    and cannot extract private material from one either.
    """

    kid: str
    alg: str
    status: KeyStatus
    created_at: datetime
    retiring_until: datetime | None
    key: AnyKey = field(repr=False, compare=False)

    def public_jwk(self) -> dict[str, Any]:
        """The public JWK for this key, with ``kid``, ``use`` and ``alg`` set."""
        jwk = self.key.as_dict(private=False)
        jwk["kid"] = self.kid
        jwk["use"] = "sig"
        jwk["alg"] = self.alg
        return jwk

    def is_published_at(self, now: datetime) -> bool:
        """Whether this key belongs in the JWKS at ``now``."""
        if self.status not in PUBLISHED_STATUSES:
            return False
        if self.status is KeyStatus.RETIRING and self.retiring_until is not None:
            return self.retiring_until > now
        return True


@dataclass(frozen=True)
class SigningMaterial:
    """Everything needed to sign one token, read atomically."""

    kid: str
    alg: str
    private_key: AnyKey = field(repr=False)


@dataclass(frozen=True)
class StoreView:
    """A consistent view of the store, taken under a single lock acquisition.

    Reading ``active()`` and ``published()`` separately is racy by construction:
    a rotation between the two calls can demote the key the first call returned.
    The invariant "the active key is published" holds at an *instant*, so testing
    or acting on it needs an instant, not two.
    """

    active: KeyRecord
    published: tuple[KeyRecord, ...]


@dataclass
class _Entry:
    """Mutable internal state. Only ever touched while holding the store lock."""

    kid: str
    alg: str
    status: KeyStatus
    created_at: datetime
    private_key: AnyKey
    public_key: AnyKey
    retiring_until: datetime | None = None
    #: When this key started signing. ``None`` until it has.
    activated_at: datetime | None = None

    def snapshot(self) -> KeyRecord:
        return KeyRecord(
            kid=self.kid,
            alg=self.alg,
            status=self.status,
            created_at=self.created_at,
            retiring_until=self.retiring_until,
            key=self.public_key,
        )


def _require_aware(now: datetime, label: str = "now") -> datetime:
    if now.tzinfo is None or now.tzinfo.utcoffset(now) is None:
        raise ValueError(f"{label} must be timezone-aware; got a naive datetime")
    return now


def _generate(alg: str) -> AnyKey:
    """Create a fresh key pair for ``alg``, with ``kid`` set to its RFC 7638 thumbprint."""
    if alg == "ES256":
        return ECKey.generate_key("P-256", parameters={"use": "sig"}, auto_kid=True)
    if alg == "RS256":
        return RSAKey.generate_key(_RSA_KEY_SIZE, parameters={"use": "sig"}, auto_kid=True)
    raise UnsupportedAlgorithmError(f"unsupported signing algorithm {alg!r}")


def _public_only(private: AnyKey, kid: str, alg: str) -> AnyKey:
    """Re-import the public half of ``private`` as a key with no private material."""
    jwk = private.as_dict(private=False)
    jwk["kid"] = kid
    jwk["use"] = "sig"
    jwk["alg"] = alg
    public = import_key(jwk)
    if public.is_private:
        raise KeyStoreError("failed to derive a public-only key")
    return public  # type: ignore[return-value]


class KeyStore:
    """In-memory signing key store with staged rotation.

    Thread-safe: rotation mutates several entries at once, and FastAPI may serve
    requests from multiple threads.
    """

    def __init__(
        self,
        alg: str = "ES256",
        retirement_grace_seconds: int = 3600,
        max_published_keys: int = DEFAULT_MAX_PUBLISHED_KEYS,
    ) -> None:
        if alg not in SUPPORTED_SIGNING_ALGS:
            raise UnsupportedAlgorithmError(f"unsupported signing algorithm {alg!r}")
        if retirement_grace_seconds <= 0:
            raise ValueError("retirement_grace_seconds must be positive")
        if max_published_keys < 2:
            raise ValueError(
                "max_published_keys must be at least 2 (one active plus one staged or retiring)"
            )
        self._alg = alg
        self._grace = timedelta(seconds=retirement_grace_seconds)
        self._max_published = max_published_keys
        self._entries: dict[str, _Entry] = {}
        self._lock = threading.RLock()
        # Bootstrap: the very first key has nothing to stage behind, because no
        # verifier can hold a cached JWKS for a server that has not served one.
        self.rotate_immediately()

    @property
    def alg(self) -> str:
        return self._alg

    def _new_entry_locked(self, status: KeyStatus, now: datetime | None = None) -> _Entry:
        private = _generate(self._alg)
        kid = private.thumbprint()
        if kid in self._entries:
            # Identical key material generated twice should be impossible;
            # failing loudly beats overwriting a key in use.
            raise KeyStoreError(f"key with kid {kid!r} already exists")
        entry = _Entry(
            kid=kid,
            alg=self._alg,
            status=status,
            # Taken after generation, which for RSA is slow, so the timestamp
            # reflects when the key entered the store rather than when work began.
            created_at=now or datetime.now(UTC),
            private_key=private,
            public_key=_public_only(private, kid, self._alg),
        )
        self._entries[kid] = entry
        return entry

    def _enforce_cap_locked(self) -> None:
        """Retire the oldest RETIRING keys so the JWKS stays bounded.

        The active and staged keys are never evicted. Only keys that are already
        on their way out lose their remaining grace, so the worst case is that a
        token signed by a very old key stops verifying slightly early -- which is
        strictly better than an unbounded JWKS.
        """
        published = [e for e in self._entries.values() if e.status in PUBLISHED_STATUSES]
        excess = len(published) - self._max_published
        if excess > 0:
            oldest_first = sorted(
                (e for e in published if e.status is KeyStatus.RETIRING),
                key=lambda e: e.created_at,
            )
            for entry in oldest_first[:excess]:
                entry.status = KeyStatus.RETIRED
                entry.retiring_until = None

        # Bound memory too: retired entries are kept only so that get() can still
        # explain a recently seen kid.
        retired = sorted(
            (e for e in self._entries.values() if e.status is KeyStatus.RETIRED),
            key=lambda e: e.created_at,
        )
        for entry in retired[: max(0, len(retired) - _RETIRED_HISTORY)]:
            del self._entries[entry.kid]

    def publish_next(self) -> KeyRecord:
        """Generate a key and publish it as PENDING, without signing anything yet."""
        with self._lock:
            return self._publish_next_locked().snapshot()

    def _publish_next_locked(self, now: datetime | None = None) -> _Entry:
        if any(e.status is KeyStatus.PENDING for e in self._entries.values()):
            raise KeyStoreError("a pending key already exists; promote or retire it first")
        entry = self._new_entry_locked(KeyStatus.PENDING, now)
        # The published set grows here too, so the cap is applied here too.
        self._enforce_cap_locked()
        return entry

    def promote_next(self, now: datetime | None = None) -> KeyRecord:
        """Promote the PENDING key to ACTIVE and demote the current ACTIVE key."""
        with self._lock:
            return self._promote_next_locked(now or datetime.now(UTC)).snapshot()

    def _promote_next_locked(self, now: datetime) -> _Entry:
        pending = next((e for e in self._entries.values() if e.status is KeyStatus.PENDING), None)
        if pending is None:
            raise KeyStoreError("no pending key to promote; call publish_next() first")
        for entry in self._entries.values():
            if entry.status is KeyStatus.ACTIVE:
                entry.status = KeyStatus.RETIRING
                entry.retiring_until = now + self._grace
        pending.status = KeyStatus.ACTIVE
        pending.activated_at = now
        self._enforce_cap_locked()
        return pending

    def maintain(
        self,
        now: datetime | None = None,
        *,
        rotation_interval: timedelta | None,
        staging: timedelta,
    ) -> str | None:
        """Advance rotation if it is due. Returns what was done, if anything.

        Called from the request path, so rotation needs no scheduler: a key that
        has signed for ``rotation_interval`` gets a successor published, and the
        successor takes over once it has been published for ``staging`` - long
        enough for every cached JWKS to have picked it up. ``None`` disables it.
        """
        now = _require_aware(now or datetime.now(UTC))
        if not rotation_interval:
            return None
        with self._lock:
            pending = next(
                (e for e in self._entries.values() if e.status is KeyStatus.PENDING), None
            )
            if pending is not None:
                if now - pending.created_at >= staging:
                    self._promote_next_locked(now)
                    return "promoted"
                return None
            active = next(e for e in self._entries.values() if e.status is KeyStatus.ACTIVE)
            if now - (active.activated_at or active.created_at) >= rotation_interval:
                self._publish_next_locked(now)
                return "published"
            return None

    def rotate_immediately(self) -> KeyRecord:
        """Generate a key and activate it in one step.

        Unsafe against verifiers holding a cached JWKS: they will not know the
        new ``kid``. Use ``publish_next()`` then ``promote_next()`` in production.
        Intended for bootstrap and tests.
        """
        with self._lock:
            now = datetime.now(UTC)
            entry = self._new_entry_locked(KeyStatus.ACTIVE)
            for other in self._entries.values():
                if other is not entry and other.status is KeyStatus.ACTIVE:
                    other.status = KeyStatus.RETIRING
                    other.retiring_until = now + self._grace
            self._enforce_cap_locked()
            return entry.snapshot()

    def active(self) -> KeyRecord:
        """Snapshot of the key new tokens are signed with."""
        with self._lock:
            for entry in self._entries.values():
                if entry.status is KeyStatus.ACTIVE:
                    return entry.snapshot()
        raise KeyStoreError("no active signing key")

    def signing_key(self) -> AnyKey:
        """The **private** key for the active entry. The only private accessor."""
        return self.signing_material().private_key

    def signing_material(self) -> SigningMaterial:
        """Key id, algorithm and private key, taken in **one** lock acquisition.

        Reading ``active().kid`` and ``signing_key()`` separately is a race: a
        rotation in between yields a token whose ``kid`` names the old key while
        the signature comes from the new one, which then fails verification
        everywhere. Anything that signs must use this.
        """
        with self._lock:
            for entry in self._entries.values():
                if entry.status is KeyStatus.ACTIVE:
                    return SigningMaterial(
                        kid=entry.kid, alg=entry.alg, private_key=entry.private_key
                    )
        raise KeyStoreError("no active signing key")

    def all_known_key_set(self) -> KeySet:
        """Public keys for **every** key still remembered, retired ones included.

        Used to verify tokens this server issued, as opposed to keys it still
        advertises. A key that has left the JWKS -- by explicit ``retire()`` or by
        the publication cap -- has not stopped having signed the tokens it signed,
        and those tokens must stay introspectable and revocable until they expire.
        """
        with self._lock:
            return KeySet([e.public_key for e in self._entries.values()])

    def get(self, kid: str) -> KeyRecord | None:
        with self._lock:
            entry = self._entries.get(kid)
            return entry.snapshot() if entry else None

    def retire(self, kid: str) -> None:
        """Remove a key from the JWKS immediately.

        Refuses the ACTIVE key: that would leave the STS unable to sign.
        """
        with self._lock:
            entry = self._entries.get(kid)
            if entry is None:
                raise KeyStoreError(f"unknown kid {kid!r}")
            if entry.status is KeyStatus.ACTIVE:
                raise KeyStoreError("cannot retire the active key; rotate first")
            entry.status = KeyStatus.RETIRED
            entry.retiring_until = None

    def expire_due(self, now: datetime | None = None) -> list[str]:
        """Mark any RETIRING key past its grace period as RETIRED.

        Publication does not depend on this being called: ``published()`` filters
        on ``retiring_until`` itself. This only compacts the stored state.
        """
        now = _require_aware(now) if now is not None else datetime.now(UTC)
        retired: list[str] = []
        with self._lock:
            for entry in self._entries.values():
                if (
                    entry.status is KeyStatus.RETIRING
                    and entry.retiring_until is not None
                    and entry.retiring_until <= now
                ):
                    entry.status = KeyStatus.RETIRED
                    entry.retiring_until = None
                    retired.append(entry.kid)
        return retired

    def published(self, now: datetime | None = None) -> list[KeyRecord]:
        """Keys that belong in the public JWKS at ``now``, newest first.

        Filters expired RETIRING keys directly, so a caller that never invokes
        ``expire_due()`` still cannot publish or trust a stale key.
        """
        now = _require_aware(now) if now is not None else datetime.now(UTC)
        with self._lock:
            records = [e.snapshot() for e in self._entries.values()]
        return sorted(
            (r for r in records if r.is_published_at(now)),
            key=lambda r: r.created_at,
            reverse=True,
        )

    def current_view(self, now: datetime | None = None) -> StoreView:
        """Active key and published set as of one instant."""
        now = _require_aware(now) if now is not None else datetime.now(UTC)
        with self._lock:
            records = [e.snapshot() for e in self._entries.values()]
        active = next((r for r in records if r.status is KeyStatus.ACTIVE), None)
        if active is None:
            raise KeyStoreError("no active signing key")
        published = tuple(
            sorted(
                (r for r in records if r.is_published_at(now)),
                key=lambda r: r.created_at,
                reverse=True,
            )
        )
        return StoreView(active=active, published=published)

    def public_jwks(self, now: datetime | None = None) -> dict[str, list[dict[str, Any]]]:
        """The public JWKS document.

        Re-checked for private members after construction, so a change in the
        JOSE library cannot silently start leaking them.
        """
        jwks = {"keys": [r.public_jwk() for r in self.published(now)]}
        for jwk in jwks["keys"]:
            leaked = PRIVATE_JWK_MEMBERS & set(jwk)
            if leaked:
                raise KeyStoreError(
                    f"refusing to publish JWK with private members: {sorted(leaked)}"
                )
        return jwks

    def verification_key_set(self, now: datetime | None = None) -> KeySet:
        """Public-only ``KeySet`` for verifying tokens this STS issued."""
        return KeySet([r.key for r in self.published(now)])
