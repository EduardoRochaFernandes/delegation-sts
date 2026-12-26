"""Replay protection for client assertions (RFC 7523 §3, item 7).

RFC 7523 makes this optional: a server MAY keep the ``jti`` values it has seen.
This one requires a ``jti`` and refuses a reused one for as long as the
assertion would still be accepted.

Three decisions worth defending
-------------------------------
**The retention window is wider than the assertion's own ``exp``.** The caller
passes ``retain_until``, not ``exp``. Because ``exp`` is validated with a clock
skew tolerance, an assertion stays *acceptable* for ``skew`` seconds after it
expires; retaining the ``jti`` only until ``exp`` therefore left a window in which
the same assertion could be replayed without limit. The caller must pass
``exp + skew``.

**Per-client quota.** The cache is shared, so without a quota one noisy or
compromised client can fill it and — because the cache fails closed — lock every
other client out. Each client gets a slice, and exhausting it affects only that
client.

**Fail closed.** If an entry cannot be recorded, authentication is refused rather
than allowed through unchecked. An authorization server that silently stops
detecting replays is worse than one that rejects a client.

In memory, single process: consistent with the signing keys. A restart inside an
assertion's lifetime allows one replay of each assertion issued before it. That
gap is recorded in ``docs/threat-model.md`` and is part of why the server refuses
to run with more than one worker.
"""

from __future__ import annotations

import threading
from collections import defaultdict
from datetime import UTC, datetime

from .expiry import ExpiryQueue

#: Upper bound on tracked assertions across all clients.
DEFAULT_MAX_ENTRIES = 50_000

#: Upper bound per client, so one client cannot exhaust the shared cache.
#: At a 300-second window this allows ~6 assertions/second sustained.
DEFAULT_MAX_ENTRIES_PER_CLIENT = 2_000

#: Longest ``jti`` accepted. A jti is a nonce; megabyte nonces are an attack on
#: the cache's memory, not a legitimate use.
MAX_JTI_LENGTH = 128


class ReplayCacheFull(RuntimeError):
    """An entry could not be recorded, so replay cannot be ruled out."""


class JtiCache:
    """Remembers ``(client_id, jti)`` pairs for the whole window in which the
    corresponding assertion would still be accepted."""

    def __init__(
        self,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        max_entries_per_client: int = DEFAULT_MAX_ENTRIES_PER_CLIENT,
    ) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be at least 1")
        if max_entries_per_client < 1:
            raise ValueError("max_entries_per_client must be at least 1")
        self._max_entries = max_entries
        self._max_per_client = min(max_entries_per_client, max_entries)
        self._seen: dict[tuple[str, str], datetime] = {}
        self._expiring: ExpiryQueue[tuple[str, str]] = ExpiryQueue()
        self._per_client: dict[str, int] = defaultdict(int)
        #: Who an entry is counted against, where that is not the first half of
        #: its key. See ``claim(charge_to=...)``.
        self._charged: dict[tuple[str, str], str] = {}
        self._lock = threading.Lock()

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)

    @property
    def max_entries(self) -> int:
        return self._max_entries

    @property
    def max_entries_per_client(self) -> int:
        return self._max_per_client

    def count_for(self, client_id: str) -> int:
        with self._lock:
            return self._per_client.get(client_id, 0)

    def purge(self, now: datetime | None = None) -> int:
        """Drop entries whose retention window has closed."""
        now = _require_aware(now)
        with self._lock:
            return self._purge_locked(now)

    def _purge_locked(self, now: datetime) -> int:
        dropped = 0
        while (key := self._expiring.pop_expired(now)) is not None:
            del self._seen[key]
            self._uncount_locked(key)
            dropped += 1
        return dropped

    def _uncount_locked(self, key: tuple[str, str]) -> None:
        """Give back the quota an entry was holding."""
        owner = self._charged.pop(key, key[0])
        remaining = self._per_client.get(owner, 1) - 1
        if remaining > 0:
            self._per_client[owner] = remaining
        else:
            self._per_client.pop(owner, None)

    def claim(
        self,
        client_id: str,
        jti: str,
        retain_until: datetime,
        now: datetime | None = None,
        *,
        charge_to: str | None = None,
    ) -> bool:
        """Record a ``jti``, or report that it is already in use.

        ``charge_to`` separates the two things ``client_id`` otherwise does at
        once. Uniqueness is always within ``client_id``; the quota is counted
        against ``charge_to`` when it is given. A DPoP proof has to be unique
        for the whole server, so it is claimed in one shared namespace, and it
        has to cost the client that sent it, so it is charged to that client:
        neither a namespace per client (one client's spent proof would work for
        another) nor one shared quota (one client could use it all up).

        ``retain_until`` must be the last instant at which the assertion would
        still be accepted -- that is ``exp + clock_skew``, not ``exp``.

        Returns ``True`` on first use, ``False`` if this ``(client_id, jti)`` is
        still being tracked. Raises :class:`ReplayCacheFull` when the entry cannot
        be recorded, so the caller refuses rather than proceeding unprotected.
        """
        if not client_id or not jti:
            raise ValueError("client_id and jti are both required")
        if len(jti) > MAX_JTI_LENGTH:
            raise ValueError(f"jti exceeds {MAX_JTI_LENGTH} characters")
        now = _require_aware(now)
        retain_until = _require_aware(retain_until, "retain_until")

        key = (client_id, jti)
        owner = charge_to or client_id
        with self._lock:
            existing = self._seen.get(key)
            if existing is not None:
                if existing > now:
                    return False
                # The retention window has closed; this jti may be used again.
                del self._seen[key]
                # Or the purge below finds it again and looks for what is gone.
                self._expiring.remove(key)
                self._uncount_locked(key)

            if (
                len(self._seen) >= self._max_entries
                or self._per_client.get(owner, 0) >= self._max_per_client
            ):
                self._purge_locked(now)

            if self._per_client.get(owner, 0) >= self._max_per_client:
                raise ReplayCacheFull(
                    f"client {owner!r} holds {self._per_client.get(owner, 0)} "
                    f"unexpired assertions (per-client limit {self._max_per_client}); "
                    "refusing to authenticate without replay protection"
                )
            if len(self._seen) >= self._max_entries:
                raise ReplayCacheFull(
                    f"replay cache holds {len(self._seen)} unexpired entries "
                    f"(limit {self._max_entries}); refusing to authenticate without "
                    "replay protection"
                )

            self._seen[key] = retain_until
            self._expiring.add(key, retain_until)
            if owner != client_id:
                self._charged[key] = owner
            self._per_client[owner] = self._per_client.get(owner, 0) + 1
            return True

    def release(self, client_id: str, jti: str) -> None:
        """Forget a ``jti`` that was claimed for a request which then did not
        happen. Only for undoing the server's own claim when it could not finish;
        never reachable from anything a client chooses."""
        with self._lock:
            if self._seen.pop((client_id, jti), None) is not None:
                self._expiring.remove((client_id, jti))
                self._uncount_locked((client_id, jti))


def _require_aware(value: datetime | None, label: str = "now") -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise ValueError(f"{label} must be timezone-aware; got a naive datetime")
    return value
