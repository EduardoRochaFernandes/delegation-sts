"""Keys in the order they expire.

The replay cache and the token store both have to answer "which entry has been
expired the longest", on every request once they are full. Sorting, or even
scanning, everything they hold to find out was fifty thousand comparisons under
the lock every other request was waiting for.
"""

from __future__ import annotations

import heapq
import itertools
from datetime import datetime

#: Below this many entries, dead ones are not worth clearing out.
_MIN_COMPACT = 64


class ExpiryQueue[K]:
    """A set of keys, each with an expiry. Not thread-safe: the owner locks."""

    def __init__(self) -> None:
        self._until: dict[K, datetime] = {}
        #: May hold entries for keys that were removed or given another expiry.
        #: They are recognised by not matching ``_until``, and skipped.
        #: The number is the order of insertion: it settles ties, and keeps the
        #: keys themselves from being compared.
        self._order = itertools.count()
        self._heap: list[tuple[datetime, int, K]] = []

    def __len__(self) -> int:
        return len(self._until)

    def __contains__(self, key: object) -> bool:
        return key in self._until

    def add(self, key: K, until: datetime) -> None:
        if self._until.get(key) == until:
            return
        self._until[key] = until
        heapq.heappush(self._heap, (until, next(self._order), key))
        if len(self._heap) > 2 * len(self._until) + _MIN_COMPACT:
            # Without this, a key removed before it expired would leave its heap
            # entry behind for ever.
            self._heap = [(when, next(self._order), name) for name, when in self._until.items()]
            heapq.heapify(self._heap)

    def remove(self, key: K) -> None:
        self._until.pop(key, None)

    def pop_expired(self, now: datetime) -> K | None:
        """Take out the key that has been expired the longest, if any has."""
        while self._heap and self._heap[0][0] <= now:
            until, _, key = heapq.heappop(self._heap)
            if self._until.get(key) == until:
                del self._until[key]
                return key
        return None
