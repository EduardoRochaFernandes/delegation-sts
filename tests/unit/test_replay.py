"""The jti replay cache (RFC 7523 §3, item 7)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from sts.replay import JtiCache, ReplayCacheFull


def _at(offset_seconds: int = 0) -> datetime:
    return datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC) + timedelta(seconds=offset_seconds)


def test_first_use_is_accepted_and_reuse_is_not() -> None:
    cache = JtiCache()
    expiry = _at(60)

    assert cache.claim("c1", "j1", expiry, now=_at()) is True
    assert cache.claim("c1", "j1", expiry, now=_at(1)) is False


def test_the_same_jti_from_a_different_client_is_independent() -> None:
    """Keyed on (client_id, jti): one client cannot burn another's jti values."""
    cache = JtiCache()
    expiry = _at(60)

    assert cache.claim("c1", "shared", expiry, now=_at()) is True
    assert cache.claim("c2", "shared", expiry, now=_at()) is True


def test_a_jti_may_be_reused_once_its_assertion_has_expired() -> None:
    """The window is the assertion's lifetime, not forever."""
    cache = JtiCache()

    assert cache.claim("c1", "j1", _at(60), now=_at()) is True
    assert cache.claim("c1", "j1", _at(120), now=_at(61)) is True


def test_expiry_boundary_is_exclusive_of_the_expiry_instant() -> None:
    cache = JtiCache()
    cache.claim("c1", "j1", _at(60), now=_at())

    # Still inside the window.
    assert cache.claim("c1", "j1", _at(60), now=_at(59)) is False
    # At exp the entry is no longer live.
    assert cache.claim("c1", "j1", _at(120), now=_at(60)) is True


def test_purge_removes_only_expired_entries() -> None:
    cache = JtiCache()
    cache.claim("c1", "old", _at(30), now=_at())
    cache.claim("c1", "new", _at(300), now=_at())

    removed = cache.purge(now=_at(31))

    assert removed == 1
    assert len(cache) == 1
    assert cache.claim("c1", "new", _at(300), now=_at(31)) is False


def test_a_full_cache_fails_closed_rather_than_skipping_the_check() -> None:
    """An AS that silently stops detecting replays is worse than one that errors."""
    cache = JtiCache(max_entries=2)
    cache.claim("c1", "a", _at(300), now=_at())
    cache.claim("c1", "b", _at(300), now=_at())

    with pytest.raises(ReplayCacheFull, match="refusing to authenticate"):
        cache.claim("c1", "c", _at(300), now=_at())


def test_a_full_cache_recovers_by_purging_expired_entries_first() -> None:
    cache = JtiCache(max_entries=2)
    cache.claim("c1", "a", _at(30), now=_at())
    cache.claim("c1", "b", _at(30), now=_at())

    # Both have expired by now, so there is room again.
    assert cache.claim("c1", "c", _at(300), now=_at(31)) is True


def test_naive_datetimes_are_rejected() -> None:
    cache = JtiCache()
    naive = datetime(2026, 12, 20, 12, 0, 0)  # noqa: DTZ001

    with pytest.raises(ValueError, match="timezone-aware"):
        cache.claim("c1", "j1", _at(60), now=naive)
    with pytest.raises(ValueError, match="timezone-aware"):
        cache.claim("c1", "j1", naive, now=_at())
    with pytest.raises(ValueError, match="timezone-aware"):
        cache.purge(now=naive)


def test_empty_identifiers_are_rejected() -> None:
    cache = JtiCache()
    with pytest.raises(ValueError, match="required"):
        cache.claim("", "j1", _at(60), now=_at())
    with pytest.raises(ValueError, match="required"):
        cache.claim("c1", "", _at(60), now=_at())


def test_max_entries_must_be_positive() -> None:
    with pytest.raises(ValueError, match="at least 1"):
        JtiCache(max_entries=0)


def test_concurrent_claims_of_the_same_jti_admit_exactly_one() -> None:
    """The check and the record must be one atomic step."""
    import threading

    cache = JtiCache()
    results: list[bool] = []
    lock = threading.Lock()
    barrier = threading.Barrier(16)

    def claim() -> None:
        barrier.wait()
        outcome = cache.claim("c1", "contested", _at(300), now=_at())
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=claim) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)

    assert sum(results) == 1, f"expected exactly one winner, got {sum(results)}"


# --- per-client quota (review 0002, finding 2) --------------------------------


def test_a_client_is_limited_to_its_own_quota() -> None:
    cache = JtiCache(max_entries=100, max_entries_per_client=3)
    for i in range(3):
        assert cache.claim("c1", f"j{i}", _at(300), now=_at()) is True

    with pytest.raises(ReplayCacheFull, match="per-client limit"):
        cache.claim("c1", "j3", _at(300), now=_at())


def test_one_client_exhausting_its_quota_does_not_affect_another() -> None:
    """The defect this replaces: a shared cache plus fail-closed meant one noisy
    client could lock out everyone else."""
    cache = JtiCache(max_entries=100, max_entries_per_client=2)
    cache.claim("noisy", "a", _at(300), now=_at())
    cache.claim("noisy", "b", _at(300), now=_at())

    with pytest.raises(ReplayCacheFull):
        cache.claim("noisy", "c", _at(300), now=_at())

    assert cache.claim("quiet", "a", _at(300), now=_at()) is True


def test_quota_is_released_as_entries_expire() -> None:
    cache = JtiCache(max_entries=100, max_entries_per_client=2)
    cache.claim("c1", "a", _at(30), now=_at())
    cache.claim("c1", "b", _at(30), now=_at())

    assert cache.count_for("c1") == 2
    assert cache.claim("c1", "c", _at(300), now=_at(31)) is True
    assert cache.count_for("c1") == 1


def test_per_client_quota_is_capped_by_the_global_limit() -> None:
    cache = JtiCache(max_entries=2, max_entries_per_client=1000)
    assert cache.max_entries_per_client == 2


def test_a_reused_jti_is_tracked_once_when_its_client_is_at_its_quota() -> None:
    """The old entry was forgotten in one place and not in the other, and the
    purge that a full quota sets off then failed on it: a 500 for the caller."""
    cache = JtiCache(max_entries_per_client=2)
    assert cache.claim("a", "daily", _at(10), now=_at(0))
    for jti in ("one", "two"):
        assert cache.claim("b", jti, _at(100), now=_at(0))

    # Still unique to `a`, and this time paid for by `b`, which has no room.
    with pytest.raises(ReplayCacheFull):
        cache.claim("a", "daily", _at(100), now=_at(20), charge_to="b")

    assert cache.claim("a", "daily", _at(100), now=_at(20))
    assert not cache.claim("a", "daily", _at(100), now=_at(30))


def test_a_released_jti_is_forgotten_everywhere() -> None:
    """The same mistake, next door: the purge would look for what is gone."""
    cache = JtiCache(max_entries_per_client=2)
    assert cache.claim("dlg:a", "hop", _at(10), now=_at(0), charge_to="b")
    cache.release("dlg:a", "hop")
    for jti in ("one", "two"):
        assert cache.claim("b", jti, _at(10), now=_at(0))

    assert cache.claim("b", "three", _at(100), now=_at(20))
    assert len(cache) == 1


def test_an_oversized_jti_is_rejected() -> None:
    cache = JtiCache()
    with pytest.raises(ValueError, match="exceeds"):
        cache.claim("c1", "x" * 1000, _at(300), now=_at())


def test_quotas_must_be_positive() -> None:
    with pytest.raises(ValueError, match="max_entries_per_client"):
        JtiCache(max_entries_per_client=0)


def test_retention_is_keyed_on_the_window_not_on_exp() -> None:
    """The caller passes exp + skew, so an entry outlives the assertion's exp."""
    cache = JtiCache()
    exp = _at(60)
    retain_until = _at(120)  # exp + 60s skew

    cache.claim("c1", "j1", retain_until, now=_at())

    # Past exp but still inside the skew window: must still be seen as used.
    assert cache.claim("c1", "j1", retain_until, now=_at(90)) is False
    # Past the retention window: free again.
    assert cache.claim("c1", "j1", _at(300), now=_at(121)) is True
    assert exp < retain_until
