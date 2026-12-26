"""Key lifecycle: generation, staged rotation, retirement, JWKS publication."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta

import pytest

from sts.keystore import (
    KeyStatus,
    KeyStore,
    KeyStoreError,
    UnsupportedAlgorithmError,
)

#: Long enough to satisfy Settings' grace >= ttl + skew rule.
TEST_GRACE_SECONDS = 3600


def _rfc7638_thumbprint(jwk: dict) -> str:
    """Recompute an RFC 7638 thumbprint independently of the JOSE library.

    Per §3.1 the required members are included, lexicographically ordered, with
    no whitespace, then SHA-256 hashed and base64url encoded without padding.
    """
    required = {
        "EC": ("crv", "kty", "x", "y"),
        "RSA": ("e", "kty", "n"),
    }[jwk["kty"]]
    canonical = json.dumps(
        {m: jwk[m] for m in required}, separators=(",", ":"), sort_keys=True
    ).encode()
    return base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).rstrip(b"=").decode()


def _store(alg: str = "ES256", grace: int = TEST_GRACE_SECONDS) -> KeyStore:
    return KeyStore(alg=alg, retirement_grace_seconds=grace)


# --- generation -------------------------------------------------------------


def test_new_store_has_exactly_one_active_key(any_alg: str) -> None:
    store = _store(any_alg)
    active = [r for r in store.published() if r.status is KeyStatus.ACTIVE]
    assert len(active) == 1
    assert store.active().kid == active[0].kid


def test_kid_is_an_independently_recomputed_rfc7638_thumbprint(any_alg: str) -> None:
    """Not tautological: the expected value is computed here with hashlib."""
    record = _store(any_alg).active()
    assert record.kid == _rfc7638_thumbprint(record.public_jwk())
    assert len(record.kid) == 43
    assert "=" not in record.kid


def test_rfc7638_helper_matches_the_published_vector() -> None:
    """RFC 7638 §3.1 worked example, so the helper above is itself trustworthy."""
    jwk = {
        "kty": "RSA",
        "n": (
            "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1R"
            "K7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9"
            "yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZg"
            "nYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6We"
            "Zu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDK"
            "gw"
        ),
        "e": "AQAB",
    }
    assert _rfc7638_thumbprint(jwk) == "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"


def test_unsupported_algorithm_is_a_configuration_error() -> None:
    for bad in ("HS256", "none", "ES512", ""):
        with pytest.raises(UnsupportedAlgorithmError, match="unsupported"):
            _store(bad)


def test_non_positive_grace_is_rejected() -> None:
    for bad in (0, -1, -3600):
        with pytest.raises(ValueError, match="must be positive"):
            KeyStore(alg="ES256", retirement_grace_seconds=bad)


# --- staged rotation ---------------------------------------------------------


def test_published_key_does_not_sign_until_promoted() -> None:
    """The whole point of staging: verifiers learn the kid before it is used."""
    store = _store()
    original = store.active().kid

    pending = store.publish_next()

    assert pending.status is KeyStatus.PENDING
    assert store.active().kid == original, "a pending key must not start signing"
    assert pending.kid in {k["kid"] for k in store.public_jwks()["keys"]}, (
        "a pending key must already be published"
    )


def test_promotion_activates_the_pending_key_and_demotes_the_old_one() -> None:
    store = _store()
    original = store.active().kid
    pending = store.publish_next()

    promoted = store.promote_next()

    assert promoted.kid == pending.kid
    assert store.active().kid == pending.kid
    old = store.get(original)
    assert old is not None
    assert old.status is KeyStatus.RETIRING
    assert old.retiring_until is not None
    assert {original, pending.kid} <= {r.kid for r in store.published()}


def test_cannot_stage_two_keys_at_once() -> None:
    store = _store()
    store.publish_next()
    with pytest.raises(KeyStoreError, match="pending key already exists"):
        store.publish_next()


def test_cannot_promote_without_staging() -> None:
    store = _store()
    with pytest.raises(KeyStoreError, match="no pending key"):
        store.promote_next()


def test_exactly_one_active_key_after_many_rotations() -> None:
    store = _store()
    for _ in range(5):
        store.publish_next()
        store.promote_next()
    assert len([r for r in store.published() if r.status is KeyStatus.ACTIVE]) == 1


class _Clock(datetime):
    """A clock that moves a second each time it is read. The real one moves in
    steps of up to 15 ms on Windows, so keys made in a row share a time."""

    reads = 0

    @classmethod
    def now(cls, tz=None):
        cls.reads += 1
        return datetime(2026, 6, 1, tzinfo=tz) + timedelta(seconds=cls.reads)


def test_published_keys_are_strictly_newest_first(monkeypatch) -> None:
    monkeypatch.setattr("sts.keystore.datetime", _Clock)
    store = _store()
    for _ in range(3):
        store.publish_next()
        store.promote_next()
    created = [r.created_at for r in store.published()]
    # Strict: equal timestamps would make the weaker "equals its own sort" check pass.
    assert all(a > b for a, b in zip(created, created[1:], strict=False))


# --- retirement and expiry ---------------------------------------------------


def test_cannot_retire_the_active_key() -> None:
    store = _store()
    with pytest.raises(KeyStoreError, match="rotate first"):
        store.retire(store.active().kid)


def test_retiring_a_demoted_key_removes_it_from_the_jwks() -> None:
    store = _store()
    first = store.active().kid
    store.publish_next()
    store.promote_next()

    store.retire(first)

    record = store.get(first)
    assert record is not None
    assert record.status is KeyStatus.RETIRED
    assert first not in {k["kid"] for k in store.public_jwks()["keys"]}


def test_retire_unknown_kid_raises() -> None:
    with pytest.raises(KeyStoreError, match="unknown kid"):
        _store().retire("not-a-real-kid")


def test_get_unknown_kid_returns_none() -> None:
    assert _store().get("nope") is None


def test_expired_key_is_unpublished_even_without_calling_expire_due() -> None:
    """Publication must not depend on a sweep having been run."""
    store = _store(grace=60)
    first = store.active().kid
    store.publish_next()
    store.promote_next()
    later = datetime.now(UTC) + timedelta(seconds=61)

    assert first in {r.kid for r in store.published()}
    assert first not in {r.kid for r in store.published(now=later)}
    assert first not in {k["kid"] for k in store.public_jwks(now=later)["keys"]}
    assert first not in {k.kid for k in store.verification_key_set(now=later).keys}


def test_expire_due_compacts_state() -> None:
    store = _store(grace=60)
    first = store.active().kid
    store.publish_next()
    store.promote_next()

    assert store.expire_due(now=datetime.now(UTC)) == []
    assert store.expire_due(now=datetime.now(UTC) + timedelta(seconds=61)) == [first]

    record = store.get(first)
    assert record is not None
    assert record.status is KeyStatus.RETIRED


def test_expire_due_never_retires_the_active_key() -> None:
    store = _store(grace=1)
    active = store.active().kid
    store.expire_due(now=datetime.now(UTC) + timedelta(days=365))
    assert store.active().kid == active


def test_naive_datetime_is_rejected() -> None:
    store = _store()
    for call in (store.expire_due, store.published, store.public_jwks):
        with pytest.raises(ValueError, match="timezone-aware"):
            call(datetime(2026, 1, 1, 12, 0, 0))  # noqa: DTZ001


# --- snapshots and private material ------------------------------------------


def test_snapshots_are_immutable_and_cannot_corrupt_the_store() -> None:
    store = _store()
    record = store.active()
    with pytest.raises(Exception):  # noqa: B017,PT011 - frozen dataclass
        record.status = KeyStatus.RETIRED  # type: ignore[misc]
    assert store.active().kid == record.kid


def test_snapshot_keys_carry_no_private_material(any_alg: str) -> None:
    record = _store(any_alg).active()
    assert record.key.is_private is False


def test_signing_key_is_the_only_private_accessor(any_alg: str) -> None:
    store = _store(any_alg)
    assert store.signing_key().is_private is True
    assert store.signing_key().thumbprint() == store.active().kid


def test_public_jwk_carries_kid_use_and_alg(any_alg: str) -> None:
    store = _store(any_alg)
    jwk = store.active().public_jwk()
    assert jwk["kid"] == store.active().kid
    assert jwk["use"] == "sig"
    assert jwk["alg"] == any_alg


def test_verification_key_set_covers_published_keys() -> None:
    store = _store()
    store.publish_next()
    store.promote_next()
    key_set = store.verification_key_set()
    assert len(key_set.keys) == len(store.published()) == 2
    assert all(k.is_private is False for k in key_set.keys)


# --- bounded publication ------------------------------------------------------


def test_published_key_count_is_capped() -> None:
    """Frequent rotation must not grow the JWKS without bound."""
    store = KeyStore(alg="ES256", retirement_grace_seconds=TEST_GRACE_SECONDS, max_published_keys=3)
    for _ in range(10):
        store.publish_next()
        store.promote_next()

    published = store.published()
    assert len(published) <= 3
    assert len(store.public_jwks()["keys"]) <= 3
    # The cap must never cost us the key that is actually signing.
    assert store.active().kid in {r.kid for r in published}


def test_cap_evicts_the_oldest_retiring_key_first() -> None:
    store = KeyStore(alg="ES256", retirement_grace_seconds=TEST_GRACE_SECONDS, max_published_keys=2)
    oldest = store.active().kid
    store.publish_next()
    store.promote_next()
    store.publish_next()
    store.promote_next()

    assert oldest not in {r.kid for r in store.published()}


def test_cap_below_two_is_rejected() -> None:
    for bad in (1, 0, -1):
        with pytest.raises(ValueError, match="at least 2"):
            KeyStore(
                alg="ES256", retirement_grace_seconds=TEST_GRACE_SECONDS, max_published_keys=bad
            )


def test_retired_key_history_is_bounded() -> None:
    store = KeyStore(alg="ES256", retirement_grace_seconds=TEST_GRACE_SECONDS, max_published_keys=2)
    for _ in range(40):
        store.publish_next()
        store.promote_next()
    assert len(store._entries) <= 32, "retired key history grew without bound"  # noqa: SLF001


def test_the_cap_takes_precedence_over_the_grace_period() -> None:
    """Documented, deliberate: the cap can end a grace period early.

    Rotating more than `max_published_keys` times within one token lifetime will
    strand tokens signed by the evicted key. Operationally this cannot happen --
    rotation is a daily or weekly event and the cap is 4 -- but the precedence is
    real and is asserted here rather than left as a surprise.
    """
    store = KeyStore(alg="ES256", retirement_grace_seconds=TEST_GRACE_SECONDS, max_published_keys=2)
    stranded = store.active().kid

    for _ in range(3):
        store.publish_next()
        store.promote_next()

    record = store.get(stranded)
    assert record is not None
    assert record.status is KeyStatus.RETIRED, "cap did not evict despite grace remaining"
    assert stranded not in {r.kid for r in store.published()}


def test_current_view_is_internally_consistent() -> None:
    store = KeyStore(alg="ES256", retirement_grace_seconds=TEST_GRACE_SECONDS)
    store.publish_next()
    store.promote_next()

    view = store.current_view()

    assert view.active.status is KeyStatus.ACTIVE
    assert view.active.kid in {r.kid for r in view.published}
    assert len([r for r in view.published if r.status is KeyStatus.ACTIVE]) == 1
    assert isinstance(view.published, tuple), "view must be immutable"
