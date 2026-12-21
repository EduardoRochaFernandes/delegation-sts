"""Concurrency: the store's invariants must hold under parallel access.

The review of Phase 1a found the locking to be genuine but entirely untested.
These are stress tests, so they can only show the absence of easily-reached
races, never prove correctness. They are cheap enough to keep in the gate.
"""

from __future__ import annotations

import threading

from sts.keystore import KeyStatus, KeyStore, KeyStoreError

GRACE = 3600
WORKERS = 8
ITERATIONS = 25


def _run(target) -> list[BaseException]:
    errors: list[BaseException] = []
    barrier = threading.Barrier(WORKERS)

    def wrapped() -> None:
        barrier.wait()
        try:
            target()
        except BaseException as exc:  # noqa: BLE001 - recorded and re-reported
            errors.append(exc)

    threads = [threading.Thread(target=wrapped) for _ in range(WORKERS)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert not any(t.is_alive() for t in threads), (
        "a worker did not finish: lock contention, starvation or a deadlock"
    )
    return errors


def test_concurrent_rotation_keeps_exactly_one_active_key() -> None:
    store = KeyStore(alg="ES256", retirement_grace_seconds=GRACE)

    def churn() -> None:
        for _ in range(ITERATIONS):
            # Contending on the staging slot is expected; the invariant is not.
            try:
                store.publish_next()
            except KeyStoreError:
                pass
            try:
                store.promote_next()
            except KeyStoreError:
                pass
            active = [r for r in store.published() if r.status is KeyStatus.ACTIVE]
            assert len(active) == 1, f"expected one active key, found {len(active)}"

    assert _run(churn) == []
    assert len([r for r in store.published() if r.status is KeyStatus.ACTIVE]) == 1


def test_jwks_is_never_empty_or_inconsistent_during_rotation() -> None:
    """A verifier fetching mid-rotation must still get a usable document."""
    store = KeyStore(alg="ES256", retirement_grace_seconds=GRACE)
    stop = threading.Event()

    def rotate() -> None:
        while not stop.is_set():
            try:
                store.publish_next()
                store.promote_next()
            except KeyStoreError:
                pass
            # Yield between rotations. Without this the rotator holds the lock
            # almost continuously and starves readers; an unthrottled rotation
            # loop is not a realistic workload, and the first version of this
            # test timed out because of it rather than because of a race.
            stop.wait(0.005)

    def read() -> None:
        for _ in range(ITERATIONS * 4):
            jwks = store.public_jwks()
            kids = [k["kid"] for k in jwks["keys"]]
            assert kids, "JWKS was empty during rotation"
            assert len(kids) == len(set(kids)), "JWKS contained a duplicate kid"
            assert all(k["use"] == "sig" for k in jwks["keys"])

    rotator = threading.Thread(target=rotate, daemon=True)
    rotator.start()
    try:
        assert _run(read) == []
    finally:
        stop.set()
        rotator.join(timeout=10)


def test_the_active_key_is_always_present_in_the_published_set() -> None:
    """Checked against a single atomic view.

    An earlier version of this test read ``active()`` and ``published()``
    separately and failed roughly one run in eight: another thread rotated in
    between, and under a tight key cap the just-demoted key had already been
    evicted. That was the test being wrong, not the store -- the invariant is
    about one instant, so it has to be read at one instant.
    """
    store = KeyStore(alg="ES256", retirement_grace_seconds=GRACE)

    def check() -> None:
        for _ in range(ITERATIONS):
            try:
                store.publish_next()
                store.promote_next()
            except KeyStoreError:
                pass
            view = store.current_view()
            assert view.active.kid in {r.kid for r in view.published}
            assert view.active.status is KeyStatus.ACTIVE
            assert len([r for r in view.published if r.status is KeyStatus.ACTIVE]) == 1

    assert _run(check) == []
