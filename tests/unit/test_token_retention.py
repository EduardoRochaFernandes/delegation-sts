"""What the token store discards, and what it never does.

An outside audit filled one client's quota and found another client's evidence
gone: the store let the client that started a chain push out the record at its
root, and the bundle for the rest of it then failed. Assertions were in a second
store with no quota at all. ``docs/adr/0015-evidence-is-part-of-the-token.md`` is
the rule these tests hold the store to.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sts.evidence import EvidenceIncomplete, chain_records
from sts.expiry import ExpiryQueue
from sts.tokens import IssuedToken, TokenStore, TokenStoreFull

START = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


def _at(seconds: float) -> datetime:
    return START + timedelta(seconds=seconds)


def _token(
    jti: str, client: str, *, issued: float = 0, life: float = 300, parent: str | None = None
) -> IssuedToken:
    return IssuedToken(
        jti=jti,
        client_id=client,
        subject="agent",
        audience="https://api.example.com/a",
        scope=frozenset({"read"}),
        issued_at=_at(issued),
        expires_at=_at(issued + life),
        parent_jti=parent,
        chain_hash=f"hash-of-{jti}" if parent else None,
        assertion=f"assertion-of-{jti}" if parent else None,
        delegator=parent,
    )


def test_whoever_started_a_chain_cannot_erase_its_beginning() -> None:
    """The audit's finding, on the store alone: agent -> frontend, then agent
    asks for tokens until its own quota is full."""
    store = TokenStore(max_tokens=100, max_tokens_per_client=3)
    store.record(_token("root", "agent"))
    store.record(_token("hop", "frontend", parent="root"))

    for number in range(20):
        store.record(_token(f"later-{number}", "agent", issued=1000 + number * 400))

    assert [record.jti for record in chain_records(store, "hop")] == ["hop", "root"]
    assert len(store) == 5, "three of the agent's own, and the chain"


def test_a_delegated_token_does_not_use_up_its_delegators_quota_for_ever() -> None:
    """The other side of keeping it: an agent that delegates everything it is
    given would otherwise fill its quota with records it cannot get rid of."""
    store = TokenStore(max_tokens=100, max_tokens_per_client=2)
    for number in range(2):
        store.record(_token(f"root-{number}", "agent"))
        store.record(_token(f"hop-{number}", "frontend", parent=f"root-{number}"))
    with pytest.raises(TokenStoreFull, match="per-client limit"):
        store.record(_token("too-many", "agent", issued=1))

    store.record(_token("later", "agent", issued=1000))

    assert store.count_for("agent") == 1
    assert store.get("root-0") is not None
    assert store.get("root-1") is not None


def test_a_client_at_its_quota_gives_up_its_own_newest_hop_and_not_the_chain_behind_it() -> None:
    store = TokenStore(max_tokens=100, max_tokens_per_client=1)
    store.record(_token("root", "agent"))
    store.record(_token("hop", "frontend", parent="root"))
    store.record(_token("end", "backend", parent="hop"))

    store.record(_token("other", "backend", issued=1000))

    assert store.get("end") is None
    assert [record.jti for record in chain_records(store, "hop")] == ["hop", "root"]


def test_an_ancestor_counts_again_once_nothing_is_derived_from_it() -> None:
    store = TokenStore(max_tokens=100, max_tokens_per_client=1)
    store.record(_token("root", "agent"))
    store.record(_token("hop", "frontend", parent="root"))
    store.record(_token("agent-2", "agent", issued=1000))
    assert store.count_for("agent") == 1

    store.record(_token("frontend-2", "frontend", issued=1000))
    assert store.get("hop") is None
    assert store.count_for("agent") == 2, "the root is the agent's again"

    # And so it is the first to go when the agent next needs room.
    store.record(_token("agent-3", "agent", issued=1500))
    assert store.get("root") is None
    assert store.get("agent-2") is None
    assert store.count_for("agent") == 1


def test_a_full_store_never_leaves_half_a_chain() -> None:
    """Everybody's records together, and the oldest of all is a root somebody
    still depends on."""
    store = TokenStore(max_tokens=4)
    store.record(_token("root", "agent"))
    store.record(_token("hop", "frontend", parent="root", issued=1, life=200))
    store.record(_token("a", "x", issued=2, life=1000))
    store.record(_token("b", "y", issued=3, life=1000))

    store.record(_token("c", "z", issued=500, life=1000))
    assert store.get("hop") is None
    assert store.get("root") is not None

    store.record(_token("d", "w", issued=501, life=1000))
    assert store.get("root") is None
    with pytest.raises(TokenStoreFull, match="limit 4"):
        store.record(_token("e", "v", issued=502))


def test_room_made_by_the_whole_store_is_room_for_the_client_too() -> None:
    """The store gives up the hop, its expired root counts against the agent
    again, and the agent was refused with "2 unexpired tokens" while holding one
    that had expired."""
    store = TokenStore(max_tokens=3, max_tokens_per_client=2)
    store.record(_token("root", "agent"))
    store.record(_token("hop", "frontend", parent="root"))
    store.record(_token("live", "agent", life=1000))

    store.record(_token("new", "agent", issued=400))

    assert store.get("new") is not None
    assert store.get("live") is not None
    assert store.get("root") is None


def test_a_client_that_can_make_its_own_room_takes_nobody_elses() -> None:
    store = TokenStore(max_tokens=3, max_tokens_per_client=2)
    store.record(_token("theirs", "frontend", life=100))
    store.record(_token("mine-1", "agent"))
    store.record(_token("mine-2", "agent"))

    store.record(_token("mine-3", "agent", issued=400))

    assert store.get("theirs") is not None


def test_a_token_is_not_recorded_without_the_one_it_came_from() -> None:
    with pytest.raises(TokenStoreFull, match="no longer recorded"):
        TokenStore().record(_token("hop", "frontend", parent="gone"))


def test_a_token_whose_ancestor_is_missing_is_not_active() -> None:
    """The store does not lose one. If it ever did, nobody could say whether it
    had been revoked."""
    store = TokenStore()
    store.record(_token("root", "agent"))
    store.record(_token("hop", "frontend", parent="root"))
    assert store.is_active("hop", _at(1))

    del store._tokens["root"]

    assert not store.is_active("hop", _at(1))


def test_a_record_that_is_refused_changes_nothing() -> None:
    store = TokenStore(max_tokens=10, max_tokens_per_client=1)
    store.record(_token("live", "agent"))

    for refused in (_token("second", "agent"), _token("live", "agent", issued=1000)):
        with pytest.raises(TokenStoreFull):
            store.record(refused)

    assert (len(store), store.count_for("agent"), store.recorded_hops) == (1, 1, 0)


def test_the_hops_counted_are_the_ones_recorded() -> None:
    store = TokenStore(max_tokens=100, max_tokens_per_client=1)
    store.record(_token("root", "agent"))
    store.record(_token("hop", "frontend", parent="root"))
    assert store.recorded_hops == 1

    store.record(_token("own", "frontend", issued=1000))
    assert store.recorded_hops == 0


def test_a_chain_that_does_not_reach_its_root_is_said_to_be_incomplete() -> None:
    """The store does not let it happen. If it ever did, a bundle that stops
    short would read as one that somebody had cut."""
    store = TokenStore()
    store.record(_token("root", "agent"))
    store.record(_token("hop", "frontend", parent="root"))
    del store._tokens["root"]  # noqa: SLF001

    with pytest.raises(EvidenceIncomplete):
        chain_records(store, "hop")


@settings(max_examples=150, deadline=None)
@given(
    limits=st.tuples(st.integers(3, 12), st.integers(1, 4)),
    steps=st.lists(
        st.tuples(
            st.sampled_from("abc"), st.integers(0, 400), st.integers(1, 300), st.integers(0, 6)
        ),
        max_size=40,
    ),
)
def test_no_sequence_of_requests_breaks_a_chain_or_a_count(limits, steps) -> None:
    """Any clients, any order, any lifetimes: every record's ancestors are there,
    no unexpired record is ever discarded, and nobody holds more than allowed."""
    store = TokenStore(max_tokens=limits[0], max_tokens_per_client=limits[1])
    now, accepted = 0.0, []
    for number, (client, wait, life, back) in enumerate(steps):
        now += wait
        recent = [t for t in accepted if t.expires_at > _at(now)]
        parent = recent[-back] if 0 < back <= len(recent) else None
        if parent is not None:
            life = min(life, (parent.expires_at - _at(now)).total_seconds())
        token = _token(
            str(number), client, issued=now, life=life, parent=parent.jti if parent else None
        )
        try:
            store.record(token)
        except TokenStoreFull:
            pass
        else:
            accepted.append(token)

        held = [t for t in accepted if store.get(t.jti) is not None]
        assert len(held) == len(store) <= limits[0]
        for token_ in accepted:
            if token_.expires_at > _at(now):
                assert token_ in held, "an unexpired record was discarded"
        for token_ in held:
            assert chain_records(store, token_.jti)[-1].parent_jti is None
        parents = {t.parent_jti for t in held}
        for name in "abc":
            own = [t for t in held if t.client_id == name]
            must = [t for t in own if t.expires_at > _at(now) or t.jti not in parents]
            assert len(must) <= store.count_for(name) <= len(own)
        assert store.recorded_hops == sum(t.assertion is not None for t in held)


def test_recording_does_not_get_slower_as_the_store_fills() -> None:
    """It sorted everything it held, under the lock, on every request once full."""
    store = TokenStore(max_tokens=20_000, max_tokens_per_client=20_000)
    for number in range(20_000):
        store.record(_token(f"old-{number}", f"client-{number % 20}"))

    begun = time.perf_counter()
    for number in range(500):
        store.record(_token(f"new-{number}", "client-1", issued=1000))
    each = (time.perf_counter() - begun) / 500

    assert each < 0.001, f"{each * 1000:.2f} ms to record one token in a full store"


# --- the queue underneath --------------------------------------------------------


def test_the_queue_gives_back_what_expired_first() -> None:
    queue: ExpiryQueue[str] = ExpiryQueue()
    for name, until in (("b", 2), ("a", 1), ("c", 3)):
        queue.add(name, _at(until))

    assert queue.pop_expired(_at(0)) is None
    assert [queue.pop_expired(_at(2)) for _ in range(3)] == ["a", "b", None]
    assert "c" in queue


def test_a_key_removed_from_the_queue_does_not_come_back_out() -> None:
    queue: ExpiryQueue[str] = ExpiryQueue()
    queue.add("a", _at(1))
    queue.remove("a")
    queue.add("b", _at(1))
    queue.add("b", _at(5))

    assert queue.pop_expired(_at(4)) is None
    assert queue.pop_expired(_at(5)) == "b"


def test_the_queue_does_not_grow_with_what_was_removed_from_it() -> None:
    queue: ExpiryQueue[str] = ExpiryQueue()
    for number in range(10_000):
        queue.add(str(number), _at(number))
        queue.remove(str(number))

    assert len(queue) == 0
    assert len(queue._heap) < 200  # noqa: SLF001
