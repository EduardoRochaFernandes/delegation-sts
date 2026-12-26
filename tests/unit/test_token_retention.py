"""What the token store discards, and what it never does.

An outside audit filled one client's quota and found another client's evidence
gone: the store let the client that started a chain push out the record at its
root, and the bundle for the rest of it then failed. Assertions were in a second
store with no quota at all. A second look found that the *last* client of a chain
could still do it to the hop it held itself.
``docs/adr/0015-evidence-is-part-of-the-token.md`` is the rule these tests hold
the store to.
"""

from __future__ import annotations

import logging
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
    jti: str,
    client: str,
    *,
    issued: float = 0,
    life: float = 300,
    parent: str | None = None,
    by: str = "whoever-held-the-parent",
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
        delegator=by if parent else None,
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


def test_the_last_client_of_a_chain_cannot_erase_its_own_hop_by_asking_for_tokens() -> None:
    """Nothing depends on the newest record of a chain, and its holder is the
    client whose conduct it is evidence of."""
    store = TokenStore(max_tokens=100, max_tokens_per_client=2)
    store.record(_token("root", "agent"))
    store.record(_token("hop", "frontend", parent="root"))
    store.record(_token("end", "backend", parent="hop"))

    for number in range(20):
        store.record(_token(f"later-{number}", "backend", issued=1000 + number * 400))

    assert [record.jti for record in chain_records(store, "end")] == ["end", "hop", "root"]
    assert len(store) == 5, "the chain, and two of the backend's own"


def test_nor_by_signing_hops_to_itself() -> None:
    """A client may exchange a fresh token of its own for another of its own. It
    signs that hop itself, so it can make as many as it likes."""
    store = TokenStore(max_tokens=100, max_tokens_per_client=2)
    store.record(_token("root", "agent"))
    store.record(_token("end", "backend", parent="root"))

    for number in range(20):
        now = 1000 + number * 400
        store.record(_token(f"own-{number}", "backend", issued=now))
        store.record(
            _token(f"self-{number}", "backend", issued=now, parent=f"own-{number}", by="backend")
        )

    assert store.get("end") is not None
    assert store.get("self-0") is None


def test_an_expired_hop_gives_way_to_a_newer_one() -> None:
    """There is a limit, or one client could fill the store and push out
    everybody's. What goes is the hop, and not the chain behind it."""
    store = TokenStore(max_tokens=100, max_tokens_per_client=2)
    store.record(_token("root", "agent", life=5000))
    store.record(_token("mid", "frontend", parent="root", life=5000))
    store.record(_token("hop-0", "backend", parent="mid"))
    store.record(_token("hop-1", "backend", parent="root", issued=1))
    assert store.get("hop-0") is not None

    store.record(_token("hop-2", "backend", parent="root", issued=1000))

    assert store.get("hop-0") is None
    assert store.get("hop-1") is not None
    assert store.get("hop-2") is not None
    assert [record.jti for record in chain_records(store, "mid")] == ["mid", "root"]


def test_and_never_to_its_holders_own_requests_however_many_hops_it_holds() -> None:
    """A review of the first attempt got two of these discarded: they were
    counted only when the client next needed room, and it chose when that was."""
    store = TokenStore(max_tokens=1000, max_tokens_per_client=3)
    store.record(_token("root", "agent", life=50_000))
    for number in range(8):
        store.record(_token(f"hop-{number}", "frontend", parent="root", issued=number * 400))
    held = [number for number in range(8) if store.get(f"hop-{number}") is not None]
    assert held == [5, 6, 7], "its limit, and the newest"

    for number in range(20):
        store.record(_token(f"own-{number}", "frontend", issued=10_000 + number * 100))

    assert [n for n in range(8) if store.get(f"hop-{n}") is not None] == held


def test_nor_when_what_was_derived_from_them_is_gone() -> None:
    """Two hops that others were derived from do not count among the holder's.
    When they are free again it holds more than its limit, and still nothing goes
    until it is handed another."""
    store = TokenStore(max_tokens=100, max_tokens_per_client=1)
    store.record(_token("root", "agent", life=50_000))
    store.record(_token("hop-0", "frontend", parent="root"))
    store.record(_token("end-0", "backend", parent="hop-0"))
    store.record(_token("hop-1", "frontend", parent="root", issued=1000))
    store.record(_token("end-1", "backend", parent="hop-1", issued=1000))
    assert store.get("end-0") is None
    assert store.get("hop-0") is not None

    for number in range(5):
        store.record(_token(f"own-{number}", "frontend", issued=2000 + number * 400))
    assert store.get("hop-0") is not None
    store.record(_token("end-2", "backend", parent="root", issued=5000))
    store.record(_token("own", "frontend", issued=5000))
    assert store.get("hop-0") is not None
    assert store.get("hop-1") is not None

    store.record(_token("hop-2", "frontend", parent="root", issued=6000))
    assert store.get("hop-0") is None
    assert store.get("hop-1") is None


def test_an_expired_hop_something_is_derived_from_again_is_kept_with_it() -> None:
    """Expired by a clock that ran fast, and live again once it was corrected."""
    store = TokenStore(max_tokens=100, max_tokens_per_client=1)
    store.record(_token("root", "agent"))
    store.record(_token("hop", "frontend", parent="root"))
    store.record(_token("early", "frontend", issued=1000, life=10))
    assert store.count_for("frontend") == 1

    store.record(_token("end", "backend", issued=100, life=200, parent="hop"))
    for number in range(3):
        now = 2000 + 1000 * number
        store.record(_token(f"root-{number}", "agent", issued=now))
        store.record(_token(f"more-{number}", "frontend", issued=now, parent=f"root-{number}"))

    assert [record.jti for record in chain_records(store, "end")] == ["end", "hop", "root"]
    assert store.count_for("frontend") == 1
    assert store.get("early") is None, "the hop was taken off the count a second time"


def test_a_hop_that_is_free_again_does_not_stand_in_its_holders_way() -> None:
    """The frontend gives up what it had made of the hop for itself. The hop
    counts again, has expired, and is not a reason to refuse the request."""
    store = TokenStore(max_tokens=100, max_tokens_per_client=2)
    store.record(_token("root", "agent"))
    store.record(_token("hop", "frontend", parent="root"))
    store.record(_token("self", "frontend", parent="hop", by="frontend"))
    store.record(_token("live-1", "frontend", issued=1000))

    store.record(_token("live-2", "frontend", issued=1000))

    assert store.get("self") is None
    assert store.get("hop") is not None


def test_an_ancestor_counts_again_once_nothing_is_derived_from_it() -> None:
    store = TokenStore(max_tokens=100, max_tokens_per_client=1)
    store.record(_token("root", "agent"))
    store.record(_token("hop", "frontend", parent="root"))
    store.record(_token("agent-2", "agent", issued=1000))
    assert store.count_for("agent") == 1

    store.record(_token("other", "x", issued=1000, life=5000))
    store.record(_token("hop-2", "frontend", issued=1000, parent="other"))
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
    store = TokenStore(max_tokens=3)
    store.record(_token("root", "agent"))
    store.record(_token("hop", "frontend", parent="root"))
    assert store.recorded_hops == 1

    store.record(_token("a", "x", issued=1000))
    store.record(_token("b", "y", issued=1000))
    assert store.get("hop") is None
    assert store.recorded_hops == 0


def test_a_full_store_gives_up_every_expired_token_before_any_hop() -> None:
    """A token nobody delegated, once expired, proves nothing. The hop is the
    oldest thing in the store here, and still not the first to go."""
    store = TokenStore(max_tokens=4)
    store.record(_token("root", "agent"))
    store.record(_token("hop", "frontend", parent="root"))
    store.record(_token("a", "x", issued=100))
    store.record(_token("b", "y", issued=101))

    store.record(_token("c", "z", issued=1000))
    store.record(_token("d", "z", issued=1000))

    assert store.get("a") is None
    assert store.get("b") is None
    assert store.get("hop") is not None


def test_a_full_store_does_not_give_up_somebody_elses_hop_for_one_that_costs_its_holder() -> None:
    """The backend is at its limit and loses its oldest whatever happens. The
    frontend's, older still, went as well."""
    store = TokenStore(max_tokens=4, max_tokens_per_client=1)
    store.record(_token("root", "agent", life=5000))
    store.record(_token("theirs", "frontend", parent="root", issued=1))
    store.record(_token("mine", "backend", parent="root", issued=2))
    store.record(_token("live", "x", issued=1000))

    store.record(_token("new", "backend", parent="root", issued=1000))

    assert store.get("theirs") is not None
    assert store.get("mine") is None
    assert len(store) == 4


# --- and says so ------------------------------------------------------------------


def _said(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if "evidence_discarded" in r.getMessage()]


def test_a_hop_that_is_discarded_is_named_in_the_audit_log(caplog) -> None:
    """After that the log is all there is: who had signed it, who held it, and
    whose request took its place. Tokens nobody delegated are not mentioned."""
    caplog.set_level(logging.INFO, logger="sts.audit")
    store = TokenStore(max_tokens=4, max_tokens_per_client=1)
    store.record(_token("root", "agent", life=5000))
    store.record(_token("hop-1", "frontend", parent="root", by="agent"))
    assert _said(caplog) == []
    store.record(_token("hop-2", "frontend", parent="root", by="agent", issued=1000))
    assert _said(caplog) == [
        "evidence_discarded jti=hop-1 chain_hash=hash-of-hop-1 delegator=agent "
        "client_id=frontend reason=newer_hops for_client=frontend"
    ]

    caplog.clear()
    store.record(_token("a", "x", issued=2000, life=10))
    store.record(_token("b", "y", issued=2000))
    store.record(_token("b2", "w", issued=2020))
    assert store.get("a") is None
    assert _said(caplog) == []
    store.record(_token("c", "z", issued=2020))
    assert _said(caplog) == [
        "evidence_discarded jti=hop-2 chain_hash=hash-of-hop-2 delegator=agent "
        "client_id=frontend reason=store_full for_client=z"
    ]


def test_a_hop_a_client_signed_to_itself_is_named_as_well(caplog) -> None:
    caplog.set_level(logging.INFO, logger="sts.audit")
    store = TokenStore(max_tokens=100, max_tokens_per_client=2)
    store.record(_token("root", "agent"))
    store.record(_token("self", "agent", parent="root", by="agent"))
    store.record(_token("live", "agent", issued=1000))
    store.record(_token("live-2", "agent", issued=1000))

    assert store.get("self") is None
    assert _said(caplog) == [
        "evidence_discarded jti=self chain_hash=hash-of-self delegator=agent "
        "client_id=agent reason=client_quota for_client=agent"
    ]


def test_a_hop_given_up_for_a_request_that_is_then_refused_is_named_too(caplog) -> None:
    caplog.set_level(logging.INFO, logger="sts.audit")
    store = TokenStore(max_tokens=3)
    store.record(_token("root", "agent", life=5000))
    store.record(_token("hop", "frontend", parent="root"))
    store.record(_token("live", "x", life=5000))

    with pytest.raises(TokenStoreFull, match="no longer recorded"):
        store.record(_token("orphan", "y", issued=1000, parent="never-was"))
    assert store.get("hop") is None
    assert len(_said(caplog)) == 1

    # Once each: the next request does not say it again.
    store.record(_token("next", "y", issued=1000))
    assert len(_said(caplog)) == 1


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
            str(number),
            client,
            issued=now,
            life=life,
            parent=parent.jti if parent else None,
            by=parent.client_id if parent else "",
        )
        before = [t for t in accepted if store.get(t.jti) is not None]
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
            ends = [t for t in own if t.signed_by_another and t.jti not in parents]
            expired = [t for t in ends if t.expires_at <= _at(now)]
            must = [t for t in own if t.expires_at > _at(now) or t.jti not in parents]
            assert len(must) - len(expired) <= store.count_for(name) <= len(own)
            handed_a_hop = token in held and token.signed_by_another and token.client_id == name
            if handed_a_hop:
                assert len(ends) <= limits[1], "more hops than are allowed for"
            lost = [t for t in before if t.client_id == name and t not in held]
            if len(before) < limits[0] and any(t.signed_by_another for t in lost):
                assert handed_a_hop, "a hop went for something other than a newer hop"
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
