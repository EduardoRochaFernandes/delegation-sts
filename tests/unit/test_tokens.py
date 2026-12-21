"""Token store, scope narrowing and audience resolution."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from sts.config import Settings
from sts.errors import InvalidScope, InvalidTarget
from sts.tokens import (
    IssuedToken,
    TokenStore,
    TokenStoreFull,
    introspection_response,
    resolve_audience,
    resolve_scope,
)

from ..conftest import RESOURCE, RegisteredClient  # noqa: TID252


def _at(offset: int = 0) -> datetime:
    return datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC) + timedelta(seconds=offset)


def _token(jti: str = "t1", client_id: str = "c1", expires_in: int = 300) -> IssuedToken:
    return IssuedToken(
        jti=jti,
        client_id=client_id,
        subject=client_id,
        audience=RESOURCE,
        scope=frozenset({"inventory.read"}),
        issued_at=_at(),
        expires_at=_at(expires_in),
    )


# --- store -------------------------------------------------------------------


def test_a_recorded_token_can_be_found_and_is_active() -> None:
    store = TokenStore()
    store.record(_token())

    found = store.get("t1")
    assert found is not None
    assert found.is_active_at(_at(1)) is True


def test_an_expired_token_is_not_active() -> None:
    assert _token(expires_in=300).is_active_at(_at(301)) is False


def test_revocation_marks_the_token_inactive() -> None:
    store = TokenStore()
    store.record(_token())

    assert store.revoke("t1", now=_at(10)) is True

    found = store.get("t1")
    assert found is not None
    assert found.revoked_at == _at(10)
    assert found.is_active_at(_at(11)) is False


def test_revoking_twice_reports_no_further_change() -> None:
    store = TokenStore()
    store.record(_token())
    store.revoke("t1")
    assert store.revoke("t1") is False


def test_revoking_an_unknown_token_reports_no_change() -> None:
    assert TokenStore().revoke("nope") is False


def test_purge_drops_expired_records_and_frees_quota() -> None:
    store = TokenStore(max_tokens=10, max_tokens_per_client=2)
    store.record(_token("a", expires_in=30))
    store.record(_token("b", expires_in=30))

    assert store.count_for("c1") == 2
    assert store.purge(_at(31)) == 2
    assert store.count_for("c1") == 0
    assert len(store) == 0


def test_a_client_is_limited_to_its_own_token_quota() -> None:
    store = TokenStore(max_tokens=100, max_tokens_per_client=2)
    store.record(_token("a"))
    store.record(_token("b"))

    with pytest.raises(TokenStoreFull, match="per-client limit"):
        store.record(_token("c"))


def test_one_client_filling_its_quota_does_not_block_another() -> None:
    """The lesson from review 0002, applied before a reviewer had to repeat it."""
    store = TokenStore(max_tokens=100, max_tokens_per_client=1)
    store.record(_token("a", client_id="noisy"))

    with pytest.raises(TokenStoreFull):
        store.record(_token("b", client_id="noisy"))

    store.record(_token("c", client_id="quiet"))
    assert store.count_for("quiet") == 1


def test_a_duplicate_jti_is_refused() -> None:
    store = TokenStore()
    store.record(_token("a"))
    with pytest.raises(TokenStoreFull, match="duplicate jti"):
        store.record(_token("a"))


def test_store_limits_must_be_positive() -> None:
    with pytest.raises(ValueError, match="max_tokens"):
        TokenStore(max_tokens=0)
    with pytest.raises(ValueError, match="max_tokens_per_client"):
        TokenStore(max_tokens_per_client=0)


# --- scope --------------------------------------------------------------------


def test_an_omitted_scope_grants_everything_the_client_is_allowed() -> None:
    client = RegisteredClient().to_client(allowed_scopes=["a", "b"])
    assert resolve_scope(client, None) == frozenset({"a", "b"})


def test_a_supplied_but_empty_scope_is_an_error_not_the_default() -> None:
    """RFC 6749 §3.3 allows a default only for an *omitted* parameter."""
    client = RegisteredClient().to_client(allowed_scopes=["a", "b"])
    for empty in ("", "   ", "\t"):
        with pytest.raises(InvalidScope, match="supplied but empty"):
            resolve_scope(client, empty)


def test_a_requested_subset_is_granted() -> None:
    client = RegisteredClient().to_client(allowed_scopes=["a", "b", "c"])
    assert resolve_scope(client, "a c") == frozenset({"a", "c"})


def test_requesting_a_scope_the_client_lacks_is_refused() -> None:
    """Scope can only narrow; a client cannot widen its own entitlement."""
    client = RegisteredClient().to_client(allowed_scopes=["a"])
    with pytest.raises(InvalidScope, match="not permitted"):
        resolve_scope(client, "a admin")


def test_a_client_with_no_scopes_gets_none() -> None:
    client = RegisteredClient().to_client(allowed_scopes=[])
    assert resolve_scope(client, None) == frozenset()
    with pytest.raises(InvalidScope):
        resolve_scope(client, "anything")


@pytest.mark.parametrize("bad", ['a"b', "a\\b", "a\x7fb"])
def test_scope_syntax_from_rfc6749_is_enforced_on_request(bad: str) -> None:
    """The registry refuses these at load, so a request carrying one can only
    come from a client inventing it -- and is refused here too."""
    client = RegisteredClient().to_client(allowed_scopes=["a"])
    with pytest.raises(InvalidScope):
        resolve_scope(client, bad)


# --- audience -------------------------------------------------------------------


def test_a_single_configured_audience_is_used_by_default() -> None:
    settings = Settings(resource_audiences=(RESOURCE,))
    assert resolve_audience(settings, None) == RESOURCE


def test_a_matching_resource_parameter_is_honoured() -> None:
    settings = Settings(resource_audiences=(RESOURCE, "https://other/api"))
    assert resolve_audience(settings, "https://other/api") == "https://other/api"


def test_an_unknown_resource_is_refused() -> None:
    settings = Settings(resource_audiences=(RESOURCE,))
    with pytest.raises(InvalidTarget, match="unknown resource"):
        resolve_audience(settings, "https://evil.example.com/api")


def test_the_resource_parameter_is_required_when_several_are_configured() -> None:
    """Guessing an audience would mint a token replayable at the wrong service."""
    settings = Settings(resource_audiences=(RESOURCE, "https://other/api"))
    with pytest.raises(InvalidTarget, match="required"):
        resolve_audience(settings, None)


def test_a_server_with_no_configured_audience_refuses_to_issue() -> None:
    settings = Settings(resource_audiences=())
    with pytest.raises(InvalidTarget, match="no resource audiences configured"):
        resolve_audience(settings, None)


# --- introspection response ------------------------------------------------------


def test_an_inactive_token_reveals_nothing_but_its_state() -> None:
    """RFC 7662 §4: anything more turns introspection into an oracle."""
    settings = Settings(resource_audiences=(RESOURCE,))

    store = TokenStore()
    expired = _token(expires_in=1)
    store.record(expired)
    for record in (None, expired):
        body = introspection_response(record, settings=settings, store=store, now=_at(600))
        assert body == {"active": False}


def test_an_active_token_reports_the_rfc7662_members() -> None:
    settings = Settings(issuer="http://localhost:8000", resource_audiences=(RESOURCE,))

    store = TokenStore()
    record = _token()
    store.record(record)
    body = introspection_response(record, settings=settings, store=store, now=_at(1))

    assert body["active"] is True
    assert body["client_id"] == "c1"
    assert body["scope"] == "inventory.read"
    assert body["aud"] == RESOURCE
    assert body["iss"] == "http://localhost:8000"
    assert body["token_type"] == "Bearer"
    assert set(body) >= {"exp", "iat", "sub", "jti"}
