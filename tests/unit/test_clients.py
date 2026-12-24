"""Client registry loading and validation."""

from __future__ import annotations

import json

import pytest

from sts.clients import ClientKind, ClientRegistry, ClientRegistryError
from sts.keystore import PRIVATE_JWK_MEMBERS

from ..conftest import RegisteredClient  # noqa: TID252


def _registry_doc(rc: RegisteredClient, **overrides) -> dict:
    return {"clients": {rc.client_id: rc.registry_entry(**overrides)}}


def test_a_valid_registry_loads(registered_client: RegisteredClient) -> None:
    registry = ClientRegistry.from_mapping(_registry_doc(registered_client))

    client = registry.get(registered_client.client_id)
    assert client is not None
    assert client.client_id == registered_client.client_id
    assert client.kind is ClientKind.SERVICE
    assert client.active is True
    assert "inventory.read" in client.allowed_scopes
    assert len(registry) == 1
    assert registered_client.client_id in registry


def test_registry_keys_must_be_public(registered_client: RegisteredClient) -> None:
    """A private key in a registry file is a serious configuration error."""
    private_jwk = registered_client.private_key.as_dict(private=True)
    private_jwk["kid"] = registered_client.kid

    with pytest.raises(ClientRegistryError, match="PRIVATE key material"):
        ClientRegistry.from_mapping(_registry_doc(registered_client, jwks=[private_jwk]))


def test_each_key_must_carry_a_kid(registered_client: RegisteredClient) -> None:
    jwk = registered_client.public_jwk
    del jwk["kid"]
    with pytest.raises(ClientRegistryError, match="must carry a 'kid'"):
        ClientRegistry.from_mapping(_registry_doc(registered_client, jwks=[jwk]))


def test_duplicate_kids_within_one_client_are_rejected(registered_client: RegisteredClient) -> None:
    jwk = registered_client.public_jwk
    with pytest.raises(ClientRegistryError, match="duplicate 'kid'"):
        ClientRegistry.from_mapping(_registry_doc(registered_client, jwks=[jwk, dict(jwk)]))


@pytest.mark.parametrize("member", ["exp", "nbf", "iat", "revoked"])
def test_a_registered_key_cannot_carry_a_validity_period(
    registered_client: RegisteredClient, member: str
) -> None:
    """The offline verifier honours ``nbf`` and ``exp`` on a key. This server does
    not, and a key that looked as if it expired on its own would be a trap."""
    dated = dict(registered_client.public_jwk) | {member: 1_700_000_000}

    with pytest.raises(ClientRegistryError, match="validity period"):
        ClientRegistry.from_mapping(_registry_doc(registered_client, jwks=[dated]))


def test_unsupported_key_algorithm_is_rejected(registered_client: RegisteredClient) -> None:
    jwk = registered_client.public_jwk
    jwk["alg"] = "HS256"
    with pytest.raises(ClientRegistryError, match="not supported"):
        ClientRegistry.from_mapping(_registry_doc(registered_client, jwks=[jwk]))


def test_a_client_needs_at_least_one_key(registered_client: RegisteredClient) -> None:
    with pytest.raises(ClientRegistryError, match="non-empty list"):
        ClientRegistry.from_mapping(_registry_doc(registered_client, jwks=[]))


def test_unknown_kind_is_rejected(registered_client: RegisteredClient) -> None:
    with pytest.raises(ClientRegistryError, match="kind must be one of"):
        ClientRegistry.from_mapping(_registry_doc(registered_client, kind="robot"))


def test_negative_delegation_depth_is_rejected(registered_client: RegisteredClient) -> None:
    with pytest.raises(ClientRegistryError, match="max_delegation_depth"):
        ClientRegistry.from_mapping(_registry_doc(registered_client, max_delegation_depth=-1))


def test_registry_must_have_a_clients_object() -> None:
    for bad in ({}, {"clients": []}, {"clients": "x"}):
        with pytest.raises(ClientRegistryError, match="'clients' object"):
            ClientRegistry.from_mapping(bad)


def test_unknown_client_returns_none(registry: ClientRegistry) -> None:
    assert registry.get("does-not-exist") is None


def test_an_empty_registry_authenticates_nobody() -> None:
    """A server with no registered clients must reject everything."""
    registry = ClientRegistry.empty()
    assert len(registry) == 0
    assert registry.get("anyone") is None


def test_loading_from_a_file(tmp_path, registered_client: RegisteredClient) -> None:
    path = tmp_path / "clients.json"
    path.write_text(json.dumps(_registry_doc(registered_client)), encoding="utf-8")

    registry = ClientRegistry.from_file(path)

    assert registry.client_ids() == (registered_client.client_id,)


def test_missing_file_is_a_clear_error(tmp_path) -> None:
    with pytest.raises(ClientRegistryError, match="not found"):
        ClientRegistry.from_file(tmp_path / "nope.json")


def test_malformed_file_is_a_clear_error(tmp_path) -> None:
    path = tmp_path / "clients.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ClientRegistryError, match="invalid JSON"):
        ClientRegistry.from_file(path)


def test_the_example_registry_in_the_repository_loads() -> None:
    """It shipped with placeholder keys, so copying it as its own comment
    suggested stopped the server at start-up."""
    from pathlib import Path

    example = Path(__file__).resolve().parents[2] / "clients.example.json"

    registry = ClientRegistry.from_file(example)

    assert len(registry) == 4
    assert registry.get("decommissioned-bot").active is False
    orders = registry.get("orders-api")
    # Limited to the resource it serves; the global flag is no longer the example.
    assert orders.may_introspect is False
    assert orders.may_introspect_audiences == orders.serves_audiences
    assert all(registry.get(client_id).owner for client_id in registry.client_ids())
    for entry in json.loads(example.read_text(encoding="utf-8"))["clients"].values():
        for jwk in entry["jwks"]:
            assert not PRIVATE_JWK_MEMBERS & set(jwk), "the example ships private key material"
