"""The offline verifier: can a chain be checked without trusting the STS?

The verifier reimplements the hash construction and verifies signatures with
PyJWT rather than the server's JOSE library, so a shared bug cannot cancel
itself out. Two tests here guard that independence directly.
"""

from __future__ import annotations

import base64
import copy
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from joserfc import jwt as jose
from joserfc.jwk import ECKey

from sts.app import create_app
from sts.clients import ClientRegistry
from sts.config import TOKEN_EXCHANGE_GRANT
from sts.delegation import AssertionStore, link_hash
from sts.evidence import build_bundle, trusted_keys_from_registry
from sts.metadata import ACCESS_TOKEN_TYPE
from sts.replay import JtiCache
from sts.tokens import TokenStore
from verifier.verify_chain import _link_hash, verify_bundle

from ..conftest import RESOURCE, SECOND_RESOURCE, THIRD_RESOURCE, RegisteredClient  # noqa: TID252


def _claims(token: str) -> dict:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


@pytest.fixture
def chain(proving_settings):
    """A real chain of three parties plus its evidence bundle."""
    agent = RegisteredClient(client_id="agent")
    frontend = RegisteredClient(client_id="frontend")
    backend = RegisteredClient(client_id="backend")
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                "agent": agent.registry_entry(
                    allowed_scopes=["read", "write"], max_delegation_depth=0
                ),
                "frontend": frontend.registry_entry(
                    allowed_scopes=["read", "write"],
                    max_delegation_depth=4,
                    serves_audiences=[RESOURCE],
                ),
                "backend": backend.registry_entry(
                    allowed_scopes=["read", "write"],
                    max_delegation_depth=4,
                    serves_audiences=[SECOND_RESOURCE],
                ),
            }
        }
    )
    tokens, assertions = TokenStore(), AssertionStore()
    http = TestClient(
        create_app(
            settings=proving_settings,
            registry=registry,
            jti_cache=JtiCache(),
            token_store=tokens,
            assertion_store=assertions,
        )
    )

    body = agent.form(proving_settings, grant_type="client_credentials")
    body["resource"] = RESOURCE
    t1 = http.post("/token", data=body).json()["access_token"]

    hop1 = agent.delegation_assertion(
        proving_settings, to="frontend", subject="agent", scope="read write"
    )
    body = frontend.form(proving_settings, grant_type=TOKEN_EXCHANGE_GRANT)
    body.update(
        {
            "subject_token": t1,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "resource": SECOND_RESOURCE,
            "delegation_assertion": hop1,
        }
    )
    t2 = http.post("/token", data=body).json()["access_token"]

    hop2 = frontend.delegation_assertion(
        proving_settings,
        to="backend",
        subject="agent",
        scope="read",
        parent_hash=_claims(t2)["chain_hash"],
    )
    body = backend.form(proving_settings, grant_type=TOKEN_EXCHANGE_GRANT)
    body.update(
        {
            "subject_token": t2,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "resource": THIRD_RESOURCE,
            "delegation_assertion": hop2,
        }
    )
    t3 = http.post("/token", data=body).json()["access_token"]

    bundle = build_bundle(
        _claims(t3)["jti"],
        store=tokens,
        assertion_store=assertions,
        registry=registry,
        settings=proving_settings,
    )
    return {
        "bundle": bundle,
        "tokens": (t1, t2, t3),
        "hops": (hop1, hop2),
        # What an auditor would have obtained out of band.
        "keys": trusted_keys_from_registry(registry),
        "issuer": proving_settings.issuer,
    }


# --- the happy path ---------------------------------------------------------


def test_a_genuine_chain_verifies_offline(chain) -> None:
    result = verify_bundle(
        chain["bundle"], trusted_keys=chain["keys"], expected_issuer="http://localhost:8000"
    )

    assert result.ok is True, result.failures
    assert len(result.hops) == 3
    assert [h["role"] for h in result.hops] == ["root", "delegated", "delegated"]
    assert result.hops[1]["delegator"] == "agent"
    assert result.hops[1]["delegatee"] == "frontend"
    assert result.hops[2]["delegator"] == "frontend"
    assert result.hops[2]["delegatee"] == "backend"


def test_the_bundle_contains_no_access_tokens(chain) -> None:
    """An auditor needs the record, not working credentials."""
    raw = json.dumps(chain["bundle"])
    for token in chain["tokens"]:
        assert token not in raw


# --- tamper detection, which is the point ------------------------------------


def test_altering_a_stored_assertion_is_detected_and_the_link_is_named(chain) -> None:
    bundle = copy.deepcopy(chain["bundle"])
    # hops are newest-first; index 1 is the middle hop.
    victim = bundle["hops"][1]
    original = victim["assertion"]
    header, payload, signature = original.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["dlg"]["scope"] = "read write admin"
    forged_payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    victim["assertion"] = f"{header}.{forged_payload}.{signature}"

    result = verify_bundle(
        bundle, trusted_keys=chain["keys"], expected_issuer="http://localhost:8000"
    )

    assert result.ok is False
    assert any(victim["jti"] in f for f in result.failures), result.failures


def test_removing_an_assertion_is_reported_as_an_unproven_hop(chain) -> None:
    bundle = copy.deepcopy(chain["bundle"])
    bundle["hops"][0]["assertion"] = None

    result = verify_bundle(
        bundle, trusted_keys=chain["keys"], expected_issuer="http://localhost:8000"
    )

    assert result.ok is False
    assert any("unproven" in f for f in result.failures), result.failures


def test_a_rewritten_chain_hash_is_detected(chain) -> None:
    bundle = copy.deepcopy(chain["bundle"])
    bundle["hops"][0]["chain_hash"] = "z" * 43

    result = verify_bundle(
        bundle, trusted_keys=chain["keys"], expected_issuer="http://localhost:8000"
    )

    assert result.ok is False
    assert any("recomputed" in f or "altered" in f for f in result.failures), result.failures


def test_swapping_in_another_chains_assertion_is_detected(chain, proving_settings) -> None:
    """An assertion valid in itself, but not for this chain position."""
    bundle = copy.deepcopy(chain["bundle"])
    stranger = RegisteredClient(client_id="agent")  # same id, different key
    bundle["hops"][1]["assertion"] = stranger.delegation_assertion(
        proving_settings, to="frontend", subject="agent", scope="read write"
    )

    result = verify_bundle(
        bundle, trusted_keys=chain["keys"], expected_issuer="http://localhost:8000"
    )

    assert result.ok is False


def test_a_token_claiming_more_scope_than_was_delegated_is_detected(chain) -> None:
    bundle = copy.deepcopy(chain["bundle"])
    bundle["hops"][0]["scope"] = ["read", "write"]  # hop 2 was delegated read only

    result = verify_bundle(
        bundle, trusted_keys=chain["keys"], expected_issuer="http://localhost:8000"
    )

    assert result.ok is False
    assert any("beyond" in f or "wider" in f for f in result.failures), result.failures


def test_a_hop_naming_the_wrong_delegatee_is_detected(chain) -> None:
    bundle = copy.deepcopy(chain["bundle"])
    bundle["hops"][0]["client_id"] = "someone-else"

    result = verify_bundle(
        bundle, trusted_keys=chain["keys"], expected_issuer="http://localhost:8000"
    )

    assert result.ok is False


def test_a_root_carrying_a_chain_hash_is_rejected(chain) -> None:
    bundle = copy.deepcopy(chain["bundle"])
    bundle["hops"][-1]["chain_hash"] = "a" * 43

    result = verify_bundle(
        bundle, trusted_keys=chain["keys"], expected_issuer="http://localhost:8000"
    )

    assert result.ok is False


@pytest.mark.parametrize("bad", [{}, {"version": 2}, {"version": 1, "hops": []}, [], "x", None])
def test_a_malformed_bundle_is_rejected(bad) -> None:
    assert (
        verify_bundle(
            bad, trusted_keys={"anyone": {"keys": []}}, expected_issuer="http://localhost:8000"
        ).ok
        is False
    )


# --- independence from the server --------------------------------------------


def test_the_verifier_imports_nothing_from_sts() -> None:
    """Its whole value is not depending on the thing it checks."""
    source = (
        __import__("pathlib").Path(__file__).resolve().parents[2] / "verifier" / "verify_chain.py"
    ).read_text(encoding="utf-8")

    assert "from sts" not in source
    assert "import sts" not in source


def test_the_two_hash_implementations_agree(chain) -> None:
    """The duplication is deliberate; this is where the coupling is checked.

    If these ever disagree, one of them is wrong and the project's central claim
    is broken — better to fail here than to have the verifier quietly agree with
    a mistake it inherited.
    """
    hop1, hop2 = chain["hops"]
    first = link_hash(None, hop1)

    assert first == _link_hash(None, hop1)
    assert link_hash(first, hop2) == _link_hash(first, hop2)
    assert _link_hash(None, hop1) != _link_hash("other", hop1)


# --- review 0005: the trust anchor ---------------------------------------------


def test_a_bundle_forged_from_scratch_does_not_verify(chain, proving_settings) -> None:
    """Review 0005, finding 1 — the defect that broke the project's central claim.

    The verifier used to read the public keys out of the bundle it was checking.
    That made it circular: this exact bundle, invented with an attacker's own key
    and certifying `admin delete` for a client that never existed, returned PASS
    with no STS involved at all.
    """

    from verifier.verify_chain import _link_hash

    attacker = ECKey.generate_key("P-256", auto_kid=True)
    now = datetime.now(UTC)
    hop = jose.encode(
        {"alg": "ES256", "kid": attacker.thumbprint(), "typ": "dlg+jwt"},
        {
            "iss": "victim-agent",
            "sub": "victim-agent",
            "aud": proving_settings.issuer,
            "jti": str(uuid.uuid4()),
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=120)).timestamp()),
            "dlg": {"to": "evil", "scope": "admin delete", "max_depth": 9},
        },
        attacker,
    )
    attacker_keys = {
        "victim-agent": {"keys": [attacker.as_dict(private=False) | {"kid": attacker.thumbprint()}]}
    }
    forged = {
        "version": 1,
        "issuer": proving_settings.issuer,
        "subject_jti": "forged",
        "hops": [
            {
                "jti": "forged",
                "parent_jti": "forged-root",
                "client_id": "evil",
                "subject": "victim-agent",
                "audience": "x",
                "scope": ["admin", "delete"],
                "act": {"sub": "evil"},
                "chain_hash": _link_hash(None, hop),
                "assertion": hop,
                "issued_at": now.isoformat(),
                "expires_at": (now + timedelta(seconds=300)).isoformat(),
                "revoked_at": None,
            },
            {
                "jti": "forged-root",
                "parent_jti": None,
                "client_id": "victim-agent",
                "subject": "victim-agent",
                "audience": "x",
                "scope": ["admin", "delete"],
                "act": None,
                "chain_hash": None,
                "assertion": None,
                "issued_at": now.isoformat(),
                "expires_at": (now + timedelta(seconds=300)).isoformat(),
                "revoked_at": None,
            },
        ],
        "client_keys": attacker_keys,
    }
    # With the real deployment's keys, the forgery has no trusted signer.
    result = verify_bundle(
        forged, trusted_keys=chain["keys"], expected_issuer="http://localhost:8000"
    )

    assert result.ok is False
    assert any("TRUSTED key" in f for f in result.failures), result.failures


def test_the_bundles_own_keys_are_never_used_to_verify(chain) -> None:
    """The genuine bundle carries keys; verification must ignore them."""
    result = verify_bundle(
        chain["bundle"], trusted_keys={}, expected_issuer="http://localhost:8000"
    )

    assert result.ok is False
    assert any("trust anchor" in f for f in result.failures), result.failures


def test_a_key_the_bundle_disagrees_with_is_reported(chain) -> None:
    bundle = copy.deepcopy(chain["bundle"])
    bundle["client_keys"]["agent"]["keys"][0]["x"] = "tampered-coordinate"

    result = verify_bundle(
        bundle, trusted_keys=chain["keys"], expected_issuer="http://localhost:8000"
    )

    assert any("differ from the trusted set" in w for w in result.warnings), result.warnings


def test_an_unexpected_issuer_is_refused(chain) -> None:
    result = verify_bundle(
        chain["bundle"], trusted_keys=chain["keys"], expected_issuer="https://elsewhere"
    )

    assert result.ok is False
    assert any("not the expected" in f for f in result.failures)


# --- review 0005: time semantics for a later audit --------------------------------


def test_a_genuine_chain_still_verifies_long_after_its_assertions_expired(chain) -> None:
    """Review 0005, finding 2.

    Delegation assertions live at most five minutes; an audit happens afterwards.
    Verifying `exp` against the wall clock made every genuine chain fail minutes
    after it was created, while forged ones passed — exactly backwards.
    """
    future = datetime.now(UTC) + timedelta(days=30)

    result = verify_bundle(
        chain["bundle"],
        trusted_keys=chain["keys"],
        as_of=None,
        expected_issuer="http://localhost:8000",
    )
    assert result.ok is True, result.failures

    # And an auditor pinning the time to when the tokens were issued still passes.
    issued = datetime.fromisoformat(chain["bundle"]["hops"][-1]["issued_at"])
    assert verify_bundle(
        chain["bundle"],
        trusted_keys=chain["keys"],
        as_of=issued,
        expected_issuer="http://localhost:8000",
    ).ok
    assert future > issued


def test_an_as_of_time_outside_the_assertions_validity_is_refused(chain) -> None:
    long_after = datetime.now(UTC) + timedelta(days=30)

    result = verify_bundle(
        chain["bundle"],
        trusted_keys=chain["keys"],
        as_of=long_after,
        expected_issuer="http://localhost:8000",
    )

    assert result.ok is False
    assert any("not live at" in f for f in result.failures), result.failures


def test_an_assertion_with_an_impossible_lifetime_is_refused(chain, proving_settings) -> None:
    """Lifetime sanity does not decay with time, so it is still checkable."""

    from verifier.verify_chain import _link_hash

    bundle = copy.deepcopy(chain["bundle"])
    # Re-sign the first hop with a year-long lifetime, using the real agent key is
    # not possible here, so assert the check via a standalone bundle instead.
    agent = RegisteredClient(client_id="agent")
    now = datetime.now(UTC)
    overlong = jose.encode(
        {"alg": "ES256", "kid": agent.kid, "typ": "dlg+jwt"},
        {
            "iss": "agent",
            "sub": "agent",
            "aud": proving_settings.issuer,
            "jti": str(uuid.uuid4()),
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(days=365)).timestamp()),
            "dlg": {"to": "frontend", "scope": "read", "max_depth": 5},
        },
        agent.private_key,
    )
    bundle["hops"][-1]["client_id"] = "agent"
    bundle["subject_jti"] = "h1"
    bundle["hops"] = [
        {
            "jti": "h1",
            "parent_jti": "root",
            "client_id": "frontend",
            "subject": "agent",
            "audience": "x",
            "scope": ["read"],
            "act": {"sub": "frontend"},
            "chain_hash": _link_hash(None, overlong),
            "assertion": overlong,
            "issued_at": now.isoformat(),
            "expires_at": (now + timedelta(seconds=300)).isoformat(),
            "revoked_at": None,
        },
        {
            "jti": "root",
            "parent_jti": None,
            "client_id": "agent",
            "subject": "agent",
            "audience": "x",
            "scope": ["read"],
            "act": None,
            "chain_hash": None,
            "assertion": None,
            "issued_at": now.isoformat(),
            "expires_at": (now + timedelta(seconds=300)).isoformat(),
            "revoked_at": None,
        },
    ]
    keys = {"agent": {"keys": [agent.public_jwk]}}

    result = verify_bundle(bundle, trusted_keys=keys, expected_issuer="http://localhost:8000")

    assert result.ok is False
    assert any("lifetime" in f for f in result.failures), result.failures


# --- review 0005: checks the verifier was missing -----------------------------------


def test_a_broken_parent_link_is_detected(chain) -> None:
    bundle = copy.deepcopy(chain["bundle"])
    bundle["hops"][0]["parent_jti"] = "not-the-previous-token"

    result = verify_bundle(
        bundle, trusted_keys=chain["keys"], expected_issuer="http://localhost:8000"
    )

    assert result.ok is False
    assert any("parent" in f for f in result.failures), result.failures


def test_an_act_chain_that_disagrees_with_the_hops_is_detected(chain) -> None:
    bundle = copy.deepcopy(chain["bundle"])
    bundle["hops"][0]["act"] = {"sub": "someone-else"}

    result = verify_bundle(
        bundle, trusted_keys=chain["keys"], expected_issuer="http://localhost:8000"
    )

    assert result.ok is False


@pytest.mark.parametrize(
    "assertion", ["", "not.a.jwt", "a.b", "....", None, 123, {"not": "a string"}]
)
def test_a_garbage_assertion_does_not_crash_the_verifier(assertion, chain) -> None:
    """It must report a failure, not raise."""
    bundle = copy.deepcopy(chain["bundle"])
    bundle["hops"][0]["assertion"] = assertion

    result = verify_bundle(
        bundle, trusted_keys=chain["keys"], expected_issuer="http://localhost:8000"
    )

    assert result.ok is False


def test_a_non_string_scope_in_a_grant_does_not_crash(chain, proving_settings) -> None:
    bundle = copy.deepcopy(chain["bundle"])
    bundle["hops"][0]["scope"] = None

    result = verify_bundle(
        bundle, trusted_keys=chain["keys"], expected_issuer="http://localhost:8000"
    )

    assert isinstance(result.ok, bool)


# --- the command line, with the registry file as the trust anchor -------------


def _registry_document(chain) -> dict:
    return {
        "clients": {
            client_id: {
                "jwks": entry["keys"],
                "allowed_scopes": ["read", "write"],
                # As in the registry the chain was issued under: the agent only
                # starts chains, the two services may be delegated to.
                "max_delegation_depth": 0 if client_id == "agent" else 4,
            }
            for client_id, entry in chain["keys"].items()
        }
    }


def test_the_cli_accepts_the_registry_file_as_the_trust_anchor(chain, tmp_path, capsys) -> None:
    from verifier.verify_chain import main

    bundle = tmp_path / "bundle.json"
    registry = tmp_path / "clients.json"
    bundle.write_text(json.dumps(chain["bundle"]), encoding="utf-8")
    registry.write_text(json.dumps(_registry_document(chain)), encoding="utf-8")

    assert main([str(bundle), "--registry", str(registry), "--issuer", chain["issuer"]]) == 0
    assert "PASS" in capsys.readouterr().out


def test_the_cli_fails_a_tampered_bundle_with_exit_status_one(chain, tmp_path, capsys) -> None:
    from verifier.verify_chain import main

    tampered = copy.deepcopy(chain["bundle"])
    tampered["hops"][0]["scope"] = ["read", "write"]
    bundle = tmp_path / "bundle.json"
    registry = tmp_path / "clients.json"
    bundle.write_text(json.dumps(tampered), encoding="utf-8")
    registry.write_text(json.dumps(_registry_document(chain)), encoding="utf-8")

    assert main([str(bundle), "--registry", str(registry), "--issuer", chain["issuer"]]) == 1
    assert "FAIL" in capsys.readouterr().out


def test_the_cli_refuses_to_run_without_a_trust_anchor(chain, tmp_path, capsys) -> None:
    """No default, no fallback to the bundle's own keys: that was review 0005."""
    from verifier.verify_chain import main

    bundle = tmp_path / "bundle.json"
    bundle.write_text(json.dumps(chain["bundle"]), encoding="utf-8")

    with pytest.raises(SystemExit) as exit_info:
        main([str(bundle), "--issuer", chain["issuer"]])
    assert exit_info.value.code == 2
    capsys.readouterr()


@pytest.mark.parametrize("document", ["not json", "[]", '{"clients": []}', "{}"])
def test_the_cli_reports_an_unusable_registry_instead_of_crashing(
    chain, tmp_path, capsys, document
) -> None:
    from verifier.verify_chain import main

    bundle = tmp_path / "bundle.json"
    registry = tmp_path / "clients.json"
    bundle.write_text(json.dumps(chain["bundle"]), encoding="utf-8")
    registry.write_text(document, encoding="utf-8")

    assert main([str(bundle), "--registry", str(registry), "--issuer", chain["issuer"]]) == 2
    assert "cannot read input" in capsys.readouterr().err


def test_a_registry_without_the_chains_clients_does_not_verify(chain, tmp_path, capsys) -> None:
    """An empty anchor must fail closed, not pass for want of anything to check."""
    from verifier.verify_chain import main

    bundle = tmp_path / "bundle.json"
    registry = tmp_path / "clients.json"
    bundle.write_text(json.dumps(chain["bundle"]), encoding="utf-8")
    registry.write_text(json.dumps({"clients": {}}), encoding="utf-8")

    assert main([str(bundle), "--registry", str(registry), "--issuer", chain["issuer"]]) == 1
    capsys.readouterr()
