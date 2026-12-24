"""The verifier, after a cold read found it wrong in both directions.

It failed genuine evidence (clock tolerance, ``--as-of``), it crashed on input
an attacker could reach, and it passed things it should not have (a signer the
registry had disabled, a record with nobody named in it, another deployment's
bundle). Each is pinned here. ``docs/reviews/0006-phase-5.md`` has the story.
"""

from __future__ import annotations

import base64
import copy
import json
from datetime import UTC, datetime, timedelta

import pytest

from verifier.verify_chain import (
    INTERNAL_ERROR,
    _link_hash,
    _render,
    keys_from_registry,
    main,
    scope_limits_from_registry,
    verify_bundle,
)

from ..chains import build_chain  # noqa: TID252
from .test_verifier_checks import ISSUER as SYNTHETIC_ISSUER
from .test_verifier_checks import SUBJECT, Signer, _assertion, build


def _b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def _decided(result) -> None:
    """The verifier reached its verdict by checking, not by catching a crash."""
    assert not [f for f in result.failures if f.startswith(INTERNAL_ERROR)], result.failures


@pytest.fixture(scope="module")
def chain():
    return build_chain()


def _verify(chain, bundle=None, **kwargs):
    kwargs.setdefault("expected_issuer", chain["settings"].issuer)
    return verify_bundle(bundle or chain["bundle"], trusted_keys=chain["keys"], **kwargs)


# --- genuine evidence must not fail ---------------------------------------------


@pytest.mark.parametrize(
    ("offset", "lifetime"),
    [(40, 240), (-270, 240)],
    ids=["delegator's clock 40s ahead", "assertion expired 30s before the exchange"],
)
def test_evidence_the_server_accepted_within_its_clock_tolerance_verifies(offset, lifetime) -> None:
    """The server allows 60 seconds either way. The verifier allowed none, so it
    failed evidence that was genuine and that the server had been right to take."""
    from sts.config import TOKEN_EXCHANGE_GRANT
    from sts.evidence import build_bundle, trusted_keys_from_registry
    from sts.metadata import ACCESS_TOKEN_TYPE

    from ..chains import claims_of  # noqa: TID252
    from ..conftest import SECOND_RESOURCE  # noqa: TID252

    world = build_chain()
    settings, http = world["settings"], world["http"]
    agent, frontend = world["clients"]["agent"], world["clients"]["frontend"]
    root = world["tokens"][0]
    skewed = agent.delegation_assertion(
        settings,
        to="frontend",
        subject="agent",
        scope="read",
        now=datetime.now(UTC) + timedelta(seconds=offset),
        lifetime_seconds=lifetime,
    )
    body = frontend.form(settings, grant_type=TOKEN_EXCHANGE_GRANT)
    body.update(
        {
            "subject_token": root,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "resource": SECOND_RESOURCE,
            "delegation_assertion": skewed,
        }
    )
    response = http.post("/token", data=body)
    assert response.status_code == 200, "the server is expected to accept this"

    app = http.app
    bundle = build_bundle(
        claims_of(response.json()["access_token"])["jti"],
        store=app.state.token_store,
        assertion_store=app.state.assertion_store,
        registry=world["registry"],
        settings=settings,
    )
    keys = trusted_keys_from_registry(world["registry"])

    accepted = verify_bundle(bundle, trusted_keys=keys, expected_issuer=settings.issuer)
    assert accepted.ok, accepted.failures

    strict = verify_bundle(
        bundle, trusted_keys=keys, expected_issuer=settings.issuer, clock_skew_seconds=0
    )
    assert strict.ok is False, "with no tolerance this evidence is exactly what should fail"


def _spread_out_chain():
    """Two hops eight seconds apart, each authorised by a five-second assertion.

    No single instant lies inside both assertions' lifetimes.
    """
    agent, frontend, backend = Signer(SUBJECT), Signer("frontend"), Signer("backend")
    start = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    second = start + timedelta(seconds=8)
    first_hop = _assertion(agent, to="frontend", issued=start, lifetime=5)
    first_hash = _link_hash(None, first_hop)
    second_hop = _assertion(
        frontend, to="backend", parent_hash=first_hash, issued=second, lifetime=5
    )
    expires = (start + timedelta(seconds=300)).isoformat()

    def record(jti, parent, client, act, chain_hash, assertion, issued):
        return {
            "jti": jti,
            "parent_jti": parent,
            "client_id": client,
            "subject": SUBJECT,
            "audience": "https://api.example.com/x",
            "scope": ["read"],
            "act": act,
            "chain_hash": chain_hash,
            "assertion": assertion,
            "issued_at": issued.isoformat(),
            "expires_at": expires,
            "revoked_at": None,
        }

    bundle = {
        "version": 1,
        "issuer": SYNTHETIC_ISSUER,
        "subject_jti": "t3",
        "hops": [
            record(
                "t3",
                "t2",
                "backend",
                {"sub": "backend", "act": {"sub": "frontend"}},
                _link_hash(first_hash, second_hop),
                second_hop,
                second,
            ),
            record("t2", "t1", "frontend", {"sub": "frontend"}, first_hash, first_hop, start),
            record("t1", None, SUBJECT, None, None, None, start),
        ],
        "client_keys": {},
    }
    keys = {SUBJECT: agent.jwks(), "frontend": frontend.jwks(), "backend": backend.jwks()}
    return bundle, keys, start


def test_a_chain_whose_hops_are_far_apart_can_be_audited_as_of_a_known_moment() -> None:
    """`--as-of` used to apply one instant to every hop, so this chain could not
    pass for any value of it."""
    bundle, keys, start = _spread_out_chain()

    def audit(as_of):
        return verify_bundle(
            bundle,
            trusted_keys=keys,
            expected_issuer=SYNTHETIC_ISSUER,
            as_of=as_of,
            clock_skew_seconds=0,
        )

    assert audit(None).ok
    in_use = audit(start + timedelta(seconds=10))
    assert in_use.ok, in_use.failures

    before_it_existed = audit(start - timedelta(minutes=10))
    assert before_it_existed.ok is False
    assert any("dated after" in f for f in before_it_existed.failures)

    after_it_expired = audit(start + timedelta(hours=1))
    assert after_it_expired.ok is False
    assert any("not live at" in f for f in after_it_expired.failures)


# --- input that used to crash it -------------------------------------------------


@pytest.mark.parametrize("alg", ["RS256", "PS256", "HS256", "none", "EdDSA", 5])
def test_a_header_algorithm_that_does_not_fit_the_trusted_key_fails_the_hop(chain, alg) -> None:
    """RS256 over an EC key raised inside the JWT library: no verdict at all."""
    tampered = copy.deepcopy(chain["bundle"])
    _, payload, signature = tampered["hops"][0]["assertion"].split(".")
    header = {"alg": alg, "typ": "dlg+jwt", "kid": chain["clients"]["frontend"].kid}
    tampered["hops"][0]["assertion"] = f"{_b64(header)}.{payload}.{signature}"

    result = _verify(chain, tampered)

    assert result.ok is False
    _decided(result)


@pytest.mark.parametrize("claim", ["exp", "iat"])
@pytest.mark.parametrize("value", [float("inf"), float("nan"), 1e30, True])
def test_a_trusted_signer_cannot_crash_the_verifier_with_an_impossible_time(claim, value) -> None:
    """A compromised or careless delegator signs `exp: Infinity`."""
    agent, frontend = Signer(SUBJECT), Signer("frontend")
    hostile = _assertion(agent, to="frontend")
    header, payload, _ = hostile.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims[claim] = value
    resigned = agent.sign(claims)
    bundle, _ = build(assertion=resigned)
    bundle["hops"][0]["chain_hash"] = _link_hash(None, resigned)

    result = verify_bundle(
        bundle,
        trusted_keys={SUBJECT: agent.jwks(), "frontend": frontend.jwks()},
        expected_issuer=SYNTHETIC_ISSUER,
    )

    assert result.ok is False
    _decided(result)


@pytest.mark.parametrize("keys", [[], ["x"], "keys", 5, None, {}])
def test_trusted_keys_of_the_wrong_shape_fail_cleanly(chain, keys) -> None:
    result = verify_bundle(
        chain["bundle"], trusted_keys=keys, expected_issuer=chain["settings"].issuer
    )

    assert result.ok is False
    _decided(result)


@pytest.mark.parametrize("document", ["[]", '[{"version": 1}]', '"x"', "5", "null"])
def test_the_cli_answers_for_a_bundle_that_is_not_an_object(
    chain, tmp_path, capsys, document
) -> None:
    bundle, registry = tmp_path / "bundle.json", tmp_path / "clients.json"
    bundle.write_text(document, encoding="utf-8")
    registry.write_text(json.dumps({"clients": {}}), encoding="utf-8")

    status = main([str(bundle), "--registry", str(registry), "--issuer", "https://x.example"])

    assert status == 1
    assert "FAIL" in capsys.readouterr().out


def test_the_cli_refuses_a_keys_file_that_is_a_list(chain, tmp_path, capsys) -> None:
    bundle, keys = tmp_path / "bundle.json", tmp_path / "keys.json"
    bundle.write_text(json.dumps(chain["bundle"]), encoding="utf-8")
    keys.write_text("[]", encoding="utf-8")

    assert main([str(bundle), "--keys", str(keys), "--issuer", chain["settings"].issuer]) == 2
    assert "cannot read input" in capsys.readouterr().err


def test_a_check_that_raises_is_reported_as_a_failure_not_a_pass(chain, monkeypatch) -> None:
    """The net itself: if some future check raises, the verdict is FAIL."""
    from verifier import verify_chain

    def explode(*args, **kwargs):
        raise RuntimeError("a bug nobody has found yet")

    monkeypatch.setattr(verify_chain, "_link_hash", explode)

    result = _verify(chain)

    assert result.ok is False
    assert any(f.startswith(INTERNAL_ERROR) for f in result.failures)


# --- things that used to pass ---------------------------------------------------


def test_the_cli_will_not_run_without_being_told_which_deployment(chain, tmp_path, capsys) -> None:
    """A bundle from another deployment is consistent with itself, so without an
    expected issuer it verified."""
    bundle, registry = tmp_path / "bundle.json", tmp_path / "clients.json"
    bundle.write_text(json.dumps(chain["bundle"]), encoding="utf-8")
    registry.write_text(json.dumps({"clients": {}}), encoding="utf-8")

    with pytest.raises(SystemExit) as exit_info:
        main([str(bundle), "--registry", str(registry)])

    assert exit_info.value.code == 2
    assert "--issuer" in capsys.readouterr().err


@pytest.mark.parametrize("issuer", ["", None])
def test_the_library_will_not_verify_without_an_expected_issuer(chain, issuer) -> None:
    result = verify_bundle(chain["bundle"], trusted_keys=chain["keys"], expected_issuer=issuer)

    assert result.ok is False
    assert any("expected issuer" in f for f in result.failures)


def _registry_document(chain, **per_client):
    return {
        "clients": {
            client_id: {
                "jwks": entry["keys"],
                "allowed_scopes": ["read", "write"],
                "max_delegation_depth": 0 if client_id == "agent" else 4,
                **per_client.get(client_id, {}),
            }
            for client_id, entry in chain["keys"].items()
        }
    }


def test_a_signer_the_registry_has_disabled_is_not_trusted(chain) -> None:
    document = _registry_document(chain, frontend={"active": False})

    refused = verify_bundle(
        chain["bundle"],
        trusted_keys=keys_from_registry(document),
        expected_issuer=chain["settings"].issuer,
    )
    assert refused.ok is False
    assert any("no TRUSTED key for 'frontend'" in f for f in refused.failures)

    deliberately = verify_bundle(
        chain["bundle"],
        trusted_keys=keys_from_registry(document, include_inactive=True),
        expected_issuer=chain["settings"].issuer,
    )
    assert deliberately.ok, "an auditor may still choose to trust a since-disabled client"


@pytest.mark.parametrize("active", ["false", 0, None])
def test_only_a_real_true_counts_as_active_in_the_registry(chain, active) -> None:
    """The server refuses such a registry outright; the verifier must not read
    it more generously than the server would."""
    document = _registry_document(chain, frontend={"active": active})

    assert "frontend" not in keys_from_registry(document)


def test_a_record_cannot_give_a_client_more_than_the_registry_allows(chain) -> None:
    """The server would never have issued it, so a bundle saying so is wrong."""
    document = _registry_document(chain, backend={"allowed_scopes": []})

    result = verify_bundle(
        chain["bundle"],
        trusted_keys=keys_from_registry(document),
        expected_issuer=chain["settings"].issuer,
        scope_limits=scope_limits_from_registry(document),
    )

    assert result.ok is False
    assert any("does not allow that client" in f for f in result.failures)


def test_a_hop_that_names_nobody_does_not_match_a_record_that_names_nobody() -> None:
    """`None == None`: an assertion with no `dlg.to` used to satisfy a record
    with no `client_id`, and the report read "agent -> None"."""
    agent = Signer(SUBJECT)
    nameless = agent.sign(
        {
            "iss": SUBJECT,
            "sub": SUBJECT,
            "aud": SYNTHETIC_ISSUER,
            "jti": "j",
            "iat": int(datetime.now(UTC).timestamp()),
            "exp": int((datetime.now(UTC) + timedelta(seconds=120)).timestamp()),
            "dlg": {"scope": "read", "max_depth": 5},
        }
    )
    bundle, trusted = build(assertion=nameless, hop_client_id=None, hop_act={"sub": None})
    bundle["hops"][0]["chain_hash"] = _link_hash(None, nameless)

    result = verify_bundle(bundle, trusted_keys=trusted, expected_issuer=SYNTHETIC_ISSUER)

    assert result.ok is False
    assert any("no usable client_id" in f for f in result.failures)


@pytest.mark.parametrize("field", ["jti", "client_id", "subject"])
@pytest.mark.parametrize("value", [None, "", "   ", 7])
def test_every_record_needs_real_identifiers(chain, field, value) -> None:
    tampered = copy.deepcopy(chain["bundle"])
    tampered["hops"][-1][field] = value
    if field == "jti":
        tampered["hops"][-2]["parent_jti"] = value

    result = _verify(chain, tampered)

    assert result.ok is False
    _decided(result)


def test_a_bundle_with_no_identifiers_at_all_does_not_verify(chain) -> None:
    """Every `jti` and the `subject_jti` removed: `None == None` all the way."""
    tampered = copy.deepcopy(chain["bundle"])
    tampered.pop("subject_jti")
    for hop in tampered["hops"]:
        hop.pop("jti")
        hop["parent_jti"] = None

    result = _verify(chain, tampered)

    assert result.ok is False
    _decided(result)


def test_two_records_cannot_share_an_identifier(chain) -> None:
    """Built so that the parent links still agree with each other: the middle
    record takes the root's identifier and everything pointing at it follows.
    Only the uniqueness rule is left to object."""
    tampered = copy.deepcopy(chain["bundle"])
    newest, middle, root = tampered["hops"]
    middle["jti"] = root["jti"]
    newest["parent_jti"] = root["jti"]

    result = _verify(chain, tampered)

    assert result.ok is False
    assert any("share a token identifier" in f for f in result.failures), result.failures


# --- revocation is shown ----------------------------------------------------------


def test_a_revoked_record_is_reported_wherever_the_result_is_read(chain) -> None:
    """A chain extended after its root was revoked verified, and nothing in the
    output said the word. A PASS is about authorisation, so it stays a PASS, but
    the reader is told."""
    revoked = copy.deepcopy(chain["bundle"])
    revoked["hops"][-1]["revoked_at"] = "2026-12-23T10:00:00+00:00"

    result = _verify(chain, revoked)

    assert result.ok
    assert any("revoked" in warning for warning in result.warnings)
    assert result.hops[0]["revoked_at"] == "2026-12-23T10:00:00+00:00"
    assert "REVOKED at 2026-12-23T10:00:00+00:00" in _render(result, revoked)


def test_the_pass_text_says_what_is_not_proven(chain) -> None:
    text = _render(_verify(chain), chain["bundle"])

    for phrase in ("issued at all", "identifiers", "audience", "revoked", "exact scope"):
        assert phrase in text, phrase


# --- a second cold read: what a PASS was still willing to say ---------------------


def test_a_bundle_with_no_delegation_in_it_is_not_a_pass(chain) -> None:
    """A root record typed by hand, no signature anywhere, printed "PASS - every
    hop is signed". There is nothing in it to verify, and it now says that."""
    root = copy.deepcopy(chain["bundle"]["hops"][-1])
    root["scope"] = ["read", "write", "admin"]
    bundle = {
        "version": 1,
        "issuer": chain["settings"].issuer,
        "subject_jti": root["jti"],
        "hops": [root],
        "client_keys": {},
    }

    result = _verify(chain, bundle)

    assert result.ok is False
    assert any("never delegated" in f for f in result.failures), result.failures
    assert "PASS" not in _render(result, bundle)


def test_a_chain_over_a_subject_who_never_signed_does_not_verify() -> None:
    """`backend` signs "to frontend, about agent", and the root record claims that
    backend holds a token whose subject is agent. The server cannot produce that:
    a root token's subject is the client it was issued to. The verifier took the
    first signer from that unsigned record, so anyone could be shown delegating
    somebody else's authority."""
    backend, frontend = Signer("backend"), Signer("frontend")
    proof = _assertion(backend, to="frontend", subject=SUBJECT)
    bundle, _ = build(assertion=proof, root_client_id="backend")
    bundle["hops"][0]["chain_hash"] = _link_hash(None, proof)

    result = verify_bundle(
        bundle,
        trusted_keys={"backend": backend.jwks(), "frontend": frontend.jwks()},
        expected_issuer=SYNTHETIC_ISSUER,
    )

    assert result.ok is False
    assert any("a root token's subject is its own client" in f for f in result.failures)


@pytest.mark.parametrize("version", [True, 1.0, "1", [1], None, 2])
def test_only_the_integer_one_is_version_one(chain, version) -> None:
    """`True == 1` and `1.0 == 1` in Python."""
    tampered = copy.deepcopy(chain["bundle"])
    tampered["version"] = version

    result = _verify(chain, tampered)

    assert result.ok is False
    assert any("version" in f for f in result.failures)


def test_an_assertion_used_before_its_not_before_time_fails_the_hop() -> None:
    """The delegator signed `nbf` too; the verifier used to switch it off."""
    agent, frontend = Signer(SUBJECT), Signer("frontend")
    issued = datetime.now(UTC)
    keys = {SUBJECT: agent.jwks(), "frontend": frontend.jwks()}

    def audit(nbf_offset: int):
        proof = _assertion(agent, to="frontend", issued=issued)
        payload = proof.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        claims["nbf"] = int(issued.timestamp()) + nbf_offset
        resigned = agent.sign(claims)
        bundle, _ = build(assertion=resigned, issued=issued)
        bundle["hops"][0]["chain_hash"] = _link_hash(None, resigned)
        return verify_bundle(bundle, trusted_keys=keys, expected_issuer=SYNTHETIC_ISSUER)

    assert audit(-10).ok, "an nbf already passed must not fail the hop"
    too_early = audit(+200)
    assert too_early.ok is False
    assert any("before its nbf" in f for f in too_early.failures)


def test_the_cli_accepts_the_issuer_with_a_trailing_slash(chain, tmp_path, capsys) -> None:
    """The server drops one; an auditor copying a URL should not fail for it."""
    bundle, registry = tmp_path / "bundle.json", tmp_path / "clients.json"
    bundle.write_text(json.dumps(chain["bundle"]), encoding="utf-8")
    registry.write_text(json.dumps(_registry_document(chain)), encoding="utf-8")

    status = main(
        [str(bundle), "--registry", str(registry), "--issuer", chain["settings"].issuer + "/"]
    )

    assert status == 0
    capsys.readouterr()


def test_the_cli_reports_json_nested_too_deeply_to_read(chain, tmp_path, capsys) -> None:
    bundle, registry = tmp_path / "bundle.json", tmp_path / "clients.json"
    bundle.write_text("[" * 200_000 + "]" * 200_000, encoding="utf-8")
    registry.write_text(json.dumps({"clients": {}}), encoding="utf-8")

    assert main([str(bundle), "--registry", str(registry), "--issuer", "https://x.example"]) == 2
    assert "cannot read input" in capsys.readouterr().err
