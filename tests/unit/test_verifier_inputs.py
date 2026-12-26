"""The verifier reads its inputs as strictly as the server reads them.

An outside audit compared the two programs. Every test here is a case in which
the verifier was the more generous of them, or in which what it printed was not
all it knew. ``docs/reviews/0009-outside-audit.md`` has the account; the other
direction, evidence the server accepted and the verifier refused, is
``tests/interop/test_server_verifier_agreement.py``.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from typing import Any

import pytest
from joserfc.jwk import ECKey

from verifier.verify_chain import (
    _render,
    clients_in_registry,
    keys_from_registry,
    main,
    scope_limits_from_registry,
    verify_bundle,
)

from ..chains import build_chain, claims_of  # noqa: TID252
from ..conftest import sign_by_hand, with_header  # noqa: TID252
from .test_verifier_audit import _registry_document
from .test_verifier_checks import ISSUER, R1, R2, SUBJECT, Signer, _assertion, build


@pytest.fixture(scope="module")
def chain():
    return build_chain()


def _hop(header: dict[str, Any] | None = None, **grant: Any):
    """The correct bundle, with these members added to its one grant."""
    agent, frontend = Signer(SUBJECT), Signer("frontend")
    raw = _assertion(
        agent,
        to="frontend",
        extra={"dlg": {"to": "frontend", "scope": "read", "max_depth": 5} | grant},
    )
    raw = with_header(raw, agent.key, **(header or {}))
    bundle, _ = build(assertion=raw)
    trusted = {SUBJECT: agent.jwks(), "frontend": frontend.jwks()}
    return bundle, verify_bundle(bundle, trusted_keys=trusted, expected_issuer=ISSUER)


def _failed_for(result, error: str) -> None:
    assert result.ok is False
    assert result.hops[-1]["error"] == error, result.failures


@pytest.mark.parametrize("audience", [{}, [R2], None, 5])
def test_a_record_addressed_to_nothing_readable_is_outside_what_was_allowed(audience) -> None:
    agent, frontend = Signer(SUBJECT), Signer("frontend")
    dlg = {"to": "frontend", "scope": "read", "max_depth": 5, "resource": [R2]}
    bundle, _ = build(assertion=_assertion(agent, to="frontend", extra={"dlg": dlg}))
    bundle["hops"][0]["audience"] = audience
    trusted = {SUBJECT: agent.jwks(), "frontend": frontend.jwks()}
    _failed_for(
        verify_bundle(bundle, trusted_keys=trusted, expected_issuer=ISSUER),
        "audience outside delegation",
    )


@pytest.mark.parametrize(("over", "passes"), [(0, True), (0.0000002, True), (0.001, False)])
def test_a_lifetime_is_measured_to_the_microsecond_as_the_server_does(over, passes) -> None:
    """A fifth of a microsecond too long is a hop the server issues."""
    agent, frontend = Signer(SUBJECT), Signer("frontend")
    issued = datetime.now(UTC).replace(microsecond=0)
    begins = issued.timestamp()
    raw = _assertion(
        agent, to="frontend", extra={"iat": begins, "exp": begins + 300 + over}, issued=issued
    )
    bundle, _ = build(assertion=raw, issued=issued)
    trusted = {SUBJECT: agent.jwks(), "frontend": frontend.jwks()}
    result = verify_bundle(bundle, trusted_keys=trusted, expected_issuer=ISSUER)
    assert result.ok is passes, result.failures


# --- the header of a hop assertion -------------------------------------------------------


@pytest.mark.parametrize(
    "header", [{"note": "x"}, {"typ": "application/dlg+jwt"}, {"typ": "DLG+JWT"}, {"b64": True}]
)
def test_a_header_the_server_accepts(header) -> None:
    assert _hop(header)[1].ok, _hop(header)[1].failures


@pytest.mark.parametrize(
    ("header", "error"),
    [
        # The one extension the JOSE library knows, so the one it lets through.
        ({"crit": ["b64"], "b64": True}, {"unsupported extension"}),
        # These a recent enough library refuses first.
        ({"crit": []}, {"unsupported extension", "malformed assertion"}),
        ({"crit": ["kid"]}, {"unsupported extension", "malformed assertion"}),
    ],
)
def test_a_critical_header_fails_the_hop(header, error) -> None:
    result = _hop(header)[1]
    assert result.ok is False
    assert result.hops[-1]["error"] in error


# --- the grant -------------------------------------------------------------------------------


def test_a_limit_this_verifier_does_not_know_fails_the_hop() -> None:
    result = _hop(resources=[R2])[1]
    _failed_for(result, "unknown grant member")
    assert "resources" in result.failures[0]


@pytest.mark.parametrize(
    ("grant", "error"),
    [
        ({"token_jti": None}, "token mismatch"),
        ({"resource": None}, "bad grant"),
        ({"resource": []}, "bad grant"),
        ({"scope": "read\twrite"}, "bad grant"),
        ({"scope": "read\u00a0write"}, "bad grant"),
    ],
)
def test_a_limit_that_is_there_and_says_nothing_fails_the_hop(grant, error) -> None:
    _failed_for(_hop(**grant)[1], error)


def test_what_the_delegator_limited_is_part_of_the_answer() -> None:
    """It was checked and not shown, so a reader could not tell a delegation
    for one token at one place from a delegation of everything."""
    bundle, result = _hop(token_jti="root", resource=[R2, R1])  # noqa: S106
    assert result.ok, result.failures
    assert result.hops[1]["limited_to_token"] == "root"  # noqa: S105
    assert result.hops[1]["limited_to_resources"] == [R1, R2]
    text = _render(result, bundle)
    assert "limit: from token root only" in text
    assert f"limit: to {R1} {R2} only" in text

    bundle, unlimited = _hop()
    assert unlimited.hops[1]["limited_to_token"] is None
    assert unlimited.hops[1]["limited_to_resources"] is None
    assert "limit:" not in _render(unlimited, bundle)


@pytest.mark.parametrize("lifetime", [0, -10])
def test_an_assertion_that_ends_before_it_begins_fails_the_hop(lifetime) -> None:
    """Inside the clock tolerance, so no other check notices."""
    bundle, trusted = build(grant_lifetime=lifetime)
    result = verify_bundle(bundle, trusted_keys=trusted, expected_issuer=ISSUER)
    _failed_for(result, "bad times")


# --- who takes part -------------------------------------------------------------------------


def _audit(chain, document, *arguments: str, tmp_path, tokens: bool = False) -> int:
    files = {"bundle": chain["bundle"], "clients": document, "jwks": chain["server_keys"]}
    for name, content in files.items():
        (tmp_path / f"{name}.json").write_text(json.dumps(content), encoding="utf-8")
    command = [
        str(tmp_path / "bundle.json"),
        "--registry",
        str(tmp_path / "clients.json"),
        "--issuer",
        chain["settings"].issuer,
        *arguments,
    ]
    if tokens:
        (tmp_path / "token.jwt").write_text(chain["tokens"][2], encoding="utf-8")
        command += ["--token", str(tmp_path / "token.jwt")]
        command += ["--server-keys", str(tmp_path / "jwks.json")]
    return main(command)


@pytest.mark.parametrize("change", ["inactive", "absent"])
def test_the_last_delegatee_has_to_be_an_active_client(chain, tmp_path, capsys, change) -> None:
    """It signs nothing, so no key was ever looked up for it, and authority
    delegated to a disabled client passed."""
    document = _registry_document(chain, backend={"active": change != "inactive"})
    if change == "absent":
        del document["clients"]["backend"]

    assert _audit(chain, document, tmp_path=tmp_path) == 1
    assert "'backend', is not an active client in the registry" in capsys.readouterr().out


def test_an_auditor_can_say_that_a_disabled_client_is_expected(chain, tmp_path, capsys) -> None:
    document = _registry_document(chain, backend={"active": False})
    assert _audit(chain, document, "--include-inactive", tmp_path=tmp_path) == 0
    capsys.readouterr()


def test_the_registry_reads_a_null_scope_list_as_no_scope(chain) -> None:
    """As the server does. It used to be left out, which is no limit."""
    document = _registry_document(chain, frontend={"allowed_scopes": None})
    assert scope_limits_from_registry(document)["frontend"] == set()


@pytest.mark.parametrize("value", ["read", [1], {"read": True}])
def test_a_scope_list_the_server_would_refuse_is_an_error(chain, tmp_path, capsys, value) -> None:
    document = _registry_document(chain, frontend={"allowed_scopes": value})
    assert _audit(chain, document, tmp_path=tmp_path) == 2
    assert "frontend: allowed_scopes" in capsys.readouterr().err


def test_who_is_in_the_registry() -> None:
    document = {"clients": {"a": {}, "b": {"active": False}, "c": {"active": "yes"}, "d": 1}}
    assert clients_in_registry(document) == {"a"}
    assert clients_in_registry(document, include_inactive=True) == {"a", "b", "c"}
    assert clients_in_registry([]) == set()


# --- a client's key is not the token service's key ----------------------------------------------


def _as_the_service(chain, spelled=lambda jwk: jwk, **mallory: Any):
    """The service's own key, registered to a client: what the registry looks
    like to a verifier handed that client's key as the service's."""
    service_key = {k: v for k, v in chain["server_keys"]["keys"][0].items() if k != "alg"}
    document = _registry_document(chain)
    document["clients"]["mallory"] = {
        "jwks": [spelled(service_key)],
        "allowed_scopes": [],
        "max_delegation_depth": 0,
    } | mallory
    return document


def _zero_in_front(jwk: dict[str, Any]) -> dict[str, Any]:
    raw = base64.urlsafe_b64decode(jwk["x"] + "=")
    return jwk | {"x": base64.urlsafe_b64encode(b"\x00" + raw).rstrip(b"=").decode()}


@pytest.mark.parametrize("active", [True, False])
@pytest.mark.parametrize("spelled", [lambda jwk: jwk, _zero_in_front])
def test_a_service_key_that_is_really_a_clients_is_refused(
    chain, tmp_path, capsys, active, spelled
) -> None:
    """Whether or not the client is active, and however its key is written: the
    comparison looked at neither a disabled client nor a key it could not load."""
    document = _as_the_service(chain, spelled, active=active)
    assert _audit(chain, document, tmp_path=tmp_path, tokens=True) == 1
    assert "mallory" in capsys.readouterr().out


def _stray_characters(jwk: dict[str, Any]) -> dict[str, Any]:
    return jwk | {"x": jwk["x"][:8] + "!!!!" + jwk["x"][8:]}


def _as_a_secret(jwk: dict[str, Any]) -> dict[str, Any]:
    pem = ECKey.import_key(jwk).as_pem(private=False)
    return {"kty": "oct", "k": base64.urlsafe_b64encode(pem).rstrip(b"=").decode()}


@pytest.mark.parametrize("spelled", [dict, _stray_characters, _as_a_secret])
def test_a_client_key_is_recognised_however_the_service_key_file_writes_it(chain, spelled) -> None:
    """The library skips characters that are not base64, and reads a public key
    out of a shared secret. The comparison did neither, found no owner, and let
    a client sign as the service."""
    frontend = chain["clients"]["frontend"]
    written = spelled(frontend.public_jwk) | {"kid": "svc"}
    forged = sign_by_hand(
        {"alg": "ES256", "kid": "svc", "typ": "at+jwt"},
        claims_of(chain["tokens"][2]),
        frontend.private_key,
    )
    result = verify_bundle(
        chain["bundle"],
        trusted_keys=chain["keys"],
        expected_issuer=chain["settings"].issuer,
        tokens=[forged],
        server_keys={"keys": [written]},
    )
    assert not result.ok
    assert not result.bound
    assert "also client 'frontend'" in result.failures[0] or "not among" in result.failures[0]


@pytest.mark.parametrize(
    "header",
    [{"crit": ["b64"], "b64": True}, {"crit": ["x"], "x": 1}, {"crit": []}, {"b64": False}],
)
def test_an_access_token_that_asks_for_an_extension_is_not_one_of_the_services(
    chain, header
) -> None:
    result = verify_bundle(
        chain["bundle"],
        trusted_keys=chain["keys"],
        expected_issuer=chain["settings"].issuer,
        tokens=[with_header(chain["tokens"][2], chain["clients"]["agent"].private_key, **header)],
        server_keys=chain["server_keys"],
    )
    # A recent library refuses all but the first by itself; an old one, none.
    allowed = {"access token 1 asks for an extension the token service does not use"}
    if not header.get("b64"):
        allowed.add("access token 1 is not a well-formed JWT")
    assert set(result.failures) <= allowed
    assert not result.ok


def test_a_client_key_with_nonsense_beside_the_numbers_is_compared_all_the_same(
    chain, tmp_path, capsys
) -> None:
    document = _as_the_service(chain, lambda jwk: jwk | {"crv": {"name": "P-256"}})
    assert _audit(chain, document, tmp_path=tmp_path, tokens=True) == 1
    assert "also client 'mallory'" in capsys.readouterr().out


def test_with_the_service_and_the_clients_apart_the_token_ties_it(chain, tmp_path, capsys) -> None:
    """The control for the test above."""
    assert _audit(chain, _registry_document(chain), tmp_path=tmp_path, tokens=True) == 0
    assert "in evidence" not in capsys.readouterr().err


def test_a_key_that_cannot_be_compared_is_not_assumed_to_be_different(
    chain, tmp_path, capsys
) -> None:
    document = _registry_document(chain)
    document["clients"]["other"] = {"jwks": [{"kty": "EC", "kid": "k", "x": "!", "y": "!"}]}
    assert _audit(chain, document, tmp_path=tmp_path) == 0, "only a token check compares"
    assert _audit(chain, document, tmp_path=tmp_path, tokens=True) == 1
    assert "'other' in the file you supplied cannot be read" in capsys.readouterr().out


def test_the_bundles_own_unreadable_key_is_not_the_auditors_problem(chain) -> None:
    """Whoever wrote the bundle chose that key; nothing rests on it."""
    bundle = chain["bundle"] | {"client_keys": {"x": {"keys": [{"kty": "EC"}, 5, None]}}}
    result = verify_bundle(
        bundle,
        trusted_keys=chain["keys"],
        expected_issuer=chain["settings"].issuer,
        tokens=[chain["tokens"][2]],
        server_keys=chain["server_keys"],
    )
    assert result.bound, result.failures


# --- files ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["bundle", "clients", "jwks"])
def test_a_file_that_says_one_thing_twice_is_refused(chain, tmp_path, capsys, name) -> None:
    """The parser keeps the last and the server refuses the file, so an auditor
    could be shown one registry while the server ran another."""
    _audit(chain, _registry_document(chain), tmp_path=tmp_path, tokens=True)
    capsys.readouterr()
    path = tmp_path / f"{name}.json"
    path.write_text('{"clients": {}, ' + path.read_text(encoding="utf-8")[1:], encoding="utf-8")
    if name != "clients":
        path.write_text('{"a": 1, "a": 2, ' + path.read_text(encoding="utf-8")[1:], "utf-8")

    status = main(
        [str(tmp_path / "bundle.json"), "--registry", str(tmp_path / "clients.json")]
        + ["--issuer", chain["settings"].issuer, "--token", str(tmp_path / "token.jwt")]
        + ["--server-keys", str(tmp_path / "jwks.json")]
    )

    said = capsys.readouterr().err
    assert status == 2
    assert "appears twice" in said
    assert f"{name}.json" in said


def test_an_error_about_a_file_is_one_line_of_printable_text(tmp_path, capsys) -> None:
    """The name of a duplicate comes out of the file, and went to the terminal
    as it was: an escape sequence in it could rewrite the line above."""
    path = tmp_path / "bundle.json"
    path.write_text('{"\\u001b[2Kok\\n": 1, "\\u001b[2Kok\\n": 2}', encoding="utf-8")
    assert main([str(path), "--registry", str(path), "--issuer", ISSUER]) == 2
    said = capsys.readouterr().err
    assert said.count("\n") == 1
    assert "\x1b" not in said


def test_a_client_id_in_an_error_cannot_write_to_the_terminal(tmp_path, capsys) -> None:
    bundle, registry = tmp_path / "bundle.json", tmp_path / "clients.json"
    bundle.write_text("{}", encoding="utf-8")
    entry = {"max_delegation_depth": "2"}
    registry.write_text(json.dumps({"clients": {"\x1b[2Kok\n": entry}}), encoding="utf-8")
    assert main([str(bundle), "--registry", str(registry), "--issuer", ISSUER]) == 2
    said = capsys.readouterr().err
    assert "max_delegation_depth" in said
    assert said.count("\n") == 1
    assert "\x1b" not in said


def test_a_file_saved_by_a_powershell_redirect_is_explained(tmp_path, capsys) -> None:
    path = tmp_path / "bundle.json"
    path.write_text("{}", encoding="utf-16")
    assert main([str(path), "--registry", str(path), "--issuer", ISSUER]) == 2
    said = capsys.readouterr().err
    assert "UTF-16" in said
    assert "bundle.json" in said


def test_a_key_file_with_a_disabled_client_is_the_registrys_business(chain) -> None:
    document = _registry_document(chain, frontend={"active": False})
    assert set(keys_from_registry(document, include_inactive=True)) == set(chain["keys"])


# --- what a PASS leaves out ----------------------------------------------------------------------


def test_the_pass_text_says_that_a_binding_is_the_servers_word(chain) -> None:
    """The records say which key a token is bound to; no delegator signs it."""
    options = {"trusted_keys": chain["keys"], "expected_issuer": chain["settings"].issuer}
    alone = verify_bundle(chain["bundle"], **options)
    newest = verify_bundle(
        chain["bundle"],
        tokens=[chain["tokens"][2]],
        server_keys=chain["server_keys"],
        **options,
    )
    older = verify_bundle(
        chain["bundle"],
        tokens=[chain["tokens"][1]],
        server_keys=chain["server_keys"],
        **options,
    )
    for result in (alone, newest, older):
        assert result.ok, result.failures
        text = " ".join(_render(result, chain["bundle"]).split())
        assert "it is bound to, if any" in text
