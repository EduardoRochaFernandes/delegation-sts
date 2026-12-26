"""Three things the verifier did not do, found by reading the published project.

1. **Nothing tied a bundle to the token service.** A PASS meant the delegators
   had authorised a chain of that shape; the records were the server's account
   and nobody could show the server had given it. An access token is signed by
   the service and carries the chain hash, so the verifier now takes the token
   and the service's keys and checks the record against what was signed.
2. **The server refuses cycles and the verifier did not.** Every signature in a
   cyclic chain can be genuine, so no other check noticed.
3. **A trusted key was valid for ever.** A client that rotates its key leaves the
   auditor choosing between dropping the old key (old chains stop verifying) and
   keeping it (a retired key signs new ones). A key may now carry ``nbf`` and
   ``exp`` in the auditor's file.

``docs/reviews/0007-after-publication.md`` has the account.
"""

from __future__ import annotations

import base64
import copy
import itertools
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from joserfc import jwt as jose

from sts.app import create_app
from sts.clients import ClientRegistry
from sts.config import TOKEN_EXCHANGE_GRANT, Settings
from sts.evidence import build_bundle, trusted_keys_from_registry
from sts.keystore import KeyStore
from sts.metadata import ACCESS_TOKEN_TYPE
from sts.tokens import TokenStore
from verifier.verify_chain import (
    INTERNAL_ERROR,
    _link_hash,
    _render,
    _signed_view,
    depth_limits_from_registry,
    keys_from_registry,
    main,
    verify_bundle,
)

from ..chains import build_chain, claims_of  # noqa: TID252
from ..conftest import RESOURCE, RegisteredClient  # noqa: TID252
from .test_verifier_checks import ISSUER as SYNTHETIC_ISSUER
from .test_verifier_checks import SUBJECT, Signer, _assertion, build

NO_MATCH = "does not match the token the service signed"


def _b64(data: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def _decided(result) -> None:
    """The verifier reached its verdict by checking, not by catching a crash."""
    assert not [f for f in result.failures if f.startswith(INTERNAL_ERROR)], result.failures


@pytest.fixture(scope="module")
def chain():
    return build_chain()


def _verify(chain, bundle=None, **kwargs):
    kwargs.setdefault("expected_issuer", chain["settings"].issuer)
    result = verify_bundle(bundle or chain["bundle"], trusted_keys=chain["keys"], **kwargs)
    _decided(result)
    return result


def _with_tokens(chain, *tokens, bundle=None, server_keys=None, **kwargs):
    return _verify(
        chain,
        bundle,
        tokens=list(tokens),
        server_keys=chain["server_keys"] if server_keys is None else server_keys,
        **kwargs,
    )


def _signed_by_the_service(chain, claims: dict[str, Any], **header: Any) -> str:
    """A JWT signed with the service's real key, for claims the service never made."""
    signing = chain["keystore"].signing_material()
    head = {"alg": signing.alg, "kid": signing.kid, "typ": "at+jwt"} | header
    head = {name: value for name, value in head.items() if value is not None}
    return jose.encode(head, claims, signing.private_key)


# --- 1. a token the service signed ----------------------------------------------


def test_the_newest_token_ties_the_bundle_to_the_service(chain) -> None:
    newest = chain["tokens"][2]

    result = _with_tokens(chain, newest)

    assert result.ok, result.failures
    assert result.bound is True
    assert result.server_signed == [claims_of(newest)["jti"]]
    marked = [hop["jti"] for hop in result.hops if hop.get("server_signed")]
    assert marked == [claims_of(newest)["jti"]]


def test_without_a_token_the_chain_verifies_and_says_it_is_not_tied(chain) -> None:
    result = _verify(chain)

    assert result.ok, result.failures
    assert result.bound is False
    assert result.server_signed == []
    assert "Nothing here was checked against a token the service signed" in _render(
        result, chain["bundle"]
    )


def test_every_token_of_the_chain_can_be_supplied(chain) -> None:
    result = _with_tokens(chain, *chain["tokens"])

    assert result.ok, result.failures
    assert result.bound is True
    assert set(result.server_signed) == {claims_of(token)["jti"] for token in chain["tokens"]}
    assert all(hop.get("server_signed") for hop in result.hops)


def test_an_older_token_does_not_tie_the_newest_record(chain) -> None:
    """It shows the service issued *that* token. The chain went on after it, and
    the token says nothing about how."""
    middle = chain["tokens"][1]

    result = _with_tokens(chain, middle)

    assert result.ok, result.failures
    assert result.server_signed == [claims_of(middle)["jti"]]
    assert result.bound is False
    text = _render(result, chain["bundle"])
    # It used to print "nothing here was checked against a token", two lines
    # under a record marked as matched by one.
    assert "Nothing here was checked" not in text
    assert "None was supplied for the newest record" in text
    assert "The token service signed the newest token" not in text


def test_a_caller_that_reads_only_the_verdict_can_require_the_newest_token(chain) -> None:
    """An older token alone verifies. A script looking at the exit status could
    not tell that from the stronger verdict it asked for."""
    middle, newest = chain["tokens"][1], chain["tokens"][2]

    without = _with_tokens(chain, middle, require_bound=True)
    assert without.ok is False
    assert "one was required" in without.failures[0]

    assert _with_tokens(chain, newest, require_bound=True).bound is True
    assert _with_tokens(chain, middle, newest, require_bound=True).bound is True

    nothing = _verify(chain, require_bound=True)
    assert nothing.ok is False
    assert "no token and no service keys were supplied" in nothing.failures[0]


def test_a_chain_that_fails_is_never_reported_as_tied_to_the_service(chain) -> None:
    """The token matched, and then something else failed. `bound` on a FAIL
    would be read by a script as half a pass."""
    newest = chain["tokens"][2]
    long_after = datetime.now(UTC) + timedelta(hours=1)

    result = _with_tokens(chain, newest, as_of=long_after)

    assert result.ok is False
    assert "was not live" in result.failures[0]
    assert result.bound is False


def test_a_client_the_auditor_has_no_key_for_is_recognised_by_the_bundles(chain) -> None:
    """Without a registry an auditor may hold only the delegators' keys. The key
    of the last client is then known from the bundle alone, and it is the one
    that would gain from signing the token itself."""
    newest = chain["bundle"]["hops"][0]
    last = chain["clients"][newest["client_id"]]
    trusted = {name: keys for name, keys in chain["keys"].items() if name != last.client_id}
    claims = claims_of(chain["tokens"][2])
    forged = jose.encode(
        {"alg": last.alg, "kid": last.kid, "typ": "at+jwt"}, claims, last.private_key
    )

    def verdict(token, server_keys):
        return verify_bundle(
            chain["bundle"],
            trusted_keys=trusted,
            expected_issuer=chain["settings"].issuer,
            tokens=[token],
            server_keys=server_keys,
        )

    assert verdict(chain["tokens"][2], chain["server_keys"]).bound is True

    result = verdict(forged, chain["keys"][last.client_id])

    assert result.ok is False
    assert result.bound is False
    assert f"is signed with a key that is also client {last.client_id!r}'s" in result.failures[0]


@pytest.mark.parametrize(
    "where",
    [
        "the bundle's own keys",
        "the service's keys with the clients' added",
        "the trusted client keys",
    ],
)
def test_a_client_key_among_the_service_keys_does_not_make_a_client_the_service(where) -> None:
    """One wrong file is all it takes: `agent` starts a chain with itself, types
    the bundle, signs an access token with its own client key, and the auditor
    passes a key set that has that key in it. Every signature verifies. The
    verifier holds the client keys, so it can see whose key that is."""
    world = build_chain()
    settings, agent = world["settings"], world["clients"]["agent"]
    proof = agent.delegation_assertion(settings, to="agent", subject="agent", scope="read")
    now = datetime.now(UTC)
    times = {
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(seconds=300)).isoformat(),
        "revoked_at": None,
    }
    record = {
        "jti": "typed-by-hand",
        "parent_jti": "root-by-hand",
        "client_id": "agent",
        "subject": "agent",
        "audience": RESOURCE,
        "scope": ["read"],
        "act": {"sub": "agent"},
        "chain_hash": _link_hash(None, proof),
        "assertion": proof,
    } | times
    root = {
        "jti": "root-by-hand",
        "parent_jti": None,
        "client_id": "agent",
        "subject": "agent",
        "audience": RESOURCE,
        "scope": ["read"],
        "act": None,
        "chain_hash": None,
    } | times
    bundle = {
        "version": 1,
        "issuer": settings.issuer,
        "subject_jti": "typed-by-hand",
        "hops": [record, root],
        "client_keys": {"agent": world["keys"]["agent"]},
    }
    forged = jose.encode(
        {"alg": agent.alg, "kid": agent.kid, "typ": "at+jwt"},
        {
            "iss": settings.issuer,
            "sub": "agent",
            "aud": RESOURCE,
            "client_id": "agent",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=300)).timestamp()),
            "jti": "typed-by-hand",
            "scope": "read",
            "act": {"sub": "agent"},
            "chain_hash": record["chain_hash"],
        },
        agent.private_key,
    )
    key_sets = {
        "the bundle's own keys": bundle["client_keys"]["agent"],
        "the service's keys with the clients' added": {
            "keys": world["server_keys"]["keys"]
            + [key for entry in world["keys"].values() for key in entry["keys"]]
        },
        "the trusted client keys": world["keys"]["agent"],
    }

    # The control: everything the delegators signed is in order.
    assert _verify(world, bundle).ok is True
    # And with the service's real keys the token is simply not the service's.
    assert "not among" in _with_tokens(world, forged, bundle=bundle).failures[0]

    result = _with_tokens(world, forged, bundle=bundle, server_keys=key_sets[where])

    assert result.ok is False
    assert result.bound is False
    assert "is signed with a key that is also client 'agent''s" in result.failures[0]


@pytest.mark.parametrize(
    "marking", [{"use": "enc"}, {"key_ops": ["encrypt"]}, {"key_ops": "verify"}]
)
def test_a_key_offered_for_something_other_than_signatures_is_not_a_service_key(
    chain, marking
) -> None:
    keys = {"keys": [key | marking for key in chain["server_keys"]["keys"]]}

    result = _with_tokens(chain, chain["tokens"][2], server_keys=keys)

    assert result.ok is False
    assert "not among the token service's keys" in result.failures[0]

    marked_sig = {"keys": [key | {"use": "sig", "key_ops": ["verify"]} for key in keys["keys"]]}
    assert _with_tokens(chain, chain["tokens"][2], server_keys=marked_sig).bound is True


def test_the_algorithm_comes_from_the_service_key_and_not_from_the_token() -> None:
    """An RS256 deployment, and a token its own key signed as RS384. Only the
    service could make one, so this is not an attack; it is what "decided by the
    key" means, pinned, where the HS256 test alone would pass either way."""
    import jwt as pyjwt

    world = build_chain(client_alg="RS256", server_alg="RS256")
    signing = world["keystore"].signing_material()
    genuine = world["tokens"][2]
    assert _with_tokens(world, genuine).bound is True

    other_alg = pyjwt.encode(
        claims_of(genuine),
        signing.private_key.as_pem(private=True),
        algorithm="RS384",
        headers={"kid": signing.kid, "typ": "at+jwt"},
    )

    result = _with_tokens(world, other_alg)

    assert result.ok is False
    assert "signature does not verify with the service's key" in result.failures[0]


def test_times_are_compared_in_whole_seconds_rounded_down() -> None:
    """The service writes `int(timestamp)`. A record issued at .999999 belongs to
    the second it started in, not the next one."""
    view = _signed_view(
        {
            "issued_at": "2026-12-24T18:00:00.999999+00:00",
            "expires_at": "2026-12-24T18:05:00.500000+00:00",
        }
    )

    assert view["iat"] == int(datetime(2026, 12, 24, 18, 0, 0, tzinfo=UTC).timestamp())
    assert view["exp"] == int(datetime(2026, 12, 24, 18, 5, 0, tzinfo=UTC).timestamp())


def test_a_pass_with_the_newest_token_says_what_it_now_establishes(chain) -> None:
    text = _render(_with_tokens(chain, chain["tokens"][2]), chain["bundle"])

    assert "The token service signed the newest token" in text
    assert "token: signed by the token service, and it matches this record" in text
    assert "Still on the server's word: whether anything was revoked" in text
    assert "that these tokens were issued at all" not in text


@pytest.mark.parametrize(
    ("tokens", "server_keys", "message"),
    [
        (None, "real", "no access token to check with them"),
        ([], "real", "no access token to check with them"),
        ("a bare string, not a list", "real", "no access token to check with them"),
        ("real", None, "not the token service's keys"),
        ("real", {"keys": []}, "not the token service's keys"),
        ("real", ["not", "a", "key", "set"], "not the token service's keys"),
    ],
    ids=[
        "keys, no token",
        "keys, empty token list",
        "keys, token not in a list",
        "token, no keys",
        "token, empty key set",
        "token, keys of the wrong shape",
    ],
)
def test_half_a_token_check_is_a_failure_not_a_weaker_pass(
    chain, tokens, server_keys, message
) -> None:
    """Someone who asked for the check must not get the unchecked PASS."""
    result = _verify(
        chain,
        tokens=[chain["tokens"][2]] if tokens == "real" else tokens,
        server_keys=chain["server_keys"] if server_keys == "real" else server_keys,
    )

    assert result.ok is False
    assert message in result.failures[0]


@pytest.mark.parametrize("token", [None, 7, "", "not.a.jwt", "x", {"jwt": "no"}])
def test_something_that_is_not_a_token_fails_cleanly(chain, token) -> None:
    result = _with_tokens(chain, token)

    assert result.ok is False
    assert "is not a JWT" in result.failures[0] or "well-formed JWT" in result.failures[0]


def test_a_genuine_token_for_another_chain_is_refused(chain) -> None:
    """The service signed it, and it is evidence for something else."""
    settings, agent = chain["settings"], chain["clients"]["agent"]
    body = agent.form(settings, grant_type="client_credentials")
    body["resource"] = RESOURCE
    another = chain["http"].post("/token", data=body).json()["access_token"]

    result = _with_tokens(chain, another)

    assert result.ok is False
    assert "belongs to no record in this bundle" in result.failures[0]


def test_a_token_from_a_different_service_is_refused(chain) -> None:
    """Same issuer name, same client names, another key: another deployment."""
    elsewhere = build_chain()

    result = _with_tokens(chain, elsewhere["tokens"][2])

    assert result.ok is False
    assert "not among the token service's keys you supplied" in result.failures[0]


# What the README said a bundle took on the server's word. Each of these edits
# leaves every delegator's signature intact and used to verify. With the tokens
# supplied, the record no longer agrees with what the service signed.
REWRITES = [
    (0, "audience", lambda v: "https://somewhere.else.example/", "aud"),
    (0, "scope", lambda v: [], "scope"),
    (0, "issued_at", lambda v: _shift(v, +2), "iat"),
    (0, "expires_at", lambda v: _shift(v, -2), "exp"),
    (-1, "audience", lambda v: "https://somewhere.else.example/", "aud"),
    (-1, "scope", lambda v: ["read"], "scope"),
    (-1, "issued_at", lambda v: _shift(v, -2), "iat"),
    (-1, "expires_at", lambda v: _shift(v, +2), "exp"),
]


def _shift(stamp: str, seconds: int) -> str:
    return (datetime.fromisoformat(stamp) + timedelta(seconds=seconds)).isoformat()


@pytest.mark.parametrize(
    ("hop", "field", "rewrite", "claim"),
    REWRITES,
    ids=[f"{'newest' if hop == 0 else 'first'} token's {field}" for hop, field, _, _ in REWRITES],
)
def test_a_rewritten_record_no_longer_agrees_with_the_signed_token(
    chain, hop, field, rewrite, claim
) -> None:
    rewritten = copy.deepcopy(chain["bundle"])
    rewritten["hops"][hop][field] = rewrite(rewritten["hops"][hop][field])
    assert rewritten["hops"][hop][field] != chain["bundle"]["hops"][hop][field]

    # The control: no delegator signed this, so on its own it still verifies.
    assert _verify(chain, rewritten).ok is True

    result = _with_tokens(chain, *chain["tokens"], bundle=rewritten)

    assert result.ok is False
    assert NO_MATCH in result.failures[0]
    assert f"{claim} differ" in result.failures[0]


def test_a_record_given_another_identifier_has_no_token(chain) -> None:
    renamed = copy.deepcopy(chain["bundle"])
    renamed["hops"][0]["jti"] = renamed["subject_jti"] = "an-identifier-typed-by-hand"
    assert _verify(chain, renamed).ok is True

    result = _with_tokens(chain, chain["tokens"][2], bundle=renamed)

    assert result.ok is False
    assert "belongs to no record in this bundle" in result.failures[0]


def test_a_token_rewritten_to_match_a_rewritten_record_is_not_signed(chain) -> None:
    """Rewrite the record, then rewrite the token to agree with it. The signature
    is the service's, over the old claims."""
    rewritten = copy.deepcopy(chain["bundle"])
    rewritten["hops"][0]["audience"] = "https://somewhere.else.example/"
    header, payload, signature = chain["tokens"][2].split(".")
    claims = claims_of(chain["tokens"][2]) | {"aud": "https://somewhere.else.example/"}
    forged = ".".join([header, _b64(claims), signature])

    result = _with_tokens(chain, forged, bundle=rewritten)

    assert result.ok is False
    assert "signature does not verify with the service's key" in result.failures[0]


def test_a_token_signed_with_the_public_key_as_a_secret_is_refused(chain) -> None:
    """The oldest JWT attack: say HS256 and sign with the published key."""
    import hashlib
    import hmac

    published = chain["server_keys"]["keys"][0]
    header = _b64({"alg": "HS256", "kid": published["kid"], "typ": "at+jwt"})
    payload = chain["tokens"][2].split(".")[1]
    secret = json.dumps(published).encode()
    mac = hmac.new(secret, f"{header}.{payload}".encode(), hashlib.sha256).digest()
    forged = f"{header}.{payload}.{base64.urlsafe_b64encode(mac).rstrip(b'=').decode()}"

    result = _with_tokens(chain, forged)

    assert result.ok is False
    assert "signature does not verify with the service's key" in result.failures[0]


def test_only_an_access_token_counts(chain) -> None:
    """Signed by the service, with the right claims, and not an access token."""
    claims = claims_of(chain["tokens"][2])
    for typ in ("JWT", "dlg+jwt", "application/application/at+jwt", None):
        other = _signed_by_the_service(chain, claims, typ=typ)

        result = _with_tokens(chain, other)

        assert result.ok is False
        assert "it is not an access token" in result.failures[0]

    # The control: the same claims, signed the same way, as an access token.
    assert _with_tokens(chain, _signed_by_the_service(chain, claims)).bound is True


def test_a_token_naming_another_issuer_is_refused(chain) -> None:
    claims = claims_of(chain["tokens"][2]) | {"iss": "https://another.example"}

    result = _with_tokens(chain, _signed_by_the_service(chain, claims))

    assert result.ok is False
    assert "not by this deployment" in result.failures[0]


@pytest.mark.parametrize(
    ("claim", "value"),
    [
        ("sub", "frontend"),
        ("client_id", "frontend"),
        ("act", {"sub": "backend"}),
        ("chain_hash", "c29tZXRoaW5nLWVsc2U"),
        ("scope", "read write"),
        ("scope", ["read"]),
        ("aud", "https://somewhere.else.example/"),
    ],
)
def test_every_claim_the_service_signs_is_compared(chain, claim, value) -> None:
    """Here the *token* differs and the bundle is genuine, so nothing before the
    comparison can be what refuses it."""
    claims = claims_of(chain["tokens"][2])
    assert claims[claim] != value
    differing = _signed_by_the_service(chain, claims | {claim: value})

    result = _with_tokens(chain, differing)

    assert result.ok is False
    assert NO_MATCH in result.failures[0]
    assert f"{claim} differ" in result.failures[0]


def test_a_service_key_can_be_limited_in_time_too(chain) -> None:
    issued = claims_of(chain["tokens"][2])["iat"]

    def keys(**dates):
        return {"keys": [key | dates for key in chain["server_keys"]["keys"]]}

    assert _with_tokens(chain, chain["tokens"][2], server_keys=keys(exp=issued + 3600)).bound
    assert _with_tokens(chain, chain["tokens"][2], server_keys=keys(nbf=issued - 3600)).bound

    late = _with_tokens(chain, chain["tokens"][2], server_keys=keys(exp=issued - 3600))
    assert late.ok is False
    assert "stopped being valid" in late.failures[0]

    early = _with_tokens(chain, chain["tokens"][2], server_keys=keys(nbf=issued + 3600))
    assert early.ok is False
    assert "was not valid before" in early.failures[0]

    # The clock tolerance applies here as it does to a client key.
    newest = chain["tokens"][2]
    assert _with_tokens(chain, newest, server_keys=keys(exp=issued - 30)).bound is True
    assert _with_tokens(chain, newest, server_keys=keys(nbf=issued + 30)).bound is True
    strict = _with_tokens(chain, newest, server_keys=keys(exp=issued - 30), clock_skew_seconds=0)
    assert strict.ok is False
    assert "stopped being valid" in strict.failures[0]


def test_the_command_line_takes_the_token_and_the_service_keys(chain, tmp_path, capsys) -> None:
    (tmp_path / "bundle.json").write_text(json.dumps(chain["bundle"]), encoding="utf-8")
    (tmp_path / "keys.json").write_text(json.dumps(chain["keys"]), encoding="utf-8")
    (tmp_path / "jwks.json").write_text(json.dumps(chain["server_keys"]), encoding="utf-8")
    # As a shell would leave it: with a trailing newline.
    (tmp_path / "newest.jwt").write_text(chain["tokens"][2] + "\n", encoding="utf-8")
    (tmp_path / "first.jwt").write_text(chain["tokens"][0], encoding="utf-8")
    base = [
        str(tmp_path / "bundle.json"),
        "--keys",
        str(tmp_path / "keys.json"),
        "--issuer",
        chain["settings"].issuer,
    ]
    token = ["--token", str(tmp_path / "newest.jwt")]
    jwks = ["--server-keys", str(tmp_path / "jwks.json")]

    assert main([*base, *token, *jwks, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True
    assert report["bound_to_a_token_the_service_signed"] is True
    assert report["server_signed"] == [claims_of(chain["tokens"][2])["jti"]]

    assert main([*base, *token, "--token", str(tmp_path / "first.jwt"), *jwks, "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["server_signed"]) == 2

    assert main([*base, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["bound_to_a_token_the_service_signed"] is False

    # One without the other is a usage error, as is a key file of the wrong shape.
    assert main([*base, *token]) == 2
    assert main([*base, *jwks]) == 2
    (tmp_path / "not-keys.json").write_text(json.dumps(chain["keys"]), encoding="utf-8")
    assert main([*base, *token, "--server-keys", str(tmp_path / "not-keys.json")]) == 2
    assert main([*base, "--token", str(tmp_path / "missing.jwt"), *jwks]) == 2
    capsys.readouterr()

    # --require-bound: an older token alone is exit 0 without it, 1 with it.
    first = ["--token", str(tmp_path / "first.jwt")]
    assert main([*base, *first, *jwks]) == 0
    assert "None was supplied for the newest record" in capsys.readouterr().out
    assert main([*base, *first, *jwks, "--require-bound"]) == 1
    assert "one was required" in capsys.readouterr().out
    assert main([*base, *token, *jwks, "--require-bound"]) == 0
    assert main([*base, "--require-bound"]) == 2
    capsys.readouterr()

    # Windows tools put a byte-order mark in front of UTF-8. A genuine token
    # saved that way is still genuine, and so are the other three files.
    for name in ("bundle.json", "keys.json", "jwks.json", "newest.jwt"):
        content = (tmp_path / name).read_text(encoding="utf-8")
        (tmp_path / name).write_text(content, encoding="utf-8-sig")
    assert main([*base, *token, *jwks, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["bound_to_a_token_the_service_signed"] is True

    # A token that is not this chain's is a failed verification, not a usage error.
    (tmp_path / "other.jwt").write_text(build_chain()["tokens"][2], encoding="utf-8")
    assert main([*base, "--token", str(tmp_path / "other.jwt"), *jwks]) == 1
    assert "not among the token service's keys" in capsys.readouterr().out


def test_text_the_console_cannot_show_does_not_cost_the_verdict(chain, tmp_path) -> None:
    """A bundle is somebody else's text, and so are a token's `typ` and `kid`,
    which failure messages repeat. On a console limited to one code page, a
    character outside it used to end the run in a traceback with no verdict."""
    import os
    import subprocess
    import sys

    odd = "\u4e2d\u6587 and a lone surrogate \ud800"
    bundle = copy.deepcopy(chain["bundle"])
    bundle["hops"][0]["revoked_at"] = odd
    (tmp_path / "bundle.json").write_text(json.dumps(bundle), encoding="utf-8")
    (tmp_path / "keys.json").write_text(json.dumps(chain["keys"]), encoding="utf-8")

    done = subprocess.run(  # noqa: S603 - fixed argv, this interpreter, no shell
        [
            sys.executable,
            "-m",
            "verifier.verify_chain",
            str(tmp_path / "bundle.json"),
            "--keys",
            str(tmp_path / "keys.json"),
            "--issuer",
            chain["settings"].issuer,
        ],
        capture_output=True,
        check=False,
        timeout=60,
        env=os.environ | {"PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"},
    )

    # Revocation is nobody's signature, so this bundle still verifies; the
    # point is that it says so instead of dying while printing the warning.
    assert done.returncode == 0, done.stderr.decode("cp1252", "replace")
    assert b"PASS" in done.stdout
    assert b"Traceback" not in done.stderr


# --- 2. cycles -------------------------------------------------------------------


def _chain_of(
    names: tuple[str, ...], *, issuer: str = SYNTHETIC_ISSUER, sign=None
) -> tuple[dict[str, Any], dict[str, Any]]:
    """A bundle for ``names[0] -> names[1] -> ...`` in which every signature is
    genuine and every record is consistent, whatever the shape of the chain.

    Built by hand, because the point is the chains the server refuses to issue.
    """
    signers = {name: Signer(name) for name in set(names)}
    if sign is None:

        def sign(delegator: str, **grant: Any) -> str:
            return _assertion(signers[delegator], max_depth=10, **grant)

    subject = names[0]
    issued = datetime.now(UTC)
    times = {
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(seconds=300)).isoformat(),
        "revoked_at": None,
    }
    records: list[dict[str, Any]] = [
        {
            "jti": "t0",
            "parent_jti": None,
            "client_id": subject,
            "subject": subject,
            "audience": RESOURCE,
            "scope": ["read"],
            "act": None,
            "chain_hash": None,
        }
        | times
    ]
    previous_hash: str | None = None
    act: dict[str, Any] | None = None
    for depth, name in enumerate(names[1:], start=1):
        assertion = sign(
            names[depth - 1], to=name, subject=subject, scope="read", parent_hash=previous_hash
        )
        previous_hash = _link_hash(previous_hash, assertion)
        act = {"sub": name} | ({"act": act} if act else {})
        records.append(
            {
                "jti": f"t{depth}",
                "parent_jti": f"t{depth - 1}",
                "client_id": name,
                "subject": subject,
                "audience": RESOURCE,
                "scope": ["read"],
                "act": act,
                "chain_hash": previous_hash,
                "assertion": assertion,
            }
            | times
        )
    bundle = {
        "version": 1,
        "issuer": issuer,
        "subject_jti": records[-1]["jti"],
        "hops": list(reversed(records)),
        "client_keys": {},
    }
    return bundle, {name: signer.jwks() for name, signer in signers.items()}


def _verify_shape(*names: str):
    bundle, trusted = _chain_of(names)
    result = verify_bundle(bundle, trusted_keys=trusted, expected_issuer=SYNTHETIC_ISSUER)
    _decided(result)
    return result


def test_a_straight_chain_built_by_hand_verifies() -> None:
    """The control for the three below: the builder itself is not what fails."""
    result = _verify_shape("a", "b", "c", "d")

    assert result.ok, result.failures


def test_a_client_cannot_act_twice_in_one_chain() -> None:
    result = _verify_shape("a", "b", "c", "b")

    assert result.ok is False
    assert "'b' already acts earlier in this chain" in result.failures[0]
    assert result.hops[-1]["error"] == "cycle"


def test_the_subject_cannot_act_on_its_own_delegated_token() -> None:
    result = _verify_shape("a", "b", "a")

    assert result.ok is False
    assert "'a' is the subject of this delegated token" in result.failures[0]
    assert result.hops[-1]["error"] == "cycle"


def test_a_client_narrowing_its_own_fresh_token_is_not_a_cycle() -> None:
    """The server allows it (ADR 0006), so evidence of it has to verify."""
    assert _verify_shape("a", "a", "b").ok is True
    assert _verify_shape("a", "a", "a").ok is False


class _World:
    """A real server with three clients that may all delegate to each other, so
    that the only things deciding whether a chain is issued are its shape and
    how deep the registry lets each client stand."""

    def __init__(self, depths: dict[str, int] | None = None) -> None:
        depths = depths or dict.fromkeys("abc", 4)
        self.settings = Settings(issuer="http://localhost:8000", resource_audiences=(RESOURCE,))
        self.parties = {name: RegisteredClient(client_id=name) for name in "abc"}
        self.document = {
            "clients": {
                name: party.registry_entry(
                    allowed_scopes=["read"],
                    max_delegation_depth=depths[name],
                    serves_audiences=[RESOURCE],
                )
                for name, party in self.parties.items()
            }
        }
        self.registry = ClientRegistry.from_mapping(self.document)
        self.tokens = TokenStore()
        self.http = TestClient(
            create_app(
                settings=self.settings,
                keystore=KeyStore(),
                registry=self.registry,
                token_store=self.tokens,
            )
        )
        self.keys = trusted_keys_from_registry(self.registry)

    def issue(self, names: tuple[str, ...]) -> tuple[str | None, str]:
        """Ask the server for this chain. The newest token, or why it refused."""
        first = self.parties[names[0]]
        body = first.form(self.settings, grant_type="client_credentials")
        response = self.http.post("/token", data=body)
        assert response.status_code == 200, response.text
        token = response.json()["access_token"]
        for depth, name in enumerate(names[1:], start=1):
            proof = self.parties[names[depth - 1]].delegation_assertion(
                self.settings,
                to=name,
                subject=names[0],
                scope="read",
                parent_hash=claims_of(token).get("chain_hash"),
                max_depth=10,
            )
            body = self.parties[name].form(self.settings, grant_type=TOKEN_EXCHANGE_GRANT)
            body.update(
                {
                    "subject_token": token,
                    "subject_token_type": ACCESS_TOKEN_TYPE,
                    "resource": RESOURCE,
                    "delegation_assertion": proof,
                }
            )
            response = self.http.post("/token", data=body)
            if response.status_code != 200:
                return None, response.json().get("error_description", response.text)
            token = response.json()["access_token"]
        return token, ""

    def by_hand(self, names: tuple[str, ...]) -> dict[str, Any]:
        """The same chain as a bundle, signed with the same clients' real keys."""

        def sign(delegator: str, **grant: Any) -> str:
            return self.parties[delegator].delegation_assertion(
                self.settings, max_depth=10, **grant
            )

        return _chain_of(names, issuer=self.settings.issuer, sign=sign)[0]

    def verify(self, bundle: dict[str, Any]):
        """As an auditor holding the registry file would: its keys and its limits."""
        result = verify_bundle(
            bundle,
            trusted_keys=keys_from_registry(self.document),
            expected_issuer=self.settings.issuer,
            depth_limits=depth_limits_from_registry(self.document),
        )
        _decided(result)
        return result


SHAPES = [
    ("a", *actors) for length in (1, 2, 3) for actors in itertools.product("abc", repeat=length)
]


EVERYONE_MAY_DELEGATE = ["aa", "aab", "aabc", "aac", "aacb", "ab", "abc", "ac", "acb"]


@pytest.mark.parametrize(
    ("depths", "issues"),
    [
        (None, EVERYONE_MAY_DELEGATE),
        # `a` only starts chains; `b` and `c` may each take a first hop and no more.
        ({"a": 0, "b": 1, "c": 1}, ["ab", "ac"]),
        ({"a": 1, "b": 2, "c": 3}, ["aa", "aab", "aabc", "aac", "ab", "abc", "ac", "acb"]),
    ],
    ids=["every client may stand anywhere", "first hop only", "a different limit each"],
)
def test_the_server_and_the_verifier_agree_on_which_chains_may_exist(depths, issues) -> None:
    """Every chain of up to three hops among three clients, tried on both.

    The verifier used to accept all thirty-nine, under any registry. With every
    client allowed anywhere the server issues nine; the rest are cycles. With
    tighter registry depths it issues fewer, and the verifier, given the same
    registry file, has to refuse the same ones.
    """
    world = _World(depths)
    issued, refused = [], []
    for names in SHAPES:
        token, why = world.issue(names)
        by_hand = world.verify(world.by_hand(names))

        assert by_hand.ok is (token is not None), (names, why, by_hand.failures)
        if token is None:
            assert (
                "already appears" in why
                or "cannot also act on it" in why
                or "hops deep" in why
                or "may not receive a delegation" in why
            ), (names, why)
            assert by_hand.hops[-1]["error"] in ("cycle", "too deep for this client"), (
                names,
                by_hand.failures,
            )
            refused.append(names)
        else:
            exported = build_bundle(
                claims_of(token)["jti"],
                store=world.tokens,
                registry=world.registry,
                settings=world.settings,
            )
            assert world.verify(exported).ok, (names, world.verify(exported).failures)
            issued.append(names)

    assert len(issued) + len(refused) == len(SHAPES) == 39
    # Spelled out, so that a server that refused everything, or nothing, could
    # not make the agreement above true by accident.
    assert sorted("".join(names) for names in issued) == issues


def test_the_registry_limits_how_deep_a_client_may_stand() -> None:
    """Every signature genuine, no cycle, and a chain the server refuses: the
    registry does not let `c` receive authority two hops down."""
    bundle, trusted = _chain_of(("a", "b", "c"))

    def verify(**limits: int):
        result = verify_bundle(
            bundle,
            trusted_keys=trusted,
            expected_issuer=SYNTHETIC_ISSUER,
            depth_limits=limits,
        )
        _decided(result)
        return result

    assert verify(b=1, c=2).ok is True
    assert verify(b=4, c=4).ok is True
    # A client the registry says nothing about is not limited by it.
    assert verify(b=1).ok is True

    shallow = verify(b=1, c=1)
    assert shallow.ok is False
    assert "'c' receives authority 2 hops deep" in shallow.failures[0]
    assert shallow.hops[-1]["error"] == "too deep for this client"

    never = verify(b=0, c=4)
    assert never.ok is False
    assert "'b' receives authority 1 hops deep" in never.failures[0]


def test_registry_depths_are_read_as_the_server_reads_them() -> None:
    document = {
        "clients": {
            "a": {"max_delegation_depth": 3},
            "b": {},
            "e": "not an entry",
        }
    }

    # Missing is 0, as for the server.
    assert depth_limits_from_registry(document) == {"a": 3, "b": 0, "e": 0}
    assert depth_limits_from_registry("not a registry") == {}


@pytest.mark.parametrize("value", [True, "2", None, 1.5])
def test_a_registry_depth_the_server_would_refuse_is_an_error_and_not_no_limit(value) -> None:
    with pytest.raises(ValueError, match="max_delegation_depth"):
        depth_limits_from_registry({"clients": {"c": {"max_delegation_depth": value}}})


# --- 3. a key that is not valid for ever ------------------------------------------


def _dated(trusted: dict[str, Any], **dates: Any) -> dict[str, Any]:
    out = copy.deepcopy(trusted)
    out[SUBJECT]["keys"][0].update(dates)
    return out


def _check(bundle, trusted, **kwargs):
    result = verify_bundle(bundle, trusted_keys=trusted, expected_issuer=SYNTHETIC_ISSUER, **kwargs)
    _decided(result)
    return result


def test_a_key_is_trusted_inside_its_validity_period() -> None:
    issued = datetime.now(UTC)
    bundle, trusted = build(issued=issued)
    moment = int(issued.timestamp())

    assert _check(bundle, _dated(trusted, nbf=moment - 3600, exp=moment + 3600)).ok is True
    assert _check(bundle, _dated(trusted, exp=moment + 3600)).ok is True
    assert _check(bundle, _dated(trusted, nbf=moment - 3600)).ok is True


def test_a_hop_signed_after_the_key_expired_fails() -> None:
    """The retired key that still signs: stolen, or simply never deleted."""
    issued = datetime.now(UTC)
    bundle, trusted = build(issued=issued)

    result = _check(bundle, _dated(trusted, exp=int(issued.timestamp()) - 3600))

    assert result.ok is False
    assert "stopped being valid" in result.failures[0]
    assert result.hops[-1]["error"] == "key not valid at that time"


def test_a_hop_signed_before_the_key_was_valid_fails() -> None:
    issued = datetime.now(UTC)
    bundle, trusted = build(issued=issued)

    result = _check(bundle, _dated(trusted, nbf=int(issued.timestamp()) + 3600))

    assert result.ok is False
    assert "was not valid before" in result.failures[0]
    assert result.hops[-1]["error"] == "key not valid at that time"


def test_a_key_validity_period_gets_the_same_clock_tolerance() -> None:
    issued = datetime.now(UTC)
    bundle, trusted = build(issued=issued)
    just_expired = _dated(trusted, exp=int(issued.timestamp()) - 30)
    not_quite_valid = _dated(trusted, nbf=int(issued.timestamp()) + 30)

    assert _check(bundle, just_expired).ok is True
    assert _check(bundle, not_quite_valid).ok is True
    assert _check(bundle, just_expired, clock_skew_seconds=0).ok is False
    assert _check(bundle, not_quite_valid, clock_skew_seconds=0).ok is False


@pytest.mark.parametrize("member", ["nbf", "exp"])
@pytest.mark.parametrize(
    "value",
    ["2030-01-01", True, None, float("nan"), float("inf"), [1], {}, 10**400, 1.8e12],
    ids=[
        "a date string",
        "true",
        "null",
        "NaN",
        "infinity",
        "a list",
        "an object",
        "an integer too large for a float",
        "milliseconds",
    ],
)
def test_an_unreadable_validity_period_fails_and_is_not_ignored(member, value) -> None:
    """Present is present. `"exp": null` was being read as no limit at all, and
    a 400-digit integer reached the net under the checks instead of a check."""
    bundle, trusted = build()

    result = _check(bundle, _dated(trusted, **{member: value}))

    assert result.ok is False
    assert (
        f"its {member} in the trusted set is not a time in seconds since the epoch"
        in result.failures[0]
    )


@pytest.mark.parametrize("gap", [10, 59, 3600])
def test_a_validity_period_that_ends_before_it_begins_is_refused(gap) -> None:
    """With the clock tolerance on both edges, a period up to two tolerances
    inside out still let a hop through."""
    issued = datetime.now(UTC)
    bundle, trusted = build(issued=issued)
    moment = int(issued.timestamp())

    result = _check(bundle, _dated(trusted, nbf=moment + gap, exp=moment - gap))

    assert result.ok is False
    assert "ends before it begins" in result.failures[0]


def test_a_key_is_judged_at_the_time_of_the_token_not_the_time_on_the_assertion() -> None:
    """The assertion's own `iat` is signed by the key in question, so whoever
    holds a retired key can date an assertion as early as they like. What
    counts is when the server accepted it."""
    accepted = datetime.now(UTC)
    signed_earlier = accepted - timedelta(seconds=200)
    retired = accepted - timedelta(seconds=100)
    signer = Signer(SUBJECT)
    backdated = _assertion(signer, to="frontend", issued=signed_earlier, lifetime=300)
    bundle, _ = build(issued=accepted, assertion=backdated)
    trusted = {SUBJECT: {"keys": [signer.jwks()["keys"][0] | {"exp": int(retired.timestamp())}]}}

    # The control: with no date on the key, this is an ordinary valid hop.
    assert _check(bundle, {SUBJECT: signer.jwks()}).ok is True

    result = _check(bundle, trusted)

    assert result.ok is False
    assert "stopped being valid" in result.failures[0]


def test_a_key_without_an_identifier_is_not_found_by_an_assertion_without_one() -> None:
    """`None == None` again: no `kid` in the header, no `kid` on the key."""

    class Unnamed(Signer):
        def sign(self, claims, header=None):
            return jose.encode({"alg": "ES256", "typ": "dlg+jwt"}, claims, self.key)

    signer = Unnamed(SUBJECT)
    nameless = {k: v for k, v in signer.key.as_dict(private=False).items() if k != "kid"}
    bundle, _ = build(assertion=_assertion(signer, to="frontend"))

    result = _check(bundle, {SUBJECT: {"keys": [nameless]}})

    assert result.ok is False
    assert "no TRUSTED key" in result.failures[0]


def test_a_key_history_verifies_old_chains_and_refuses_new_ones_from_the_old_key() -> None:
    """A client rotated its key. The auditor's file keeps both, with dates."""
    rotated = datetime.now(UTC)
    before, after = rotated - timedelta(days=30), rotated + timedelta(days=30)

    old_bundle, trusted = build(issued=before)
    old_key = trusted[SUBJECT]["keys"][0]
    successor = Signer(SUBJECT).jwks()["keys"][0]
    history = dict(trusted) | {
        SUBJECT: {
            "keys": [
                old_key | {"exp": int(rotated.timestamp())},
                successor | {"nbf": int(rotated.timestamp())},
            ]
        }
    }

    # A chain made before the rotation still verifies with the old key.
    assert _check(old_bundle, history).ok is True

    # The same key, used a month after it was retired, does not.
    late_bundle, late_trusted = build(issued=after)
    late_history = dict(late_trusted) | {
        SUBJECT: {
            "keys": [
                late_trusted[SUBJECT]["keys"][0] | {"exp": int(rotated.timestamp())},
                successor | {"nbf": int(rotated.timestamp())},
            ]
        }
    }
    result = _check(late_bundle, late_history)
    assert result.ok is False
    assert "stopped being valid" in result.failures[0]


def test_two_keys_with_one_identifier_and_nothing_to_tell_them_apart_are_no_key() -> None:
    """With dates in the file, choosing between two entries for one ``kid`` would
    be choosing the signer's validity period for them."""
    issued = datetime.now(UTC)
    bundle, trusted = build(issued=issued)
    moment = int(issued.timestamp())
    key = trusted[SUBJECT]["keys"][0]

    undated = dict(trusted) | {SUBJECT: {"keys": [key, dict(key)]}}
    overlapping = dict(trusted) | {
        SUBJECT: {"keys": [key | {"exp": moment + 3600}, key | {"nbf": moment - 3600}]}
    }

    for ambiguous in (undated, overlapping):
        result = _check(bundle, ambiguous)
        assert result.ok is False
        assert "no TRUSTED key" in result.failures[0]


def test_a_client_that_kept_its_key_identifier_across_a_rotation_still_has_a_history() -> None:
    """Some clients call every key "sig". The entry whose period contains the
    moment is the one meant; nothing is guessed."""
    rotated = datetime.now(UTC)
    before, after = rotated - timedelta(days=30), rotated + timedelta(days=30)
    old, new = Signer(SUBJECT), Signer(SUBJECT)
    same_name = "sig"

    def named(signer: Signer, **dates: int) -> dict[str, Any]:
        return signer.key.as_dict(private=False) | {"kid": same_name} | dates

    history = {
        SUBJECT: {
            "keys": [
                named(old, exp=int(rotated.timestamp())),
                named(new, nbf=int(rotated.timestamp())),
            ]
        }
    }

    def chain_signed_by(signer: Signer, when: datetime) -> dict[str, Any]:
        proof = _assertion(signer, to="frontend", issued=when, header={"kid": same_name})
        return build(issued=when, assertion=proof)[0]

    assert _check(chain_signed_by(old, before), history).ok is True
    assert _check(chain_signed_by(new, after), history).ok is True
    # The old key, a month after it was retired, under the name both share: the
    # entry valid at that moment is the new key, and the signature is not its.
    late = _check(chain_signed_by(old, after), history)
    assert late.ok is False
    assert "signature does not verify" in late.failures[0]


def test_a_validity_period_survives_being_read_from_a_registry_shaped_file() -> None:
    issued = datetime.now(UTC)
    bundle, trusted = build(issued=issued)
    expired = int(issued.timestamp()) - 3600
    document = {
        "clients": {
            client_id: {"jwks": [key | {"exp": expired} for key in entry["keys"]]}
            for client_id, entry in trusted.items()
        }
    }

    result = _check(bundle, keys_from_registry(document))

    assert result.ok is False
    assert "stopped being valid" in result.failures[0]
