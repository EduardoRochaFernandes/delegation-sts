"""Property-based tests: the claims that must hold for *every* input.

The example-based negative tests each try one bad input somebody thought of.
These let Hypothesis generate the inputs, so the claim under test is a rule
("no altered assertion ever verifies", "no malformed token ever causes a 5xx")
and not a list of cases.

Two of the rules below were written before the verifier satisfied them. Running
them is what showed that a bundle's `subject_jti` was never compared with its
records, that a record with an unreadable time switched a check off, and that a
root record could name an actor. `docs/reviews/0006` has the details.
"""

from __future__ import annotations

import base64
import copy
import json
import string
from datetime import datetime, timedelta

import pytest
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from sts.config import TOKEN_EXCHANGE_GRANT
from sts.delegation import link_hash
from sts.metadata import ACCESS_TOKEN_TYPE
from verifier.verify_chain import INTERNAL_ERROR, _link_hash, verify_bundle

from ..chains import build_chain  # noqa: TID252
from ..conftest import SECOND_RESOURCE  # noqa: TID252

pytestmark = pytest.mark.negative

# One genuine chain for the whole module: Hypothesis runs each test body many
# times and a function-scoped fixture would not be rebuilt between examples.
CHAIN = build_chain()
BUNDLE = CHAIN["bundle"]
KEYS = CHAIN["keys"]
ISSUER = CHAIN["settings"].issuer
PROVEN = [i for i, hop in enumerate(BUNDLE["hops"]) if hop.get("assertion")]

RULE = settings(
    max_examples=150,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
B64URL = string.ascii_letters + string.digits + "-_"


def _verify(bundle):
    result = verify_bundle(bundle, trusted_keys=KEYS, expected_issuer=ISSUER)
    # The verifier has a net that turns an unexpected exception into a failure.
    # That keeps an auditor from reading a crash as a pass, and it would also
    # let every rule below pass on a verifier that crashed on everything - so a
    # check that raised is a failed test here.
    crashed = [f for f in result.failures if f.startswith(INTERNAL_ERROR)]
    assert not crashed, crashed
    return result


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


# --- strategies -----------------------------------------------------------------

json_scalars = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2**40), max_value=2**40),
    st.floats(allow_nan=False, allow_infinity=False),
    st.text(max_size=40),
)
json_values = st.recursive(
    json_scalars,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(st.text(max_size=12), children, max_size=4),
    ),
    max_leaves=12,
)

_real_kid = CHAIN["clients"]["agent"].kid
_headers = st.fixed_dictionaries(
    {},
    optional={
        "alg": st.one_of(
            st.sampled_from(["none", "None", "NONE", "HS256", "ES256", "RS256", "ES512", "PS256"]),
            json_values,
        ),
        "typ": st.one_of(st.sampled_from(["JWT", "at+jwt", "dlg+jwt", "DLG+JWT", ""]), json_values),
        "kid": st.one_of(st.just(_real_kid), json_values),
        "jwk": json_values,
        "jku": st.text(max_size=30),
        "crit": json_values,
    },
)
_claim_names = ["iss", "sub", "aud", "exp", "iat", "nbf", "jti", "dlg", "scope", "act"]
_payloads = st.dictionaries(
    st.one_of(st.sampled_from(_claim_names), st.text(max_size=8)),
    st.one_of(st.sampled_from(["agent", "frontend", "backend", ISSUER]), json_values),
    max_size=8,
)
_segments = st.one_of(
    st.text(alphabet=B64URL, max_size=60),
    st.binary(max_size=48).map(_b64),
    _headers.map(lambda h: _b64(json.dumps(h).encode())),
    _payloads.map(lambda p: _b64(json.dumps(p).encode())),
)
#: Things shaped more or less like a JWT, none of them signed by a real key.
malformed_jwts = st.one_of(
    st.text(max_size=80),
    st.lists(_segments, min_size=0, max_size=5).map(".".join),
    st.tuples(_headers, _payloads, st.binary(max_size=70)).map(
        lambda t: ".".join(
            [_b64(json.dumps(t[0]).encode()), _b64(json.dumps(t[1]).encode()), _b64(t[2])]
        )
    ),
)


# --- the verifier ---------------------------------------------------------------


@RULE
@given(
    hop=st.sampled_from(PROVEN),
    position=st.integers(min_value=0),
    replacement=st.sampled_from(B64URL + "."),
)
def test_no_single_character_change_to_an_assertion_verifies(hop, position, replacement) -> None:
    """Every character of every signed assertion is covered: by the signature,
    or - for the few trailing bits base64 does not use - by the chain hash."""
    original = BUNDLE["hops"][hop]["assertion"]
    position %= len(original)
    assume(original[position] != replacement)
    tampered = copy.deepcopy(BUNDLE)
    tampered["hops"][hop]["assertion"] = (
        original[:position] + replacement + original[position + 1 :]
    )

    assert _verify(tampered).ok is False


@RULE
@given(
    hop=st.sampled_from(PROVEN),
    field=st.sampled_from(["parent_jti", "client_id", "subject", "chain_hash", "act", "assertion"]),
    value=json_values,
)
def test_no_replacement_of_a_bound_field_verifies(hop, field, value) -> None:
    """These fields are tied to a signature; no other value can stand in."""
    assume(value != BUNDLE["hops"][hop][field])
    tampered = copy.deepcopy(BUNDLE)
    tampered["hops"][hop][field] = value

    assert _verify(tampered).ok is False


@RULE
@given(hop=st.sampled_from(PROVEN), extra=st.sets(st.text(min_size=1, max_size=12), min_size=1))
def test_no_scope_beyond_what_was_delegated_verifies(hop, extra) -> None:
    granted = set(BUNDLE["hops"][hop]["scope"])
    assume(not extra <= granted)
    tampered = copy.deepcopy(BUNDLE)
    tampered["hops"][hop]["scope"] = sorted(granted | extra)

    assert _verify(tampered).ok is False


@RULE
@given(hop=st.sampled_from(PROVEN), assertion=malformed_jwts)
def test_no_fabricated_assertion_verifies_or_crashes_the_verifier(hop, assertion) -> None:
    tampered = copy.deepcopy(BUNDLE)
    tampered["hops"][hop]["assertion"] = assertion

    assert _verify(tampered).ok is False


@RULE
@given(bundle=json_values)
def test_no_arbitrary_document_verifies_or_crashes_the_verifier(bundle) -> None:
    """An auditor's tool is run on files from other people. It must answer."""
    assert _verify(bundle).ok is False


@RULE
@given(
    document=st.fixed_dictionaries(
        {"version": st.just(1), "issuer": st.just(ISSUER)},
        optional={
            "subject_jti": json_values,
            "hops": st.lists(
                st.one_of(
                    json_values,
                    st.dictionaries(st.sampled_from(sorted(BUNDLE["hops"][0])), json_values),
                ),
                max_size=4,
            ),
            "client_keys": json_values,
        },
    )
)
def test_no_bundle_shaped_document_verifies_or_crashes_the_verifier(document) -> None:
    """The same, past the first two checks, where the parsing is."""
    assert _verify(document).ok is False


@RULE
@given(
    hop=st.integers(min_value=0, max_value=len(BUNDLE["hops"]) - 1),
    field=st.sampled_from(["issued_at", "expires_at"]),
    value=st.one_of(st.none(), st.integers(), st.text(max_size=30)),
)
def test_no_record_with_an_unreadable_time_verifies(hop, field, value) -> None:
    """A missing time used to skip the "was the assertion valid then?" check."""
    try:
        readable = isinstance(value, str) and bool(datetime.fromisoformat(value))
    except ValueError:
        readable = False
    assume(not readable)
    tampered = copy.deepcopy(BUNDLE)
    tampered["hops"][hop][field] = value

    assert _verify(tampered).ok is False


@RULE
@given(previous=st.one_of(st.none(), st.text(max_size=60)), assertion=st.text(max_size=200))
def test_the_two_hash_implementations_agree_on_any_input(previous, assertion) -> None:
    """The verifier reimplements the chain hash on purpose; they must not drift."""
    assert link_hash(previous, assertion) == _link_hash(previous, assertion)


# --- the limits, pinned ---------------------------------------------------------


def test_the_genuine_chain_these_rules_start_from_does_verify() -> None:
    """Without this, every rule above could pass because nothing ever verifies."""
    result = _verify(BUNDLE)

    assert result.ok, result.failures


@pytest.mark.parametrize(
    ("hop", "field", "value"),
    [
        (0, "audience", "https://somewhere.else.example/"),
        (0, "revoked_at", "2020-01-01T00:00:00+00:00"),
        (0, "scope", []),
        (-1, "scope", ["read", "write", "admin"]),
    ],
    ids=["an audience", "a revocation", "a narrower newest scope", "the first token's scope"],
)
def test_what_a_bundle_takes_on_the_servers_word(hop, field, value) -> None:
    """Not a rule the verifier enforces: the boundary of what it can enforce.

    No delegator signs these, so a rewritten bundle still verifies. The verifier
    prints that with every PASS and docs/threat-model.md lists it. If one of
    these ever starts failing, the mechanism grew and the documents are stale.
    """
    tampered = copy.deepcopy(BUNDLE)
    tampered["hops"][hop][field] = value

    assert _verify(tampered).ok is True


def _verify_with_tokens(bundle):
    result = verify_bundle(
        bundle,
        trusted_keys=KEYS,
        expected_issuer=ISSUER,
        tokens=list(CHAIN["tokens"]),
        server_keys=CHAIN["server_keys"],
    )
    crashed = [f for f in result.failures if f.startswith(INTERNAL_ERROR)]
    assert not crashed, crashed
    return result


@pytest.mark.parametrize(
    ("hop", "field", "value", "still_verifies"),
    [
        (0, "audience", "https://somewhere.else.example/", False),
        (0, "scope", [], False),
        (-1, "scope", ["read"], False),
        (0, "revoked_at", "2020-01-01T00:00:00+00:00", True),
    ],
    ids=["an audience", "a narrower newest scope", "the first token's scope", "a revocation"],
)
def test_what_the_servers_word_shrinks_to_once_its_tokens_are_supplied(
    hop, field, value, still_verifies
) -> None:
    """The same boundary as above, moved. A token the service signed fixes its
    record's audience, scope and times; revocation is signed by nobody, and
    stays the server's word."""
    tampered = copy.deepcopy(BUNDLE)
    tampered["hops"][hop][field] = value
    assert _verify(tampered).ok is True

    assert _verify_with_tokens(tampered).ok is still_verifies


def test_the_genuine_chain_verifies_with_its_tokens_too() -> None:
    result = _verify_with_tokens(BUNDLE)

    assert result.ok, result.failures
    assert result.bound is True


@RULE
@given(
    hop=st.sampled_from([0, 1, 2]),
    field=st.sampled_from(["audience", "jti"]),
    value=json_values,
)
def test_no_replacement_of_a_field_the_service_signed_verifies(hop, field, value) -> None:
    """With the tokens supplied, a record's audience and identifier are no longer
    the server's word: the service signed them, and no other value stands in."""
    assume(value != BUNDLE["hops"][hop][field])
    tampered = copy.deepcopy(BUNDLE)
    tampered["hops"][hop][field] = value
    if field == "jti" and hop == 0:
        tampered["subject_jti"] = value  # keep the bundle consistent with itself

    assert _verify_with_tokens(tampered).ok is False


@RULE
@given(token=malformed_jwts)
def test_no_fabricated_token_ties_a_bundle_to_the_service_or_crashes(token) -> None:
    """Whatever is offered as an access token, without the service's key."""
    result = verify_bundle(
        BUNDLE,
        trusted_keys=KEYS,
        expected_issuer=ISSUER,
        tokens=[token],
        server_keys=CHAIN["server_keys"],
    )

    assert not [f for f in result.failures if f.startswith(INTERNAL_ERROR)], result.failures
    assert result.ok is False
    assert result.bound is False


@RULE
@given(server_keys=json_values)
def test_no_arbitrary_key_set_verifies_a_genuine_token_or_crashes(server_keys) -> None:
    """The service's keys are a file somebody saved; it can hold anything."""
    result = verify_bundle(
        BUNDLE,
        trusted_keys=KEYS,
        expected_issuer=ISSUER,
        tokens=[CHAIN["tokens"][2]],
        server_keys=server_keys,
    )

    assert not [f for f in result.failures if f.startswith(INTERNAL_ERROR)], result.failures
    assert result.ok is False
    assert result.bound is False


@RULE
@given(member=st.sampled_from(["nbf", "exp"]), value=json_values)
def test_no_date_on_a_trusted_key_crashes_the_verifier(member, value) -> None:
    """A date is either a usable time, and applied, or a failure. Never a crash,
    and never ignored: a pass here means the value was a time that allows it."""
    keys = copy.deepcopy(KEYS)
    for entry in keys.values():
        for jwk in entry["keys"]:
            jwk[member] = value

    result = verify_bundle(BUNDLE, trusted_keys=keys, expected_issuer=ISSUER)

    assert not [f for f in result.failures if f.startswith(INTERNAL_ERROR)], result.failures
    if result.ok:
        assert isinstance(value, (int, float)) and not isinstance(value, bool)


@RULE
@given(hop=st.sampled_from([0, 1, 2]), scope=st.sets(st.text(min_size=1, max_size=12), max_size=4))
def test_no_other_scope_verifies_for_a_record_the_service_signed(hop, scope) -> None:
    """Inside what was delegated, a record's exact scope used to be free."""
    assume({word for item in scope for word in item.split()} != set(BUNDLE["hops"][hop]["scope"]))
    tampered = copy.deepcopy(BUNDLE)
    tampered["hops"][hop]["scope"] = sorted(scope)

    assert _verify_with_tokens(tampered).ok is False


@pytest.mark.parametrize("scope", [5, "read", {"read": True}, ["read", 7], [["read"]], True])
@pytest.mark.parametrize("hop", [0, 1, -1], ids=["newest", "middle", "root"])
def test_a_scope_that_is_not_a_list_of_strings_is_refused(hop, scope) -> None:
    """Otherwise an unreadable scope would be read as "no scope", which is within
    every grant, and the record would verify while saying nothing true."""
    tampered = copy.deepcopy(BUNDLE)
    tampered["hops"][hop]["scope"] = scope

    result = _verify(tampered)

    assert result.ok is False
    assert any("not a list of strings" in failure for failure in result.failures)


def test_a_record_cannot_claim_to_outlive_the_token_it_came_from() -> None:
    tampered = copy.deepcopy(BUNDLE)
    parent_expiry = datetime.fromisoformat(tampered["hops"][1]["expires_at"])
    tampered["hops"][0]["expires_at"] = (parent_expiry + timedelta(hours=1)).isoformat()

    result = _verify(tampered)

    assert result.ok is False
    assert any("outlive" in failure for failure in result.failures)


def test_a_bundle_cannot_be_relabelled_as_evidence_for_another_token() -> None:
    tampered = copy.deepcopy(BUNDLE)
    tampered["subject_jti"] = "some-other-token"

    result = _verify(tampered)

    assert result.ok is False
    assert any("concerns" in failure for failure in result.failures)


def test_a_root_record_naming_an_actor_is_refused() -> None:
    tampered = copy.deepcopy(BUNDLE)
    tampered["hops"][-1]["act"] = {"sub": "someone-who-was-never-there"}

    result = _verify(tampered)

    assert result.ok is False
    assert any("actor" in failure for failure in result.failures)


# --- the server -----------------------------------------------------------------

HTTP = CHAIN["http"]
SETTINGS = CHAIN["settings"]
FRONTEND = CHAIN["clients"]["frontend"]


def _refused_cleanly(response) -> None:
    assert response.status_code == 400, (response.status_code, response.text)
    body = response.json()
    assert "access_token" not in body
    assert body["error"] in {"invalid_request", "invalid_client", "invalid_scope", "invalid_target"}


@RULE
@given(assertion=malformed_jwts)
def test_no_malformed_client_assertion_authenticates_or_breaks_the_server(assertion) -> None:
    body = FRONTEND.form(SETTINGS, grant_type="client_credentials")
    body["client_assertion"] = assertion

    _refused_cleanly(HTTP.post("/token", data=body))


@RULE
@given(subject_token=malformed_jwts)
def test_no_malformed_subject_token_is_exchanged_or_breaks_the_server(subject_token) -> None:
    body = FRONTEND.form(SETTINGS, grant_type=TOKEN_EXCHANGE_GRANT)
    body.update(
        {
            "subject_token": subject_token,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "resource": SECOND_RESOURCE,
        }
    )

    _refused_cleanly(HTTP.post("/token", data=body))


@RULE
@given(proof=malformed_jwts)
def test_no_malformed_hop_proof_is_accepted_or_breaks_the_server(proof) -> None:
    """With a genuine, live subject token, so that the proof is what decides."""
    assume(proof)
    body = FRONTEND.form(SETTINGS, grant_type=TOKEN_EXCHANGE_GRANT)
    body.update(
        {
            "subject_token": CHAIN["tokens"][0],
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "resource": SECOND_RESOURCE,
            "delegation_assertion": proof,
        }
    )

    _refused_cleanly(HTTP.post("/token", data=body))


@RULE
@given(token=malformed_jwts)
def test_no_malformed_token_is_reported_active_or_breaks_introspection(token) -> None:
    response = HTTP.post("/introspect", data={**FRONTEND.form(SETTINGS), "token": token})

    assert response.status_code in (200, 400), response.text
    if response.status_code == 200:
        assert response.json() == {"active": False}
