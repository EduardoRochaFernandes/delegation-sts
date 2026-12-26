"""Attacks against ``private_key_jwt`` client authentication.

Each test asserts the server **refuses** something. Where it matters, the test
also asserts the precise internal ``reason_code``, because "rejected for the
wrong reason" is a defect that a status-code assertion alone would hide.

Every rejection must look identical on the wire: ``invalid_client`` with the
same description, so the endpoint cannot be used to enumerate clients or probe
why a key failed.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from joserfc import jwt
from joserfc.jwk import ECKey, OctKey

from sts.clientauth import CLIENT_ASSERTION_TYPE, authenticate_client
from sts.clients import ClientRegistry
from sts.config import Settings
from sts.errors import OAuthError
from sts.replay import JtiCache

from ..conftest import OMIT, RegisteredClient  # noqa: TID252

pytestmark = pytest.mark.negative


def _auth(rc: RegisteredClient, settings: Settings, registry, cache, **kwargs):
    """Authenticate, returning the raised OAuthError for inspection."""
    assertion = kwargs.pop("assertion", None)
    if assertion is None:
        assertion = rc.assertion(settings, **kwargs)
    return authenticate_client(
        client_assertion=assertion,
        client_assertion_type=CLIENT_ASSERTION_TYPE,
        registry=registry,
        jti_cache=cache,
        settings=settings,
    )


def _with_header_alg(assertion: str, alg: str) -> str:
    """Rewrite a signed assertion's ``alg`` header, leaving the signature stale.

    Needed because joserfc refuses to *produce* a token whose header lies about
    the key, which is correct of it but leaves this attack untestable otherwise.
    The server must reject on the algorithm allowlist before it ever looks at the
    signature, so the stale signature should never be reached.
    """
    import base64
    import json

    header_b64, payload_b64, signature_b64 = assertion.split(".")
    padded = header_b64 + "=" * (-len(header_b64) % 4)
    header = json.loads(base64.urlsafe_b64decode(padded))
    header["alg"] = alg
    new_header = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
    return f"{new_header}.{payload_b64}.{signature_b64}"


def _expect(rc, settings, registry, cache, reason: str, **kwargs) -> None:
    with pytest.raises(OAuthError) as exc_info:
        _auth(rc, settings, registry, cache, **kwargs)
    assert exc_info.value.reason_code == reason, (
        f"rejected, but for the wrong reason: {exc_info.value.reason_code}"
    )


# --- algorithm attacks -------------------------------------------------------


def test_alg_none_is_refused(registered_client, settings, registry, jti_cache) -> None:
    """An unsigned assertion must never authenticate anything."""
    claims = {
        "iss": registered_client.client_id,
        "sub": registered_client.client_id,
        "aud": settings.issuer,
        "jti": str(uuid.uuid4()),
        "exp": int((datetime.now(UTC) + timedelta(seconds=60)).timestamp()),
    }
    # Hand-built: joserfc will not sign with "none", which is itself reassuring.
    import base64
    import json

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    unsigned = (
        f"{b64(json.dumps({'alg': 'none', 'typ': 'JWT'}).encode())}."
        f"{b64(json.dumps(claims).encode())}."
    )

    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_alg_unsupported",
        assertion=unsigned,
    )


def test_symmetric_algorithm_is_refused(registered_client, settings, registry, jti_cache) -> None:
    """HS256 signed with the client's public key as the shared secret.

    This is the classic key-confusion attack: the "public" key is public, so if
    the server accepted HMAC it would accept anyone's forgery.
    """
    public_x = registered_client.public_jwk["x"]
    forged = jwt.encode(
        {"alg": "HS256", "kid": registered_client.kid},
        {
            "iss": registered_client.client_id,
            "sub": registered_client.client_id,
            "aud": settings.issuer,
            "jti": str(uuid.uuid4()),
            "exp": int((datetime.now(UTC) + timedelta(seconds=60)).timestamp()),
        },
        OctKey.import_key(public_x),
    )

    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_alg_unsupported",
        assertion=forged,
    )


def test_unsupported_asymmetric_algorithm_is_refused(
    registered_client, settings, registry, jti_cache
) -> None:
    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_alg_unsupported",
        assertion=_with_header_alg(registered_client.assertion(settings), "ES512"),
    )


# --- signature and key binding ----------------------------------------------


def test_signature_from_an_unregistered_key_is_refused(
    registered_client, settings, registry, jti_cache
) -> None:
    attacker_key = ECKey.generate_key("P-256", auto_kid=True)
    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_signature_invalid",
        key=attacker_key,
    )


def test_another_registered_clients_key_cannot_sign_for_this_client(
    registered_client, settings, jti_cache
) -> None:
    """Client B's key must not authenticate as client A."""
    other = RegisteredClient(client_id="agent-2")
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                registered_client.client_id: registered_client.registry_entry(),
                other.client_id: other.registry_entry(),
            }
        }
    )

    # Claims say agent-1, signature is agent-2's.
    forged = jwt.encode(
        {"alg": other.alg, "kid": other.kid},
        {
            "iss": registered_client.client_id,
            "sub": registered_client.client_id,
            "aud": settings.issuer,
            "jti": str(uuid.uuid4()),
            "exp": int((datetime.now(UTC) + timedelta(seconds=60)).timestamp()),
        },
        other.private_key,
    )

    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        # Rejected at key selection, before any signature work: agent-2's kid is
        # not among agent-1's registered keys, so there is nothing to verify
        # against. That is a stronger rejection than a failed signature check.
        "assertion_kid_unknown",
        assertion=forged,
    )


def test_tampered_payload_is_refused(registered_client, settings, registry, jti_cache) -> None:
    valid = registered_client.assertion(settings)
    header, payload, signature = valid.split(".")
    tampered = f"{header}.{payload[:-4]}AAAA.{signature}"

    with pytest.raises(OAuthError):
        _auth(registered_client, settings, registry, jti_cache, assertion=tampered)


# --- claim binding -----------------------------------------------------------


def test_iss_and_sub_must_match(registered_client, settings, registry, jti_cache) -> None:
    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_iss_sub_mismatch",
        claims={"sub": "someone-else"},
    )


def test_unknown_client_is_refused(registered_client, settings, registry, jti_cache) -> None:
    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "client_unknown_or_inactive",
        claims={"iss": "ghost", "sub": "ghost"},
    )


def test_inactive_client_is_refused(registered_client, settings, jti_cache) -> None:
    registry = ClientRegistry.from_mapping(
        {"clients": {registered_client.client_id: registered_client.registry_entry(active=False)}}
    )
    _expect(registered_client, settings, registry, jti_cache, "client_unknown_or_inactive")


@pytest.mark.parametrize("claim", ["iss", "sub", "aud", "jti", "exp"])
def test_every_required_claim_is_required(
    claim, registered_client, settings, registry, jti_cache
) -> None:
    with pytest.raises(OAuthError) as exc_info:
        _auth(registered_client, settings, registry, jti_cache, claims={claim: OMIT})
    assert exc_info.value.reason_code in {
        "assertion_claims_missing",
        "assertion_iss_sub_type",
    }


# --- audience ----------------------------------------------------------------


@pytest.mark.parametrize(
    "aud",
    [
        "https://evil.example.com/token",
        "http://localhost:8000/other",
        "",
        ["https://a", "https://b"],
        123,
        # RFC 10070 s4: the token endpoint URL "MUST NOT be used as an audience
        # value", and the issuer must be the SOLE value.
        "http://localhost:8000/token",
        ["http://localhost:8000", "https://other.example"],
        ["https://other.example", "http://localhost:8000"],
        ["http://localhost:8000", "http://localhost:8000/token"],
        ["http://localhost:8000", "http://localhost:8000"],
        [],
        None,
        {"http://localhost:8000": True},
    ],
)
def test_wrong_audience_is_refused(aud, registered_client, settings, registry, jti_cache) -> None:
    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "audience_mismatch",
        claims={"aud": aud},
    )


@pytest.mark.parametrize("shape", ["string", "one-element array"])
def test_the_issuer_alone_is_the_accepted_audience(
    shape, registered_client, settings, registry, jti_cache
) -> None:
    """RFC 10070 s4, which replaced RFC 7523's looser wording. ADR 0009."""
    aud = settings.issuer if shape == "string" else [settings.issuer]

    client = _auth(registered_client, settings, registry, jti_cache, claims={"aud": aud})

    assert client.client_id == registered_client.client_id


# --- time --------------------------------------------------------------------


def test_expired_assertion_is_refused(registered_client, settings, registry, jti_cache) -> None:
    past = datetime.now(UTC) - timedelta(seconds=600)
    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_expired",
        now=past,
        lifetime_seconds=60,
    )


def test_long_lived_assertion_is_refused(registered_client, settings, registry, jti_cache) -> None:
    """A long-lived assertion is a bearer credential in all but name."""
    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_lifetime_too_long",
        lifetime_seconds=86_400,
    )


def test_assertion_from_the_future_is_refused(
    registered_client, settings, registry, jti_cache
) -> None:
    # Far enough ahead to trip the iat check, but close enough that exp stays
    # inside MAX_ASSERTION_LIFETIME -- otherwise the lifetime cap fires first and
    # the test would be asserting the wrong rejection reason.
    future = datetime.now(UTC) + timedelta(seconds=120)
    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_issued_in_future",
        now=future,
        lifetime_seconds=30,
    )


def test_not_yet_valid_assertion_is_refused(
    registered_client, settings, registry, jti_cache
) -> None:
    soon = int((datetime.now(UTC) + timedelta(seconds=600)).timestamp())
    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_not_yet_valid",
        claims={"nbf": soon},
    )


@pytest.mark.parametrize("exp", ["not-a-number", None, [], {}])
def test_non_numeric_exp_is_refused(exp, registered_client, settings, registry, jti_cache) -> None:
    with pytest.raises(OAuthError) as exc_info:
        _auth(registered_client, settings, registry, jti_cache, claims={"exp": exp})
    assert exc_info.value.reason_code in {"exp_invalid", "assertion_claims_missing"}


# --- replay ------------------------------------------------------------------


def test_replaying_an_assertion_is_refused(
    registered_client, settings, registry, jti_cache
) -> None:
    assertion = registered_client.assertion(settings)

    first = _auth(registered_client, settings, registry, jti_cache, assertion=assertion)
    assert first.client_id == registered_client.client_id

    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_replayed",
        assertion=assertion,
    )


def test_an_invalid_assertion_does_not_consume_the_jti(
    registered_client, settings, registry, jti_cache
) -> None:
    """Otherwise an attacker could burn a legitimate client's jti values."""
    jti = str(uuid.uuid4())

    # Fails on the audience, after the client is known but before jti is claimed.
    with pytest.raises(OAuthError):
        _auth(
            registered_client,
            settings,
            registry,
            jti_cache,
            claims={"jti": jti, "aud": "https://evil.example.com"},
        )

    # The same jti must still be usable by its rightful owner.
    client = _auth(registered_client, settings, registry, jti_cache, claims={"jti": jti})
    assert client.client_id == registered_client.client_id


# --- malformed input ----------------------------------------------------------


@pytest.mark.parametrize(
    "assertion",
    ["", "not.a.jwt", "a.b", "....", "eyJhbGciOiJFUzI1NiJ9", "ü" * 10],
)
def test_malformed_assertions_are_refused(
    assertion, registered_client, settings, registry, jti_cache
) -> None:
    with pytest.raises(OAuthError):
        _auth(registered_client, settings, registry, jti_cache, assertion=assertion)


def test_oversized_assertion_is_refused_before_parsing(
    registered_client, settings, registry, jti_cache
) -> None:
    with pytest.raises(OAuthError) as exc_info:
        _auth(registered_client, settings, registry, jti_cache, assertion="x" * 20_000)
    assert exc_info.value.reason_code == "assertion_too_large"


def test_wrong_assertion_type_is_refused(registered_client, settings, registry, jti_cache) -> None:
    for bad in (None, "", "urn:something:else", "Bearer"):
        with pytest.raises(OAuthError) as exc_info:
            authenticate_client(
                client_assertion=registered_client.assertion(settings),
                client_assertion_type=bad,
                registry=registry,
                jti_cache=jti_cache,
                settings=settings,
            )
        assert exc_info.value.error == "invalid_client"


def test_a_full_replay_cache_refuses_rather_than_authenticating(
    registered_client, settings, registry
) -> None:
    """Fail closed: the request must not succeed without replay protection."""
    tiny = JtiCache(max_entries=1)
    _auth(registered_client, settings, registry, tiny)

    with pytest.raises(OAuthError) as exc_info:
        _auth(registered_client, settings, registry, tiny)
    # 503, not 500: a client exhausting its own quota is an expected condition,
    # not a server fault (review 0003, finding 8).
    assert exc_info.value.error == "temporarily_unavailable"
    assert exc_info.value.status_code == 503


# --- findings from review 0002 -----------------------------------------------


def _auth_at(rc, settings, registry, cache, server_now, **kwargs):
    """Authenticate with an explicit server clock, for boundary tests."""
    assertion = kwargs.pop("assertion", None) or rc.assertion(settings, **kwargs)
    return authenticate_client(
        client_assertion=assertion,
        client_assertion_type=CLIENT_ASSERTION_TYPE,
        registry=registry,
        jti_cache=cache,
        settings=settings,
        now=server_now,
    )


def test_an_expired_assertion_inside_the_skew_window_cannot_be_replayed(
    registered_client, settings, registry, jti_cache
) -> None:
    """Review 0002, finding 1.

    `exp` is validated with a skew tolerance, so an assertion stays acceptable
    for `clock_skew` seconds after it expires. Retaining its jti only until `exp`
    left it replayable without limit during that window: before the fix the same
    assertion authenticated four times in a row.
    """
    now = datetime.now(UTC)
    # Expired 30s ago, so still inside the 60s skew tolerance.
    assertion = registered_client.assertion(
        settings, now=now - timedelta(seconds=90), lifetime_seconds=60
    )

    first = _auth_at(registered_client, settings, registry, jti_cache, now, assertion=assertion)
    assert first.client_id == registered_client.client_id

    for _ in range(3):
        with pytest.raises(OAuthError) as exc_info:
            _auth_at(registered_client, settings, registry, jti_cache, now, assertion=assertion)
        assert exc_info.value.reason_code == "assertion_replayed"


def test_one_client_cannot_lock_out_another(registered_client, settings) -> None:
    """Review 0002, finding 2: the cache is shared, so it needs a per-client quota."""
    noisy = RegisteredClient(client_id="noisy")
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                registered_client.client_id: registered_client.registry_entry(),
                noisy.client_id: noisy.registry_entry(),
            }
        }
    )
    cache = JtiCache(max_entries=40, max_entries_per_client=10)
    now = datetime.now(UTC)

    exhausted = False
    for _ in range(20):
        try:
            _auth_at(noisy, settings, registry, cache, now, now=now, lifetime_seconds=300)
        except OAuthError as exc:
            assert exc.error == "temporarily_unavailable"
            exhausted = True
            break
    assert exhausted, "expected the noisy client to hit its own quota"

    # The quiet client must be unaffected.
    quiet = _auth_at(registered_client, settings, registry, cache, now, now=now)
    assert quiet.client_id == registered_client.client_id


def test_an_unknown_client_still_pays_for_a_signature_verification(
    registered_client, settings, registry, jti_cache, monkeypatch
) -> None:
    """Review 0002, finding 3: otherwise latency reveals which client ids exist.

    Asserted by observing the call rather than by timing, because a timing
    assertion would be flaky and prove less.
    """
    from sts import clientauth

    calls: list[str] = []
    monkeypatch.setattr(
        clientauth, "_verify_against_dummy", lambda assertion, alg: calls.append(alg)
    )

    with pytest.raises(OAuthError) as exc_info:
        _auth(
            registered_client,
            settings,
            registry,
            jti_cache,
            claims={"iss": "ghost", "sub": "ghost"},
        )

    assert exc_info.value.reason_code == "client_unknown_or_inactive"
    assert calls == ["ES256"], "unknown client skipped the dummy verification"


@pytest.mark.parametrize("aud", [[[1]], [{}], [None, 1], [[]]])
def test_malformed_audience_arrays_reject_cleanly(
    aud, registered_client, settings, registry, jti_cache
) -> None:
    """Review 0002, finding 4: `set(raw)` on unhashable members raised a 500."""
    _expect(
        registered_client, settings, registry, jti_cache, "audience_mismatch", claims={"aud": aud}
    )


def test_string_numeric_dates_are_refused(registered_client, settings, registry, jti_cache) -> None:
    """Review 0002, finding 7: RFC 7519 defines NumericDate as a JSON number."""
    exp = int((datetime.now(UTC) + timedelta(seconds=60)).timestamp())
    _expect(
        registered_client, settings, registry, jti_cache, "exp_invalid", claims={"exp": str(exp)}
    )


def test_boolean_exp_is_refused(registered_client, settings, registry, jti_cache) -> None:
    """`True` is an int in Python; it is not a NumericDate."""
    _expect(registered_client, settings, registry, jti_cache, "exp_invalid", claims={"exp": True})


def test_an_access_token_type_is_refused_as_a_client_assertion(
    registered_client, settings, registry, jti_cache
) -> None:
    """Review 0002, finding 8: cross-JWT confusion, which bites once Phase 2 issues at+jwt."""
    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_typ_unexpected",
        header={"typ": "at+jwt"},
    )


def test_a_missing_kid_is_refused(registered_client, settings, registry, jti_cache) -> None:
    """Key selection must be unambiguous, including for multi-key clients."""
    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_kid_missing",
        header={"kid": OMIT},
    )


def test_an_unknown_kid_is_refused(registered_client, settings, registry, jti_cache) -> None:
    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_kid_unknown",
        header={"kid": "not-a-registered-kid"},
    )


def test_a_multi_key_client_is_verified_against_the_named_key(
    registered_client, settings, jti_cache
) -> None:
    second = RegisteredClient(client_id=registered_client.client_id)
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                registered_client.client_id: registered_client.registry_entry(
                    jwks=[registered_client.public_jwk, second.public_jwk]
                )
            }
        }
    )

    # Either registered key works, as long as the kid names the one that signed.
    for signer in (registered_client, second):
        client = authenticate_client(
            client_assertion=signer.assertion(settings),
            client_assertion_type=CLIENT_ASSERTION_TYPE,
            registry=registry,
            jti_cache=jti_cache,
            settings=settings,
        )
        assert client.client_id == registered_client.client_id

    # But a kid naming one key with a signature from the other must fail.
    forged = second.assertion(settings, header={"kid": registered_client.kid})
    with pytest.raises(OAuthError) as exc_info:
        authenticate_client(
            client_assertion=forged,
            client_assertion_type=CLIENT_ASSERTION_TYPE,
            registry=registry,
            jti_cache=jti_cache,
            settings=settings,
        )
    assert exc_info.value.reason_code == "assertion_signature_invalid"


def test_a_mismatched_client_id_parameter_is_refused(
    registered_client, settings, registry, jti_cache
) -> None:
    """Review 0002, finding 9: RFC 7521 §4.2 expects a contradiction to be rejected."""
    with pytest.raises(OAuthError) as exc_info:
        authenticate_client(
            client_assertion=registered_client.assertion(settings),
            client_assertion_type=CLIENT_ASSERTION_TYPE,
            registry=registry,
            jti_cache=jti_cache,
            settings=settings,
            client_id="someone-else",
        )
    assert exc_info.value.reason_code == "client_id_mismatch"


def test_a_matching_client_id_parameter_is_accepted(
    registered_client, settings, registry, jti_cache
) -> None:
    client = authenticate_client(
        client_assertion=registered_client.assertion(settings),
        client_assertion_type=CLIENT_ASSERTION_TYPE,
        registry=registry,
        jti_cache=jti_cache,
        settings=settings,
        client_id=registered_client.client_id,
    )
    assert client.client_id == registered_client.client_id


def test_an_oversized_jti_is_refused(registered_client, settings, registry, jti_cache) -> None:
    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_jti_too_long",
        claims={"jti": "x" * 200},
    )


def test_the_claimed_client_id_is_recorded_for_the_audit_log(
    registered_client, settings, registry, jti_cache
) -> None:
    """So a brute-force pattern against one client id is visible."""
    with pytest.raises(OAuthError) as exc_info:
        _auth(
            registered_client,
            settings,
            registry,
            jti_cache,
            claims={"iss": "ghost", "sub": "ghost"},
        )
    assert exc_info.value.claimed_client_id == "ghost"


def test_an_assertion_without_iat_is_still_validated(
    registered_client, settings, registry, jti_cache
) -> None:
    """iat is optional; its absence must not skip the lifetime cap."""
    client = _auth(registered_client, settings, registry, jti_cache, claims={"iat": OMIT})
    assert client.client_id == registered_client.client_id

    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_lifetime_too_long",
        claims={"iat": OMIT},
        lifetime_seconds=86_400,
    )


def test_a_known_client_with_an_unknown_kid_also_pays_for_a_verification(
    registered_client, settings, registry, jti_cache, monkeypatch
) -> None:
    """Otherwise a real client id with a made-up kid answers faster than an
    unknown client id, and the difference identifies real clients."""
    from sts import clientauth

    calls: list[str] = []
    monkeypatch.setattr(
        clientauth, "_verify_against_dummy", lambda assertion, alg: calls.append(alg)
    )

    with pytest.raises(OAuthError) as exc_info:
        _auth(registered_client, settings, registry, jti_cache, header={"kid": "no-such-key"})

    assert exc_info.value.reason_code == "assertion_kid_unknown"
    assert calls == ["ES256"], "an unknown kid skipped the dummy verification"


def test_an_assertion_is_dead_at_the_very_end_of_the_tolerance(
    registered_client, settings, registry, jti_cache
) -> None:
    """The same instant at which the replay cache forgets it: accepted then, it
    could be used twice."""
    ends = datetime.now(UTC).replace(microsecond=0)
    assertion = registered_client.assertion(
        settings, claims={"iat": OMIT, "exp": int(ends.timestamp())}
    )
    late = ends + timedelta(seconds=settings.clock_skew_seconds)

    def at(now: datetime):
        return authenticate_client(
            client_assertion=assertion,
            client_assertion_type=CLIENT_ASSERTION_TYPE,
            registry=registry,
            jti_cache=jti_cache,
            settings=settings,
            now=now,
        )

    with pytest.raises(OAuthError) as exc_info:
        at(late)
    assert exc_info.value.reason_code == "assertion_expired"
    assert at(late - timedelta(seconds=1)).client_id == registered_client.client_id


def test_the_lifetime_is_counted_from_when_the_client_says_it_signed(
    registered_client, settings, registry, jti_cache
) -> None:
    """Twenty minutes old with a minute to go: `exp` alone looks reasonable."""
    now = int(datetime.now(UTC).timestamp())
    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_lifetime_too_long",
        claims={"iat": now - 1200, "exp": now + 60},
    )


@pytest.mark.parametrize("name", [5, ["agent-1"], {"id": "agent-1"}, None, True])
def test_an_identity_that_is_not_a_string_is_refused_as_that(
    registered_client, settings, registry, jti_cache, name
) -> None:
    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_iss_sub_type",
        claims={"iss": name, "sub": name},
    )


@pytest.mark.parametrize("jti", ["", 5, None, ["a"], {}])
def test_an_identifier_that_is_not_a_string_is_refused_as_that(
    registered_client, settings, registry, jti_cache, jti
) -> None:
    _expect(
        registered_client,
        settings,
        registry,
        jti_cache,
        "assertion_jti_invalid",
        claims={"jti": jti},
    )


def test_a_failure_nobody_foresaw_is_a_failed_authentication(
    registered_client, settings, registry, jti_cache, monkeypatch
) -> None:
    """Every malformed input known so far is refused by a check of its own. This
    is for the one that is not known: it must not be a 500 of another shape."""

    def broken(client_id: str) -> None:
        raise RuntimeError("something else entirely")

    monkeypatch.setattr(registry, "get", broken)
    _expect(registered_client, settings, registry, jti_cache, "assertion_processing_error")
