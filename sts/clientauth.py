"""``private_key_jwt`` client authentication (RFC 7523 §2.2, OIDC Core §9).

The client proves possession of a private key by signing a short-lived assertion.
No shared secret ever exists, which is the property the rest of this project is
built on.

Order of checks, and why
------------------------
* ``typ`` and ``alg`` come from the **header and are rejected before any
  signature verification**, so ``alg: none`` and passing a public key off as an
  HMAC secret are refused before a key is touched. Rejecting a ``typ`` of
  ``at+jwt`` matters from Phase 2, when this server starts issuing tokens with
  exactly that type: without the check, an access token could be presented as a
  client assertion.
* The signing key is selected **by ``kid``, from the claimed client's registered
  keys only**, and the assertion must name one. Nothing else is ever tried.
* An **unknown or inactive client still pays for a signature verification**
  against a throwaway key, so the endpoint cannot be used to enumerate client ids
  by latency.
* The ``jti`` is consumed **last**, only once everything else has passed, and is
  retained for ``exp + skew`` rather than ``exp`` -- see ``sts/replay.py``.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any

from joserfc import jwt
from joserfc.jwk import ECKey, RSAKey
from joserfc.jws import extract_compact

from .clients import Client, ClientRegistry
from .config import SUPPORTED_SIGNING_ALGS, Settings
from .errors import InvalidClient, OAuthError, TemporarilyUnavailable
from .jose import INBOUND, media_type, needs_an_extension
from .replay import MAX_JTI_LENGTH, JtiCache, ReplayCacheFull

#: RFC 7523 §2.2 assertion type for client authentication.
CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"  # noqa: S105

#: Longest assertion lifetime accepted, measured from ``iat`` when present and
#: otherwise from receipt. RFC 7523 §3 item 4 lets a server reject an ``exp``
#: unreasonably far in the future. Note the effective bound against ``now`` is
#: this plus ``clock_skew_seconds``; the exact rule is in ``_check_times``.
MAX_ASSERTION_LIFETIME = timedelta(seconds=300)

#: Guards against a pathological assertion being parsed at all.
MAX_ASSERTION_BYTES = 8192

#: ``typ`` values accepted in the header. RFC 10070 s4 says a client assertion
#: SHOULD be explicitly typed ``client-authentication+jwt`` and that rejecting an
#: untyped one is NOT RECOMMENDED, so both are accepted, with the generic ``JWT``.
#: Anything else -- notably ``at+jwt`` and ``dlg+jwt`` -- is refused.
ACCEPTED_TYP: frozenset[str] = frozenset({"jwt", "client-authentication+jwt"})

#: The answers that say more than "failed". RFC 7521 s4.2.1 and RFC 7523 s3.2
#: make the *code* ``invalid_client`` whatever is wrong with an assertion; the
#: description may help. These four describe only what the caller sent, never
#: what the server knows, so they tell nobody whether a client exists.
_NOT_A_JWT = "client_assertion is not a well-formed JWT"

_REQUIRED_CLAIMS = ("iss", "sub", "aud", "jti", "exp")


@lru_cache(maxsize=4)
def _dummy_key(alg: str) -> ECKey | RSAKey:
    """A throwaway key used only to spend the same work on an unknown client."""
    if alg == "RS256":
        return RSAKey.generate_key(2048, auto_kid=True)
    return ECKey.generate_key("P-256", auto_kid=True)


def _numeric_date(claims: dict[str, Any], name: str, reason: str) -> datetime:
    """Read an RFC 7519 NumericDate claim.

    Strings are refused: RFC 7519 §2 defines NumericDate as a JSON number, and
    accepting ``"1767225660"`` would mean two clients disagree about what a valid
    assertion is. ``bool`` is refused because it is an ``int`` in Python.
    """
    raw = claims.get(name)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise InvalidClient(reason)
    try:
        return datetime.fromtimestamp(float(raw), tz=UTC)
    except (ValueError, OSError, OverflowError) as exc:
        raise InvalidClient(reason) from exc


def _unverified(assertion: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Header and claims, **not yet verified**, used only to select a key.

    Everything read here is attacker-controlled. It is used to find the client,
    the algorithm and the key id, and the identity claims are re-checked against
    the verified payload afterwards.
    """
    try:
        signature = extract_compact(assertion.encode("ascii"), registry=INBOUND)
    except Exception as exc:  # noqa: BLE001 - any malformation is one error
        raise InvalidClient("assertion_malformed", _NOT_A_JWT) from exc

    try:
        claims = json.loads(signature.payload)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise InvalidClient("assertion_payload_not_json", _NOT_A_JWT) from exc

    if not isinstance(claims, dict):
        raise InvalidClient("assertion_payload_shape", _NOT_A_JWT)
    return signature.headers(), claims


def names_only_this_issuer(audience: Any, issuer: str) -> bool:
    """Whether ``aud`` is this server's issuer identifier and nothing else.

    RFC 10070 s4 (November 2026) replaced RFC 7523's "a value that identifies
    the authorization server": for client authentication the issuer identifier
    MUST be the **sole** audience value, and the token endpoint URL MUST NOT be
    used. An assertion that also names somewhere else is one that somewhere else
    could have been tricked into asking for - the audience-injection problem
    the update exists to close. See ``docs/adr/0009-assertion-audience.md``.

    RFC 7519 s4.1.3 allows a string or an array, so a one-element array holding
    the issuer is the same statement and is accepted.
    """
    if isinstance(audience, str):
        return audience == issuer
    return isinstance(audience, list) and audience == [issuer]


def _check_audience(claims: dict[str, Any], settings: Settings) -> None:
    if not names_only_this_issuer(claims.get("aud"), settings.issuer):
        raise InvalidClient("audience_mismatch")


def _check_times(claims: dict[str, Any], settings: Settings, now: datetime) -> datetime:
    """Validate ``exp``/``iat``/``nbf``; return the instant the assertion expires."""
    skew = timedelta(seconds=settings.clock_skew_seconds)
    exp = _numeric_date(claims, "exp", "exp_invalid")

    if exp <= now - skew:
        raise InvalidClient("assertion_expired")
    if exp > now + MAX_ASSERTION_LIFETIME + skew:
        # A long-lived assertion is a bearer credential in all but name.
        raise InvalidClient("assertion_lifetime_too_long")

    if "nbf" in claims:
        nbf = _numeric_date(claims, "nbf", "nbf_invalid")
        if nbf > now + skew:
            raise InvalidClient("assertion_not_yet_valid")

    if "iat" in claims:
        iat = _numeric_date(claims, "iat", "iat_invalid")
        if iat > now + skew:
            raise InvalidClient("assertion_issued_in_future")
        # Measured from iat, with no skew allowance: the client chose both values.
        if exp <= iat:
            raise InvalidClient("assertion_exp_before_iat")
        if exp - iat > MAX_ASSERTION_LIFETIME:
            raise InvalidClient("assertion_lifetime_too_long")

    return exp


def _select_key(client: Client, kid: str) -> ECKey | RSAKey:
    """The client's registered key with this ``kid``, or reject.

    Selection is explicit rather than left to the JOSE library's key guessing, so
    there is exactly one key a given assertion can be verified against.
    """
    for key in client.jwks.keys:
        if key.kid == kid:
            return key  # type: ignore[return-value]
    raise InvalidClient("assertion_kid_unknown")


def _verify(assertion: str, key: ECKey | RSAKey, alg: str) -> dict[str, Any]:
    try:
        return jwt.decode(assertion, key, algorithms=[alg], registry=INBOUND).claims
    except Exception as exc:  # noqa: BLE001 - every failure is one answer
        raise InvalidClient("assertion_signature_invalid") from exc


def authenticate_client(
    *,
    client_assertion: str | None,
    client_assertion_type: str | None,
    registry: ClientRegistry,
    jti_cache: JtiCache,
    settings: Settings,
    client_id: str | None = None,
    now: datetime | None = None,
) -> Client:
    """Authenticate a client from its assertion, or raise an ``OAuthError``.

    :param client_id: the optional ``client_id`` form parameter. RFC 7521 §4.2
        allows it alongside an assertion; when present it must agree with ``iss``.
    """
    now = now or datetime.now(UTC)
    try:
        return _authenticate(
            client_assertion=client_assertion,
            client_assertion_type=client_assertion_type,
            registry=registry,
            jti_cache=jti_cache,
            settings=settings,
            client_id=client_id,
            now=now,
        )
    except OAuthError:
        raise
    except Exception as exc:  # noqa: BLE001
        # A single boundary: an unexpected failure while processing attacker
        # input must not escape as a 500 with a different shape, because that
        # alone would distinguish one rejection from another.
        raise InvalidClient("assertion_processing_error") from exc


def _authenticate(
    *,
    client_assertion: str | None,
    client_assertion_type: str | None,
    registry: ClientRegistry,
    jti_cache: JtiCache,
    settings: Settings,
    client_id: str | None,
    now: datetime,
) -> Client:
    if not client_assertion_type:
        raise InvalidClient("assertion_type_missing", "client_assertion_type is required")
    if client_assertion_type != CLIENT_ASSERTION_TYPE:
        raise InvalidClient(
            "assertion_type_unsupported",
            f"unsupported client_assertion_type; expected {CLIENT_ASSERTION_TYPE}",
        )
    if not client_assertion:
        raise InvalidClient("assertion_missing", "client_assertion is required")
    if len(client_assertion.encode("utf-8", errors="ignore")) > MAX_ASSERTION_BYTES:
        raise InvalidClient("assertion_too_large", "client_assertion is too large")

    header, unverified = _unverified(client_assertion)

    if "typ" in header and media_type(header["typ"]) not in ACCEPTED_TYP:
        raise InvalidClient("assertion_typ_unexpected")

    alg = header.get("alg")
    if alg not in SUPPORTED_SIGNING_ALGS:
        raise InvalidClient("assertion_alg_unsupported")

    if needs_an_extension(header):
        raise InvalidClient("assertion_crit_unsupported")

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        # Required so key selection is unambiguous for multi-key clients.
        raise InvalidClient("assertion_kid_missing")

    if [c for c in _REQUIRED_CLAIMS if c not in unverified]:
        raise InvalidClient("assertion_claims_missing")

    issuer_claim = unverified.get("iss")
    subject_claim = unverified.get("sub")
    if not isinstance(issuer_claim, str) or not isinstance(subject_claim, str):
        raise InvalidClient("assertion_iss_sub_type")
    # RFC 7523 §3: for client authentication both identify the client.
    if issuer_claim != subject_claim:
        raise InvalidClient("assertion_iss_sub_mismatch")
    try:
        return _authenticate_claimed(
            client_assertion=client_assertion,
            alg=alg,
            kid=kid,
            unverified_issuer=issuer_claim,
            registry=registry,
            jti_cache=jti_cache,
            settings=settings,
            client_id=client_id,
            now=now,
        )
    except OAuthError as exc:
        # Record which identity was being attempted, so repeated failures against
        # one client id are visible in the audit log.
        exc.claimed_client_id = issuer_claim
        raise


def _authenticate_claimed(
    *,
    client_assertion: str,
    alg: str,
    kid: str,
    unverified_issuer: str,
    registry: ClientRegistry,
    jti_cache: JtiCache,
    settings: Settings,
    client_id: str | None,
    now: datetime,
) -> Client:
    issuer_claim = unverified_issuer

    if client_id is not None and client_id != issuer_claim:
        # RFC 7521 §4.2: a client_id sent alongside must not contradict the JWT.
        raise InvalidClient("client_id_mismatch")

    client = registry.get(issuer_claim)
    if client is None or not client.usable_at(now):
        # Spend comparable work so latency does not reveal whether the client
        # exists, then reject with the same answer as a bad signature.
        _verify_against_dummy(client_assertion, alg)
        raise InvalidClient("client_unknown_or_inactive")

    try:
        key = _select_key(client, kid)
    except InvalidClient:
        # Same reasoning as for an unknown client: without this, a real client
        # id with a made-up kid answers faster than an unknown client id does.
        _verify_against_dummy(client_assertion, alg)
        raise
    verified = _verify(client_assertion, key, alg)

    # Re-check against the verified payload: the values used to pick the key came
    # from unverified input and must not be trusted afterwards.
    if verified.get("iss") != issuer_claim or verified.get("sub") != issuer_claim:
        raise InvalidClient("assertion_claims_tampered")

    _check_audience(verified, settings)
    exp = _check_times(verified, settings, now)

    jti = verified.get("jti")
    if not isinstance(jti, str) or not jti:
        raise InvalidClient("assertion_jti_invalid")
    if len(jti) > MAX_JTI_LENGTH:
        raise InvalidClient("assertion_jti_too_long")

    # Retained past exp by the same tolerance used to accept it, so an assertion
    # cannot be replayed during the skew window after it expires.
    retain_until = exp + timedelta(seconds=settings.clock_skew_seconds)
    try:
        first_use = jti_cache.claim(client.client_id, jti, retain_until, now=now)
    except ReplayCacheFull as exc:
        raise TemporarilyUnavailable("replay_cache_full") from exc
    if not first_use:
        raise InvalidClient("assertion_replayed")

    return client


def _verify_against_dummy(assertion: str, alg: str) -> None:
    """Burn a signature verification so unknown clients are not faster."""
    try:
        jwt.decode(assertion, _dummy_key(alg), algorithms=[alg], registry=INBOUND)
    except Exception:  # noqa: BLE001, S110 - the result is deliberately discarded
        pass
