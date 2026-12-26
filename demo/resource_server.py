"""What a resource server has to do with a token from this service.

The token service binds a token to a key. Nothing is gained unless the service
the token is *for* then asks for proof of that key on every request: a resource
server that only checks the token's signature treats a bound token as a bearer
token, and a stolen copy works exactly as before.

This is that check, in one function, written the way the offline verifier is:
with PyJWT and nothing imported from ``sts``. It is a reference for a reader
and a fixture for the demos and the tests, not a library.

    Authorization: DPoP <access token>
    DPoP: <proof>

RFC 9449 s7.1 has the request, and s4.3 the checks a receiving server MUST
make; the twelfth is the one a token endpoint has no use for and this has:
the proof's ``ath`` is the hash of *this* token, and the proof's key is the one
the token is bound to.

What it leaves out, on purpose: scope and what it means for a given route;
revocation, which needs introspection; and a server nonce. Replay of a proof is
caught by remembering identifiers, in a set the caller keeps.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import jwt as pyjwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from jwt import PyJWK

#: RFC 9068 s2.1 and RFC 9449 s4.2.
ACCESS_TOKEN_TYP = "at+jwt"  # noqa: S105 - a media type
DPOP_TYP = "dpop+jwt"

#: How old a proof may be, and how far a clock may be off. The token service's
#: own defaults.
PROOF_MAX_AGE_SECONDS = 60
CLOCK_SKEW_SECONDS = 60

_PRIVATE_MEMBERS = {"d", "p", "q", "dp", "dq", "qi", "k", "oth"}
_DEFAULT_PORTS = {"http": 80, "https": 443}


class Refused(Exception):
    """The request is not let in. ``reason`` is for the log, not the caller."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def thumbprint(jwk: dict[str, Any]) -> str:
    """RFC 7638: SHA-256 over the required members, in order, with no spaces."""
    members = {"EC": ("crv", "kty", "x", "y"), "RSA": ("e", "kty", "n")}
    required = members.get(str(jwk.get("kty")), ())
    if not required or any(not isinstance(jwk.get(name), str) for name in required):
        raise Refused("proof key is not an EC or RSA public key")
    canonical = json.dumps({name: jwk[name] for name in required}, separators=(",", ":"))
    return _b64(hashlib.sha256(canonical.encode()).digest())


def _algorithm_for(key: Any) -> str:
    return "RS256" if isinstance(key, RSAPublicKey) else "ES256"


def _target(uri: str) -> tuple[str, str, int | None, str] | None:
    # The URL parser drops spaces and control characters without saying so.
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in uri):
        return None
    try:
        split = urlsplit(uri)
        port = split.port
    except ValueError:
        return None
    scheme = split.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not split.hostname:
        return None
    if split.username is not None or split.password is not None:
        return None
    return (
        scheme,
        split.hostname.lower(),
        None if port == _DEFAULT_PORTS[scheme] else port,
        split.path or "/",
    )


def check_request(  # noqa: C901, PLR0912 - a list of checks, in order
    *,
    authorization: str | None,
    dpop: str | None,
    method: str,
    url: str,
    service_keys: dict[str, Any],
    issuer: str,
    audience: str,
    seen_proofs: set[str],
    require_bound: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Let a request in, returning the token's claims, or raise ``Refused``.

    :param service_keys: the token service's JWK Set, as fetched from its
        ``/jwks.json``.
    :param dpop: the one ``DPoP`` header. With more than one in the request,
        refuse it before calling this (RFC 9449 s4.3, check 1): a framework that
        returns the first or the last has already hidden the other.
    :param seen_proofs: proof identifiers already used here. The caller keeps
        it; this adds to it, and never removes. A real server needs one that
        forgets an identifier when its proof is too old to be accepted, that
        all its processes share, and that tests and adds in one step: here two
        threads with the same proof could both find it unused.
    :param require_bound: refuse bearer tokens altogether.
    """
    moment = (now or datetime.now(UTC)).timestamp()
    scheme, _, token = (authorization or "").partition(" ")
    token = token.strip()
    if scheme.lower() not in ("dpop", "bearer") or not token:
        raise Refused("no access token")

    # --- the token: an access token, from this service, for this resource ------
    try:
        header = pyjwt.get_unverified_header(token)
    except Exception as exc:  # noqa: BLE001
        raise Refused("token is not a JWT") from exc
    if str(header.get("typ", "")).lower() != ACCESS_TOKEN_TYP:
        raise Refused("token is not an access token")
    matching = [
        jwk
        for jwk in service_keys.get("keys", [])
        if isinstance(jwk, dict) and jwk.get("kid") == header.get("kid")
    ]
    if len(matching) != 1:
        raise Refused("token is not signed with one of the service's keys")
    service_key = PyJWK.from_dict(matching[0]).key
    try:
        claims = pyjwt.decode(
            token,
            key=service_key,
            algorithms=[_algorithm_for(service_key)],
            audience=audience,
            issuer=issuer,
            # Times are judged below, against the one clock this function was
            # given, so that a caller who passes `now` gets one answer.
            options={
                "verify_exp": False,
                "verify_iat": False,
                "verify_nbf": False,
                "require": ["iss", "sub", "aud", "exp", "iat", "jti"],
            },
        )
    except Exception as exc:  # noqa: BLE001 - wrong audience, wrong issuer, bad signature
        raise Refused(f"token does not verify: {exc}") from exc
    times: list[float] = []
    for value in (claims.get("exp"), claims.get("iat")):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise Refused("token has no usable times")
        times.append(value)
    expires, issued_at = times
    if moment > expires + CLOCK_SKEW_SECONDS:
        raise Refused("token has expired")
    if moment < issued_at - CLOCK_SKEW_SECONDS:
        raise Refused("token is dated in the future")

    # --- the binding --------------------------------------------------------------
    cnf = claims.get("cnf")
    if cnf is None:
        # A bearer token. Acceptable only if this resource takes them, and only
        # if it was not dressed up as something stronger.
        if require_bound:
            raise Refused("this resource accepts only tokens bound to a key")
        if scheme.lower() != "bearer" or dpop is not None:
            raise Refused("a bearer token presented as a DPoP one")
        return claims
    bound_to = cnf.get("jkt") if isinstance(cnf, dict) else None
    if not isinstance(bound_to, str) or not bound_to:
        raise Refused("token carries a binding this server cannot read")
    # RFC 9449 s7.1: a bound token goes with the DPoP scheme. Accepting it as
    # Bearer is the downgrade the binding exists to prevent.
    if scheme.lower() != "dpop":
        raise Refused("a token bound to a key was presented as a bearer token")
    if not dpop:
        raise Refused("a token bound to a key was presented without a proof")

    # --- the proof: RFC 9449 s4.3 ---------------------------------------------------
    try:
        proof_header = pyjwt.get_unverified_header(dpop)
    except Exception as exc:  # noqa: BLE001
        raise Refused("proof is not a JWT") from exc
    if str(proof_header.get("typ", "")).lower() != DPOP_TYP:
        raise Refused("proof is not a DPoP proof")
    jwk = proof_header.get("jwk")
    if not isinstance(jwk, dict) or _PRIVATE_MEMBERS & set(jwk):
        raise Refused("proof carries no public key, or a private one")
    try:
        proof_key = PyJWK.from_dict(jwk).key
        proof = pyjwt.decode(
            dpop,
            key=proof_key,
            # Decided by the key in the proof, which the token then has to match.
            algorithms=[_algorithm_for(proof_key)],
            # The age of a proof is checked below, with a tolerance. Left to the
            # library, a client whose clock ran a few seconds ahead was refused.
            options={
                "verify_aud": False,
                "verify_iat": False,
                # A proof has no expiry of its own; one that carries `exp` or
                # `nbf` anyway is judged by its `iat`, as the token service does.
                "verify_exp": False,
                "verify_nbf": False,
                "require": ["jti", "htm", "htu", "iat"],
            },
        )
    except Exception as exc:  # noqa: BLE001
        raise Refused(f"proof does not verify: {exc}") from exc

    if proof.get("htm") != method:
        raise Refused("proof was made for another method")
    # `wanted` has to be a real address before anything is compared with it:
    # given a bare path, both sides parsed to nothing, and nothing equals nothing.
    wanted = _target(url)
    if wanted is None:
        raise Refused("this server was not told its own address as an absolute URL")
    if not isinstance(proof.get("htu"), str) or _target(proof["htu"]) != wanted:
        raise Refused("proof was made for another address")
    issued = proof.get("iat")
    if isinstance(issued, bool) or not isinstance(issued, (int, float)):
        raise Refused("proof has no usable iat")
    if not (
        moment - PROOF_MAX_AGE_SECONDS - CLOCK_SKEW_SECONDS <= issued <= moment + CLOCK_SKEW_SECONDS
    ):
        raise Refused("proof is too old, or from the future")
    # Check 12, first half: the proof was made for *this* token.
    if proof.get("ath") != _b64(hashlib.sha256(token.encode("ascii")).digest()):
        raise Refused("proof was made for another token")
    # Check 12, second half: by the key the token is bound to.
    if thumbprint(jwk) != bound_to:
        raise Refused("proof was made with a key the token is not bound to")

    identifier = proof.get("jti")
    if not isinstance(identifier, str) or not identifier or len(identifier) > 128:
        raise Refused("proof has no usable jti")
    replay_key = f"{bound_to}.{identifier}"
    if replay_key in seen_proofs:
        raise Refused("proof has been used before")
    seen_proofs.add(replay_key)
    return claims
