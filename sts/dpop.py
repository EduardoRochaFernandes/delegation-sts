"""DPoP proofs at the token endpoint (RFC 9449).

Until this existed every token here was a bearer token: whoever held one could
use it. A DPoP proof is a small JWT the client signs for one request with a key
of its own choosing, and it carries the public half. The server checks the
proof and writes the key's thumbprint into the token it issues (``cnf.jkt``). A
resource server then asks for a fresh proof with every use, so a copy of the
token is worth nothing without the private key that never left the client.

What this module does is RFC 9449 s4.3, the twelve checks a receiving server
MUST make, for the one place this server receives a proof: ``POST /token``. The
last of the twelve is about a proof presented *with* an access token, which is
a resource server's business; ``demo/resource_server.py`` shows that half.

Three decisions that are this server's and not the RFC's
--------------------------------------------------------
**The URI a proof must name is the configured token endpoint, not the request's
own URL.** Behind a proxy the two differ, and the one the client was told about
is the one in the metadata document.

**Replay is prevented by remembering ``jti``, not by a server nonce.** The RFC
allows either (s11.1). A nonce costs every client a failed first request and
the server a second secret to rotate; remembering identifiers for as long as a
proof is accepted costs a cache this server already has. A proof is unique for
the whole server, and the memory of it is counted against the *authenticated
client's* allowance, the same one its own assertions use: a proof's key is
whatever the client just generated, and a quota per key would be a quota per
nothing.

**A proof is spent when it is accepted, even if the request then fails.** A
client makes a new proof for every request anyway (the RFC requires a unique
``jti``), so there is nothing to give back, unlike a delegator's assertion,
which belongs to somebody else.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from joserfc import jwt
from joserfc.jws import extract_compact

from .config import SUPPORTED_SIGNING_ALGS, Settings
from .errors import OAuthError, TemporarilyUnavailable
from .jose import InboundJWS, UnusableKey, media_type, needs_an_extension, read_public_key
from .replay import MAX_JTI_LENGTH, JtiCache, ReplayCacheFull

#: RFC 9449 s4.2: the ``typ`` of a DPoP proof.
DPOP_TYP = "dpop+jwt"

#: Where proofs are remembered. Not a client id: the registry refuses the prefix.
DPOP_NAMESPACE = "dpop:"

#: The token type of a sender-constrained access token (RFC 9449 s5).
DPOP_TOKEN_TYPE = "DPoP"  # noqa: S105 - a token type name, not a secret

_DEFAULT_PORTS = {"http": 80, "https": 443}


class _ProofJWS(InboundJWS):
    """The limits for a JWT from outside, with a smaller body: four short claims."""

    max_payload_length = 2048


_PROOFS = _ProofJWS(algorithms=list(SUPPORTED_SIGNING_ALGS), strict_check_header=False)


class InvalidDPoPProof(OAuthError):
    """RFC 9449 s5: an unacceptable proof is answered ``invalid_dpop_proof``.

    One description for every cause. Which check failed is in the audit log.
    The same error is used when a proof was required and none was sent: the RFC
    says such a request MUST be rejected (s5.2) and names no other error.
    """

    def __init__(self, reason_code: str) -> None:
        super().__init__(
            "invalid_dpop_proof",
            "a valid DPoP proof is required for this request",
            status_code=400,
            reason_code=reason_code,
        )


@dataclass(frozen=True)
class DPoPProof:
    """A proof that passed every check, and has not yet been marked as used."""

    #: RFC 7638 SHA-256 thumbprint of the proof's key: what goes in ``cnf.jkt``.
    jkt: str
    jti: str
    issued_at: datetime


def _refuse(reason_code: str, cause: BaseException | None = None) -> InvalidDPoPProof:
    error = InvalidDPoPProof(reason_code)
    if cause is not None:
        error.__cause__ = cause
    return error


def _same_target(claimed: str, endpoint: str) -> bool:
    """Whether ``htu`` names this endpoint (RFC 9449 s4.3, check 9).

    Query and fragment are ignored, as the RFC says. Scheme and host are
    compared without regard to case and a default port is the same as none.
    That is part of the normalisation RFC 3986 s6.2.2 and s6.2.3 describe and
    the RFC says a server SHOULD apply, not all of it: the path is compared as
    written, so ``/%74oken`` and ``/./token`` do not name ``/token`` here. This
    server's paths are fixed, and a client that sends the address it was given
    in the metadata is never affected.

    A URI with a user or password in it names something else, and so does a
    string with a space or a control character anywhere in it: the URL parser
    drops those quietly, and what is compared has to be what was signed.
    """
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in claimed):
        return False

    def parts(uri: str) -> tuple[str, str, int | None, str] | None:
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
        if port == _DEFAULT_PORTS[scheme]:
            port = None
        return scheme, split.hostname.lower(), port, split.path or "/"

    wanted = parts(endpoint)
    return wanted is not None and parts(claimed) == wanted


def verify_dpop_proof(
    *,
    header_values: list[str],
    method: str,
    endpoint: str,
    settings: Settings,
    now: datetime,
) -> DPoPProof | None:
    """Check the ``DPoP`` header of a request, or raise ``InvalidDPoPProof``.

    Returns ``None`` when the request carries no proof at all, which is a
    different thing from carrying a bad one: whether a proof was *required* is
    the caller's question.

    Does not mark the proof as used. ``consume_dpop_proof`` does that.
    """
    if not header_values:
        return None
    # s4.3 check 1: "not more than one DPoP HTTP request header field". A proxy
    # that folds two fields into one, separated by a comma, produces something
    # that is not one JWT, and that is check 2.
    if len(header_values) > 1:
        raise _refuse("dpop_header_repeated")
    proof = header_values[0].strip()
    if not proof:
        raise _refuse("dpop_malformed")

    try:
        parsed = extract_compact(proof.encode("ascii"), registry=_PROOFS)
        header = parsed.headers()
        claims = json.loads(parsed.payload)
    except Exception as exc:  # noqa: BLE001
        raise _refuse("dpop_malformed", exc) from exc
    if not isinstance(claims, dict) or not isinstance(header, dict):
        raise _refuse("dpop_malformed")

    if media_type(header.get("typ")) != DPOP_TYP:
        # Stops a client assertion, an access token or a hop assertion being
        # presented as a proof, and the other way round.
        raise _refuse("dpop_typ_unexpected")

    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in SUPPORTED_SIGNING_ALGS:
        # Covers `none` and every symmetric algorithm, which s4.2 forbids.
        raise _refuse("dpop_alg_unsupported")

    if needs_an_extension(header):
        raise _refuse("dpop_crit_unsupported")

    # s4.3 check 7 is in here with the rest: no private key in the header.
    try:
        key = read_public_key(header.get("jwk"), alg=alg)
    except UnusableKey as exc:
        raise _refuse(f"dpop_jwk_{exc.code}", exc) from exc

    try:
        verified = jwt.decode(proof, key, algorithms=[alg], registry=_PROOFS).claims
    except Exception as exc:  # noqa: BLE001
        raise _refuse("dpop_signature_invalid", exc) from exc

    # s4.3 check 3: every required claim is there, and is what it says it is.
    jti = verified.get("jti")
    if not isinstance(jti, str) or not jti or len(jti) > MAX_JTI_LENGTH:
        raise _refuse("dpop_jti_invalid")
    try:
        # JSON can carry half of a surrogate pair, which is a string that
        # cannot be written down. It is remembered as bytes, so it has to be.
        jti.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _refuse("dpop_jti_invalid", exc) from exc

    # Check 8. HTTP methods are case-sensitive (RFC 9110 s9.1).
    if verified.get("htm") != method:
        raise _refuse("dpop_htm_mismatch")

    htu = verified.get("htu")
    if not isinstance(htu, str) or not _same_target(htu, endpoint):
        raise _refuse("dpop_htu_mismatch")

    raw_iat = verified.get("iat")
    if isinstance(raw_iat, bool) or not isinstance(raw_iat, (int, float)):
        raise _refuse("dpop_iat_invalid")
    try:
        issued_at = datetime.fromtimestamp(float(raw_iat), tz=UTC)
    except (ValueError, OSError, OverflowError) as exc:
        raise _refuse("dpop_iat_invalid", exc) from exc
    # Check 11, and s11.1: accepted "only ... for a limited time after their
    # creation", with a tolerance for a client whose clock runs a little ahead.
    skew = timedelta(seconds=settings.clock_skew_seconds)
    if issued_at > now + skew:
        raise _refuse("dpop_issued_in_future")
    # `<=`, so that the instant at which a proof stops being accepted is the
    # instant at which it stops being remembered, and not one tick later.
    if issued_at <= now - timedelta(seconds=settings.dpop_proof_max_age_seconds) - skew:
        raise _refuse("dpop_too_old")

    return DPoPProof(jkt=key.thumbprint(), jti=jti, issued_at=issued_at)


def consume_dpop_proof(
    proof: DPoPProof,
    *,
    client_id: str,
    jti_cache: JtiCache,
    settings: Settings,
    now: datetime,
) -> None:
    """Mark an accepted proof as used, or refuse a second use (RFC 9449 s11.1).

    Remembered until the last moment the proof would still have been accepted.
    Stored as a hash of the key and the identifier together, so that the cache
    holds a fixed-size value however long the ``jti`` and so that two clients'
    keys cannot collide on one identifier.
    """
    # The last moment at which `verify_dpop_proof` would still accept it.
    retain_until = (
        proof.issued_at
        + timedelta(seconds=settings.dpop_proof_max_age_seconds)
        + timedelta(seconds=settings.clock_skew_seconds)
    )
    seen = hashlib.sha256(f"{proof.jkt}.{proof.jti}".encode()).hexdigest()
    try:
        first_use = jti_cache.claim(
            # One namespace for the whole server, so that a proof one client has
            # spent is spent for every client. No client id can be "dpop:": the
            # registry refuses the prefix.
            DPOP_NAMESPACE,
            seen,
            retain_until,
            now=now,
            # Counted against the client that authenticated, in the same count
            # as its own assertions: one allowance per client, however it is
            # spent, and nobody else's to exhaust.
            charge_to=client_id,
        )
    except ReplayCacheFull as exc:
        raise TemporarilyUnavailable("dpop_replay_cache_full") from exc
    if not first_use:
        raise _refuse("dpop_replayed")
