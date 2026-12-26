"""What this server makes of a JWT that somebody else signed.

Three kinds arrive: a client assertion, a delegation assertion and a DPoP proof.
The rules below are about JOSE itself and not about any one of them, so they are
written once. Two of them used to differ between the three, and between this
server and the offline verifier, which is how a hop could be issued that no
auditor could verify.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from typing import Any

from joserfc.jwk import ECKey, RSAKey
from joserfc.jws import JWSRegistry

from .config import SUPPORTED_SIGNING_ALGS
from .keystore import PRIVATE_JWK_MEMBERS

#: Smallest RSA modulus accepted from anyone, in bits.
MIN_RSA_BITS = 2048

#: Largest one. A signature made with a longer key is over the JOSE library's
#: size limit, so such a key would load and then never verify anything; and the
#: cost of a verification grows with the key somebody else chose.
MAX_RSA_BITS = 4096

#: Length of a P-256 coordinate (RFC 7518 s6.2.1.2).
P256_COORDINATE_BYTES = 32

_KEY_TYPE_FOR_ALG = {"ES256": "EC", "RS256": "RSA"}


class InboundJWS(JWSRegistry):
    """The JOSE library's limits and header rules, for a JWT from outside.

    Its default allows 512 bytes of header, which is right for a JWT that names
    its key and wrong for one that carries it, or that carries a certificate
    chain this server does not read.
    """

    max_header_length = 4096


#: ``strict_check_header=False``: RFC 7515 s4 says a header parameter that is
#: not understood MUST be ignored, unless ``crit`` lists it. The library's
#: default refuses the whole JWT instead. ``crit`` is ``needs_an_extension``'s.
INBOUND = InboundJWS(algorithms=list(SUPPORTED_SIGNING_ALGS), strict_check_header=False)


def media_type(typ: Any) -> str | None:
    """A ``typ`` header in one spelling, or ``None`` when it is not a string.

    RFC 7515 s4.1.9: media type names are compared without regard to case, and
    a value with no ``/`` in it is short for the same value after
    ``application/``.
    """
    if not isinstance(typ, str):
        return None
    lowered = typ.lower()
    prefix, _, rest = lowered.partition("/")
    return rest if prefix == "application" and rest and "/" not in rest else lowered


def needs_an_extension(header: Mapping[str, Any]) -> bool:
    """Whether a JWT asks to be processed in a way this server does not support.

    RFC 7515 s4.1.11: ``crit`` lists extensions the recipient must understand or
    refuse the JWT. This server understands none, so any list with an extension
    in it is refused; and an empty list, or one that names a standard header, is
    one the RFC says a producer must not write. So the rule is simply that
    ``crit`` is not accepted. ``b64: false`` (RFC 7797) changes what was signed
    and is only valid with ``crit``.
    """
    return "crit" in header or header.get("b64", True) is not True


class UnusableKey(ValueError):
    """A public key this server will not verify with. ``code`` is stable."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _number(jwk: Mapping[str, Any], member: str) -> bytes:
    """One of a key's numbers, in the only encoding it may have.

    RFC 7518 s6.2.1.2 and s6.3.1.1: base64url, without padding, of the
    big-endian bytes. The thumbprint of a key is a hash of these strings as
    written (RFC 7638), so a second spelling of one number is a second identity
    for one key.
    """
    value = jwk.get(member)
    if not isinstance(value, str) or not value:
        raise UnusableKey("unreadable", f"its {member!r} is missing or is not a string")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError) as exc:
        raise UnusableKey("unreadable", f"its {member!r} is not base64url") from exc
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != value:
        raise UnusableKey("not_canonical", f"its {member!r} is not base64url without padding")
    return raw


def read_public_key(jwk: Any, *, alg: str | None = None) -> ECKey | RSAKey:
    """The key in a JWK, or :class:`UnusableKey`.

    For a client's registered key and for the key in a DPoP proof alike. Every
    decision is made here, on the JSON, before the JOSE library is handed it:
    the library accepts a coordinate or a modulus with zeros in front, and by
    the length of its text a 1024-bit modulus with 128 of them measures 2048.
    The offline verifier's library refuses the same coordinate, so a client
    registered with one could sign hops that no auditor could check.

    :param alg: the algorithm the key has to be for, when that is already known.
    """
    if not isinstance(jwk, Mapping):
        raise UnusableKey("missing", "it is not a JSON object")
    if PRIVATE_JWK_MEMBERS & set(jwk):
        raise UnusableKey("private", "it contains private key material")
    kty = jwk.get("kty")
    if alg is not None and kty != _KEY_TYPE_FOR_ALG.get(alg):
        raise UnusableKey("alg_mismatch", f"it is a {kty!r} key, which {alg} does not use")
    if kty == "EC":
        if jwk.get("crv") != "P-256":
            raise UnusableKey(
                "curve", f"it uses curve {jwk.get('crv')!r}; only P-256 (ES256) is supported"
            )
        for member in ("x", "y"):
            if len(_number(jwk, member)) != P256_COORDINATE_BYTES:
                raise UnusableKey(
                    "not_canonical",
                    f"its {member!r} is not exactly {P256_COORDINATE_BYTES} bytes "
                    "(RFC 7518 s6.2.1.2)",
                )
    elif kty == "RSA":
        modulus, exponent = _number(jwk, "n"), _number(jwk, "e")
        for member, raw in (("n", modulus), ("e", exponent)):
            if raw[0] == 0:
                raise UnusableKey(
                    "not_canonical", f"its {member!r} begins with a zero byte (RFC 7518 s6.3.1)"
                )
        # The size of the number, not of its encoding.
        bits = int.from_bytes(modulus, "big").bit_length()
        if bits < MIN_RSA_BITS:
            raise UnusableKey(
                "too_small", f"it is {bits} bits; at least {MIN_RSA_BITS} are required"
            )
        if bits > MAX_RSA_BITS:
            raise UnusableKey(
                "too_large", f"it is {bits} bits; at most {MAX_RSA_BITS} are accepted"
            )
    else:
        raise UnusableKey("type", f"it has type {kty!r}; only EC P-256 and RSA keys are supported")
    try:
        key: ECKey | RSAKey = (
            ECKey.import_key(dict(jwk)) if kty == "EC" else RSAKey.import_key(dict(jwk))
        )
    except Exception as exc:  # noqa: BLE001 - any failure to read the key
        # The library's own message is often empty.
        raise UnusableKey("unreadable", f"it cannot be read ({type(exc).__name__})") from exc
    if key.is_private:
        raise UnusableKey("private", "it contains private key material")
    return key
