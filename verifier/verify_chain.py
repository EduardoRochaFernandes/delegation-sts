"""Offline verifier for a delegation chain.

    python -m verifier.verify_chain bundle.json --registry clients.json --issuer URL
    python -m verifier.verify_chain bundle.json --keys trusted_keys.json --issuer URL
    python -m verifier.verify_chain bundle.json --registry clients.json --issuer URL \
           --token newest-token.jwt --server-keys server-jwks.json

``--issuer`` is required as well: a bundle names its own issuer, so one taken
from a different deployment is perfectly consistent with itself. You say which
deployment you are auditing; the bundle does not get to.

Answers one question: **can every hop in this chain be shown to have been
authorised, by someone who does not trust the token service?**

The trust anchor is yours, not the bundle's
-------------------------------------------
An earlier version of this file read the public keys out of the bundle it was
checking. That made it circular: anyone could invent a client, sign hops with
their own key, compute the hashes and get a PASS with no token service involved
at all. Review 0005 demonstrated exactly that, certifying `admin delete` for a
client that never existed.

So a trust anchor is **required**: either ``--registry``, the deployment's client
registry file, or ``--keys``, a JSON object mapping client id to a JWK Set. Both
are obtained however the auditor obtains such things — from the registry under
change control, from each client directly, from a key transparency log. The
bundle's own ``client_keys`` are never used to verify anything; they are compared
against the trusted set and any difference is reported, which is itself a useful
signal.

What a PASS does not establish
------------------------------
A delegator signs four things: who it delegates to, over which subject, with
which scope ceiling, and after which earlier hops. A PASS proves those, hop by
hop: **the delegators authorised a chain of this shape.**

On its own it does not prove that the server issued these tokens. The records
in a bundle are the server's own account, checked only for consistency, and
someone who can write a bundle can change them undetected, or type one by hand
around a single genuine assertion: that any of these tokens existed, and their
identifiers; each token's audience and its issue and expiry times; whether it
was revoked; the scope of the first token, which no delegation produced; and
each later token's exact scope, anywhere inside what was delegated. The output
says so every time.

Tying it to the token service
-----------------------------
An access token is the one thing in a chain the service signs itself, and a
delegated token carries ``chain_hash``, which commits to every assertion in
order. Given the newest token (``--token``) and the service's public keys
(``--server-keys``), the verifier checks that the token is an access token
signed by the service for this issuer, and that its ``sub``, ``client_id``,
``aud``, ``scope``, ``act``, ``chain_hash``, ``iat`` and ``exp`` are the
record's (scope as a set of words, times to the whole second). Then the PASS
also says: **the service signed a token for this exact chain.** Tokens for
earlier records can be given as well, and fix those records; given only those,
the output says the newest record was not matched, and ``--require-bound`` makes
that a failure.

The token comes from whoever held it, the client or the resource server, and
the keys from the service's ``/jwks.json`` as *you* fetched it. A key set handed
over with the bundle is worth what the bundle's own client keys are worth, and
one that contains a client's key is refused: that client could sign as the
service. What stays the server's word even then: revocation, and the
identifier, audience, times and exact scope of any record no token was supplied
for. And the verifier cannot tell *when* a token was signed; the statement is as
good as the custody of the service's key.

Keys with a validity period
---------------------------
A key in the trusted set may carry ``nbf`` and ``exp`` (seconds since the
epoch; the JWK members OpenID Federation 1.0 s8.7.2 registered for a key
history). A hop then verifies only if its token was issued inside the period of
the key that signed it. This is how a client's old and new keys sit in one file
after a rotation, without the old one signing for ever. If both carry the same
``kid``, the one valid at that moment is used.

What a delegator may add
------------------------
Two optional members of ``dlg`` are checked when present. ``token_jti`` names
the one token being delegated, and the hop must have been made from the record
with that identifier. ``resource`` names every resource the authority may reach
from that hop on, and the audience of that record and of every later one must
be among them; a later delegator may narrow the list. Both compare a
signed statement with a record, which is the server's word unless that record's
token is supplied too; then both sides of the comparison are signed.

Tokens bound to a key
---------------------
A record may say its token is bound to a DPoP key (``cnf_jkt``, RFC 9449). The
verifier holds a bundle to the server's rule that a bound token is never
exchanged for a bearer one, and, when the token itself is supplied, to the
``cnf.jkt`` the service signed. Whether a resource server asked for a proof
when the token was *used* is not something a bundle can show.

Cycles
------
The server refuses a chain in which a client acts twice, or in which the
subject of an already delegated token acts on it. Every signature in such a
chain can be genuine, so the verifier refuses it by the same rule. With the
registry as trust anchor it also applies each client's ``max_delegation_depth``.

When the trust anchor is the registry file, four of its other facts are used
too: a client the registry marks inactive is not trusted as a signer (pass
``--include-inactive`` to audit a chain from before it was disabled), no record
may give a client a scope the registry does not allow it, no client may stand
deeper in a chain than the registry lets it, and no hop may involve a client
whose registration (``valid_until``) had ended when the hop's token was issued.

Time, for an audit that happens later
-------------------------------------
Delegation assertions live at most five minutes. An audit happens afterwards, so
verifying ``exp`` against the wall clock made every genuine chain fail minutes
after it was created while forged ones passed — backwards. Signature
verification therefore does **not** check expiry. Instead:

* ``iat`` must precede ``exp`` and the lifetime must be within the permitted
  bound, which is a property of the assertion itself and does not decay; and
* each assertion must have been valid **at the moment its token was issued**,
  as recorded in the bundle, with the clock tolerance the server itself allows
  (``--skew``, 60 seconds by default). Without the tolerance, evidence the server
  rightly accepted from a delegator whose clock ran slightly ahead failed here.

That issue time is the server's word, so on its own this is a consistency
check. ``--as-of`` anchors it to something the auditor knows independently: a
moment at which the newest token was seen in use, from a resource server's log
for instance. Then no assertion in the chain may be dated after that moment, and
the moment must fall inside the newest token's recorded life.

Independence
------------
Signatures are verified with PyJWT, not the JOSE library the server signs with,
and the hash construction is reimplemented in ``_link_hash`` rather than
imported, so a shared bug cannot cancel itself out. A test checks the two
implementations against each other. Nothing here imports ``sts``.

Exit status: 0 when the chain verifies, 1 when it does not, 2 on a usage error.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import json
import math
import re
import sys
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt as pyjwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from jwt import PyJWK

DELEGATION_TYP = "dlg+jwt"
#: RFC 9068 s2.1: what the token service puts in the header of an access token.
ACCESS_TOKEN_TYP = "at+jwt"  # noqa: S105 - a media type, not a secret
_HASH_SEPARATOR = "|"

#: Must match the server's ``MAX_DELEGATION_LIFETIME``. Duplicated deliberately.
MAX_ASSERTION_LIFETIME_SECONDS = 300

#: Must match the server's ``MAX_CHAIN_DEPTH``.
MAX_CHAIN_DEPTH = 10

#: Tolerance on time comparisons; the server's own default.
DEFAULT_CLOCK_SKEW_SECONDS = 60

#: Largest timestamp treated as a real instant (the year 9999). Beyond it the
#: standard library cannot represent the time and comparisons stop meaning much.
MAX_TIMESTAMP = 253_402_300_799

#: An RFC 7638 SHA-256 thumbprint: 32 bytes, base64url, no padding.
_THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}")

#: Prefix of the failure recorded when a check raised instead of deciding.
INTERNAL_ERROR = "verifier error (treated as a failure)"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _assertion_digest(assertion_jwt: str) -> str:
    return _b64(hashlib.sha256(assertion_jwt.encode("utf-8")).digest())


def _link_hash(previous_chain_hash: str | None, assertion_jwt: str) -> str:
    """Reimplemented on purpose — see the module docstring."""
    previous = previous_chain_hash or ""
    material = f"{previous}{_HASH_SEPARATOR}{_assertion_digest(assertion_jwt)}"
    return _b64(hashlib.sha256(material.encode("utf-8")).digest())


@dataclass
class Result:
    ok: bool = True
    hops: list[dict[str, Any]] = field(default_factory=list)
    #: Identifiers of the records matched by an access token the service signed.
    server_signed: list[str] = field(default_factory=list)
    #: True when the newest record is one of them: the service signed a token
    #: naming this exact chain.
    bound: bool = False
    failures: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def fail(self, message: str) -> None:
        self.ok = False
        self.failures.append(message)


class _Stop(Exception):
    """Raised internally to abandon verification after a fatal finding."""


class _HopFail(Exception):
    """One hop failed. Carries the auditor-facing message and a short label.

    An exception rather than a closure: a function defined inside the hop loop
    would capture the loop variables by reference, which is a bug waiting for the
    first refactor (ruff B023).
    """

    def __init__(self, message: str, error: str) -> None:
        super().__init__(message)
        self.message = message
        self.error = error


def _signs(jwk: dict[str, Any]) -> bool:
    """Whether a JWK is offered as a signature key (RFC 7517 s4.2 and s4.3)."""
    if jwk.get("use", "sig") != "sig":
        return False
    operations = jwk.get("key_ops")
    return operations is None or (isinstance(operations, list) and "verify" in operations)


def _key_in_set(
    jwk_set: Any, kid: Any, *, moment: float | None = None, skew: int = 0
) -> tuple[Any, dict[str, Any]] | None:
    """The one signature key in a JWK Set with this ``kid``, and its JWK.

    ``None`` when there is no such key, when it cannot be read, or when it is
    not clear which key is meant. A client that kept its ``kid`` across a
    rotation has two entries under one name; given ``moment``, the one whose
    validity period contains it is taken. Two that are both valid then, or two
    with no dates, are no key: choosing would be choosing the signer's validity
    period for them.
    """
    keys = jwk_set.get("keys") if isinstance(jwk_set, dict) else None
    if not isinstance(keys, list) or not isinstance(kid, str) or not kid:
        return None
    matches = [
        jwk for jwk in keys if isinstance(jwk, dict) and jwk.get("kid") == kid and _signs(jwk)
    ]
    if len(matches) > 1 and moment is not None:
        matches = [jwk for jwk in matches if _outside_key_validity(jwk, moment, skew) is None]
    if len(matches) != 1:
        return None
    try:
        return PyJWK.from_dict(matches[0]).key, matches[0]
    except Exception:  # noqa: BLE001 - a malformed trusted set is a usage error
        return None


def _trusted_key(
    trusted_keys: dict[str, Any], client_id: Any, kid: Any, *, moment: float, skew: int
):
    entry = trusted_keys.get(client_id) if isinstance(client_id, str) else None
    return _key_in_set(entry, kid, moment=moment, skew=skew) if entry else None


def _public_keys(*sources: Any) -> list[tuple[str, Any]]:
    """Every readable public key in ``{client_id: {"keys": [...]}}`` documents."""
    found: list[tuple[str, Any]] = []
    for source in sources:
        for client_id, entry in (source if isinstance(source, dict) else {}).items():
            keys = entry.get("keys") if isinstance(entry, dict) else None
            for jwk in keys if isinstance(keys, list) else []:
                with contextlib.suppress(Exception):
                    found.append((str(client_id), PyJWK.from_dict(jwk).key))
    return found


def _same_public_key(one: Any, other: Any) -> bool:
    try:
        return one.public_numbers() == other.public_numbers()
    except Exception:  # noqa: BLE001 - not two public keys of a kind, so not the same
        return False


def _outside_key_validity(jwk: dict[str, Any], moment: float, skew: int) -> str | None:
    """Why this key was not valid at ``moment``, or ``None`` if it was.

    ``nbf`` and ``exp`` on a JWK are the members OpenID Federation 1.0 s8.7.2
    registered for a key history. They are optional: a key without them is valid
    at any time, which is all this verifier knew before. A value that is present
    and unreadable fails, because a limit that is silently ignored is worse than
    none.
    """
    not_before, not_after = jwk.get("nbf"), jwk.get("exp")
    for name in ("nbf", "exp"):
        # Present is present: `"exp": null` is somebody's limit that did not
        # survive being written down, not the absence of one.
        if name in jwk and not _is_time(jwk[name]):
            return f"its {name} in the trusted set is not a time in seconds since the epoch"
    if not_before is not None and not_after is not None and not_after < not_before:
        return "its validity period in the trusted set ends before it begins"
    if not_after is not None and moment > not_after + skew:
        return f"the trusted set says it stopped being valid at {int(not_after)}"
    if not_before is not None and moment < not_before - skew:
        return f"the trusted set says it was not valid before {int(not_before)}"
    return None


def _whole_seconds(moment: datetime) -> int:
    """Seconds since the epoch, rounded down, without going through a float."""
    return (moment - datetime(1970, 1, 1, tzinfo=UTC)) // timedelta(seconds=1)


def _is_identifier(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_time(value: Any) -> bool:
    """A JSON number that is a real instant: not a bool, not NaN, not infinite."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    # Only a float can be NaN or infinite; asking that of a very large integer
    # converts it to a float first, which raises.
    if isinstance(value, float) and not math.isfinite(value):
        return False
    return abs(value) < MAX_TIMESTAMP


def _algorithm_for(key: Any) -> str:
    return "RS256" if isinstance(key, RSAPublicKey) else "ES256"


def _scope_of(record: dict[str, Any]) -> set[str] | None:
    """A record's scope as a set, or ``None`` if it is not a list of strings."""
    scope = record.get("scope")
    if scope is None:
        return set()
    if not isinstance(scope, list) or not all(isinstance(item, str) for item in scope):
        return None
    return set(scope)


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def verify_bundle(
    bundle: Any,
    *,
    trusted_keys: Any,
    expected_issuer: str,
    as_of: datetime | None = None,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
    scope_limits: dict[str, set[str]] | None = None,
    tokens: Any = None,
    server_keys: Any = None,
    require_bound: bool = False,
    depth_limits: dict[str, int] | None = None,
    client_ends: dict[str, datetime] | None = None,
) -> Result:
    """Verify every hop in a bundle, oldest first. Always returns a verdict.

    :param trusted_keys: client id -> JWK Set, supplied by the auditor. Required:
        a chain cannot be verified without knowing whose keys to trust.
    :param expected_issuer: the deployment being audited. Required: a bundle
        names its own issuer, and one from another deployment is consistent
        with itself, so without this it would verify.
    :param as_of: a moment at which the auditor independently knows the newest
        token was in use.
    :param clock_skew_seconds: tolerance on every time comparison. It should be
        the tolerance the server applied when it accepted the assertions.
    :param scope_limits: client id -> the scopes that client may ever hold, from
        the registry. A record claiming more for a client is refused.
    :param tokens: access tokens from this chain, as compact JWTs, obtained from
        whoever held them. Each must be signed by the token service and must
        agree with its record in every claim. Given together with ``server_keys``.
    :param server_keys: the token service's JWK Set, as the auditor obtained it
        from the service's ``/jwks.json`` -- not from whoever supplied the bundle.
    :param require_bound: fail unless the newest record is matched by a token
        the service signed. For a caller that reads only the verdict.
    :param depth_limits: client id -> the deepest position in a chain at which
        the registry lets that client receive authority.
    :param client_ends: client id -> the moment the registry says that client's
        registration ends. A hop that involves it at or after that moment fails.
    """
    result = Result()
    try:
        _verify(
            bundle,
            trusted_keys,
            expected_issuer,
            as_of,
            result,
            skew=max(0, int(clock_skew_seconds)),
            scope_limits=scope_limits or {},
            tokens=tokens,
            server_keys=server_keys,
            require_bound=require_bound,
            depth_limits=depth_limits or {},
            client_ends=client_ends or {},
        )
    except _Stop:
        pass
    except Exception as exc:  # noqa: BLE001
        # An auditor's tool is run on files written by other people, some of
        # them hostile, and "it crashed" must never be mistaken for "it passed".
        # The property tests fail on this message, so it is a net under the
        # checks above, not a substitute for them.
        result.fail(f"{INTERNAL_ERROR}: {type(exc).__name__}: {exc}")
    if not result.ok:
        # Whatever a token matched, a chain that did not verify is tied to nothing.
        result.bound = False
    return result


def _verify(  # noqa: C901, PLR0912, PLR0915 - a verifier is a list of checks
    bundle: Any,
    trusted_keys: Any,
    expected_issuer: str,
    as_of: datetime | None,
    result: Result,
    *,
    skew: int,
    scope_limits: dict[str, set[str]],
    tokens: Any = None,
    server_keys: Any = None,
    require_bound: bool = False,
    depth_limits: dict[str, int],
    client_ends: dict[str, datetime],
) -> None:
    version = bundle.get("version") if isinstance(bundle, dict) else None
    # `True == 1` and `1.0 == 1` in Python; a version is the integer 1.
    if type(version) is not int or version != 1:
        result.fail(f"unsupported bundle version {version!r}")
        raise _Stop
    if not isinstance(trusted_keys, dict) or not trusted_keys:
        result.fail("no trusted keys supplied; a chain cannot be verified without a trust anchor")
        raise _Stop
    if not isinstance(expected_issuer, str) or not expected_issuer:
        result.fail("no expected issuer supplied; say which deployment is being audited")
        raise _Stop

    # Asked to check tokens, it checks tokens or fails. Dropping the request
    # because half of it was missing would print the weaker PASS to someone who
    # believes they asked for the stronger one.
    checking_tokens = tokens is not None or server_keys is not None
    if require_bound and not checking_tokens:
        result.fail(
            "asked to require a token the service signed, but no token and no service keys "
            "were supplied"
        )
        raise _Stop
    if checking_tokens:
        if not isinstance(tokens, list) or not tokens:
            result.fail("the service's keys were supplied, but no access token to check with them")
            raise _Stop
        if not isinstance(server_keys, dict) or not server_keys.get("keys"):
            result.fail(
                "an access token was supplied, but not the token service's keys; without "
                "them its signature cannot be checked"
            )
            raise _Stop

    issuer = bundle.get("issuer")
    if issuer != expected_issuer:
        result.fail(f"bundle issuer {issuer!r} is not the expected {expected_issuer!r}")
        raise _Stop

    # The bundle's own keys are never trusted, but a mismatch is worth saying.
    bundle_keys = bundle.get("client_keys")
    for client_id, entry in (bundle_keys if isinstance(bundle_keys, dict) else {}).items():
        trusted = trusted_keys.get(client_id)
        if trusted is None:
            result.warnings.append(
                f"bundle carries keys for {client_id!r} that the trusted set does not"
            )
        elif json.dumps(entry, sort_keys=True) != json.dumps(trusted, sort_keys=True):
            result.warnings.append(
                f"bundle's keys for {client_id!r} differ from the trusted set (ignored)"
            )

    recorded = bundle.get("hops")
    if not isinstance(recorded, list) or not recorded:
        result.fail("bundle contains no hops")
        raise _Stop
    if not all(isinstance(hop, dict) for hop in recorded):
        result.fail("bundle hops are not objects")
        raise _Stop
    hops = list(reversed(recorded))  # oldest first
    for hop in hops:
        if _scope_of(hop) is None:
            result.fail(f"record {hop.get('jti')!r} has a scope that is not a list of strings")
            raise _Stop
        # `None == None` is how a record with no delegatee once matched an
        # assertion that named nobody. Every identifier has to be a real one.
        for name in ("jti", "client_id", "subject"):
            if not _is_identifier(hop.get(name)):
                result.fail(f"record {hop.get('jti')!r} has no usable {name}")
                raise _Stop
    identifiers = [hop["jti"] for hop in hops]
    if len(set(identifiers)) != len(identifiers):
        result.fail("two records in the bundle share a token identifier")
        raise _Stop
    for hop in hops:
        beyond = _scope_of(hop) - scope_limits.get(hop["client_id"], _scope_of(hop))  # type: ignore[operator]
        if beyond:
            result.fail(
                f"record {hop['jti']} gives {hop['client_id']!r} scope {sorted(beyond)}, which "
                "the registry does not allow that client to hold"
            )
            raise _Stop
        if hop.get("revoked_at"):
            result.warnings.append(
                f"record {hop['jti']} is marked revoked at {hop.get('revoked_at')} (the "
                "server's word; a PASS says nothing about whether a token was usable)"
            )

    # The bundle says which token it is about; that must be its newest record,
    # or a bundle for one chain could be passed off as evidence for another.
    if bundle.get("subject_jti") != hops[-1].get("jti"):
        result.fail(
            f"bundle says it concerns {bundle.get('subject_jti')!r}, but its newest record "
            f"is {hops[-1].get('jti')!r}"
        )
        raise _Stop

    root = hops[0]
    if root.get("chain_hash") or root.get("assertion"):
        result.fail(f"root token {root.get('jti')} should not carry a chain hash")
        raise _Stop
    if root.get("parent_jti"):
        result.fail(f"root token {root.get('jti')} claims a parent")
        raise _Stop
    if root.get("act"):
        result.fail(f"root token {root.get('jti')} names an actor, but nothing was delegated yet")
        raise _Stop
    # A root token is one a client obtained for itself, so its subject is that
    # client. The first hop must be signed by whoever holds the root token, and
    # that comes from this unsigned record: without this check, any client could
    # be shown "delegating" a token it was never given, for a subject who never
    # signed anything.
    if root.get("subject") != root.get("client_id"):
        result.fail(
            f"root token {root.get('jti')} is recorded as issued to {root.get('client_id')!r} "
            f"for subject {root.get('subject')!r}; a root token's subject is its own client"
        )
        raise _Stop
    if len(hops) == 1:
        # Nothing was delegated, so nothing is signed and nothing can be checked.
        # This used to print PASS, "every hop is signed", over zero signatures.
        result.fail(
            "the bundle describes a token that was never delegated: there is no hop, no "
            "signature, and so nothing here to verify"
        )
        raise _Stop

    # The times on the records are the server's word; no delegator signed them.
    # They are still checked for consistency, so that a record cannot be left
    # without a usable time (which would switch a later check off) or claim to
    # outlive the token it was derived from.
    previous_issued = previous_expires = None
    for hop in hops:
        issued, expires = _parse_time(hop.get("issued_at")), _parse_time(hop.get("expires_at"))
        if issued is None or expires is None or expires <= issued:
            result.fail(f"record {hop.get('jti')} has no usable issued_at/expires_at")
            raise _Stop
        if previous_issued is not None and (issued < previous_issued or expires > previous_expires):
            result.fail(
                f"record {hop.get('jti')} claims to precede, or to outlive, the token it was "
                "derived from"
            )
            raise _Stop
        previous_issued, previous_expires = issued, expires

    previous_hash: str | None = None
    previous_scope: set[str] = _scope_of(root) or set()
    subject = root.get("subject")
    expected_delegator = root.get("client_id")
    previous_jti = root.get("jti")
    depth_ceiling = MAX_CHAIN_DEPTH
    expected_act: dict[str, Any] | None = None
    actors: set[Any] = set()
    allowed_resources: set[str] | None = None
    previous_bound = bool(root.get("cnf_jkt"))
    for hop in hops:
        bound_to = hop.get("cnf_jkt")
        if bound_to is not None and not (
            isinstance(bound_to, str) and _THUMBPRINT.fullmatch(bound_to)
        ):
            result.fail(f"record {hop.get('jti')!r} has a key binding that is not a thumbprint")
            raise _Stop

    result.hops.append(
        {
            "jti": previous_jti,
            "role": "root",
            "client_id": expected_delegator,
            "subject": subject,
            "scope": sorted(previous_scope),
            "verified": True,
            "revoked_at": root.get("revoked_at"),
            "cnf_jkt": root.get("cnf_jkt") or None,
        }
    )

    for depth, hop in enumerate(hops[1:], start=1):
        jti = hop.get("jti")
        record: dict[str, Any] = {
            "jti": jti,
            "role": "delegated",
            "verified": False,
            "revoked_at": hop.get("revoked_at"),
            "cnf_jkt": hop.get("cnf_jkt") or None,
        }

        try:
            if hop.get("parent_jti") != previous_jti:
                raise _HopFail(
                    f"claims parent {hop.get('parent_jti')!r} but follows {previous_jti!r}",
                    "parent link broken",
                )

            raw = hop.get("assertion")
            if not isinstance(raw, str) or not raw:
                raise _HopFail(
                    "no delegation assertion — this hop is unproven", "missing assertion"
                )

            try:
                header = pyjwt.get_unverified_header(raw)
                claims_unverified = pyjwt.decode(raw, options={"verify_signature": False})
            except Exception as exc:  # noqa: BLE001
                raise _HopFail("assertion is not a well-formed JWT", "malformed assertion") from exc

            typ = header.get("typ")
            if not isinstance(typ, str) or typ.lower() != DELEGATION_TYP:
                raise _HopFail(f"assertion typ is {typ!r}", "wrong typ")

            delegator = claims_unverified.get("iss")
            if delegator != expected_delegator:
                raise _HopFail(
                    f"assertion is signed by {delegator!r}, but this hop had to be authorised "
                    f"by {expected_delegator!r}",
                    "wrong delegator",
                )

            # The moment the server says it accepted this assertion. Every record
            # was required to carry a usable time before the hops were walked.
            issued = _parse_time(hop.get("issued_at"))
            if issued is None:  # unreachable, as said
                raise _HopFail("no time to check the assertion against", "bad times")

            kid = header.get("kid")
            found = _trusted_key(trusted_keys, delegator, kid, moment=issued.timestamp(), skew=skew)
            if found is None:
                raise _HopFail(
                    f"no TRUSTED key for {delegator!r} kid {kid!r} — the bundle's own keys are "
                    "not used",
                    "no trusted key",
                )
            key, key_jwk = found

            try:
                claims = pyjwt.decode(
                    raw,
                    key=key,
                    # Decided by the trusted key, not by the assertion's header:
                    # an RSA `alg` over an EC key used to raise inside the
                    # library instead of failing the hop.
                    algorithms=[_algorithm_for(key)],
                    # Expiry is checked against the issuance time below, not the wall
                    # clock: an audit happens long after a 300-second assertion dies.
                    options={
                        "verify_aud": False,
                        "verify_exp": False,
                        "verify_nbf": False,
                        "verify_iat": False,
                        "require": ["iss", "sub", "exp", "iat", "jti"],
                    },
                )
            except Exception as exc:  # noqa: BLE001 - whatever went wrong, it did not verify
                raise _HopFail(
                    f"assertion signature does not verify ({exc})", "bad signature"
                ) from exc

            # Audience: the assertion must have been minted for *this* deployment.
            # The issuer identifier and nothing else, as the server requires
            # (RFC 10070 s4): an assertion that also names another deployment
            # could have been collected there.
            audience = claims.get("aud")
            if audience != issuer and audience != [issuer]:
                raise _HopFail(
                    f"assertion audience {audience!r} is not exactly this issuer",
                    "wrong audience",
                )

            if claims.get("sub") != subject:
                raise _HopFail(
                    f"assertion concerns {claims.get('sub')!r}, not the chain's subject",
                    "subject mismatch",
                )
            if hop.get("subject") != subject:
                raise _HopFail(
                    f"token record's subject is {hop.get('subject')!r}", "record subject mismatch"
                )

            grant = claims.get("dlg")
            if not isinstance(grant, dict):
                raise _HopFail("assertion carries no dlg grant", "no grant")
            if not _is_identifier(grant.get("to")):
                raise _HopFail("assertion does not name who it delegates to", "no delegatee")
            if grant.get("to") != hop.get("client_id"):
                raise _HopFail(
                    f"assertion delegates to {grant.get('to')!r}, but the token was issued to "
                    f"{hop.get('client_id')!r}",
                    "delegatee mismatch",
                )

            # When the delegator named the token it was delegating, this hop has
            # to have been made from that token and no other.
            named_token = grant.get("token_jti")
            if named_token is not None and named_token != previous_jti:
                raise _HopFail(
                    f"assertion is for token {named_token!r}, but this hop was made from "
                    f"{previous_jti!r}",
                    "token mismatch",
                )
            # And when it said where the authority may go, that holds from this
            # hop to the end of the chain: a later delegator can narrow the list
            # and cannot widen it by leaving it out, as with scope and depth.
            named_resource = grant.get("resource")
            if named_resource is not None:
                named = [named_resource] if isinstance(named_resource, str) else named_resource
                if (
                    not isinstance(named, list)
                    or not named
                    or not all(isinstance(item, str) and item for item in named)
                ):
                    raise _HopFail("assertion's resource is not a list of strings", "bad grant")
                allowed_resources = (
                    set(named) if allowed_resources is None else allowed_resources & set(named)
                )
            if allowed_resources is not None and hop.get("audience") not in allowed_resources:
                raise _HopFail(
                    f"token is addressed to {hop.get('audience')!r}, outside the "
                    f"{sorted(allowed_resources)} the delegators in this chain allowed",
                    "audience outside delegation",
                )

            # A registration that had ended when this token was issued. The
            # server refuses the delegator, the delegatee and the chain's subject
            # alike, so a hop that names any of them after its end date is not
            # one the server made.
            for role, party in (
                ("the delegator", delegator),
                ("the delegatee", hop.get("client_id")),
                ("the chain's subject", subject),
            ):
                ended = client_ends.get(party) if isinstance(party, str) else None
                if ended is not None and issued >= ended:
                    raise _HopFail(
                        f"{role}, {party!r}, had a registration that ended at "
                        f"{ended.isoformat()}; this token is recorded as issued at "
                        f"{issued.isoformat()}",
                        "registration had ended",
                    )

            # Sender constraint does not weaken down a chain: the server refuses to
            # exchange a token bound to a key for one bound to nothing.
            if previous_bound and not hop.get("cnf_jkt"):
                raise _HopFail(
                    "the token this hop was made from is bound to a key, and this one is "
                    "bound to none; the server does not issue a bearer token from a bound one",
                    "binding dropped",
                )

            # The server refuses a chain in which a client acts twice, and one in
            # which the subject of an already delegated token acts on it. Every
            # signature in such a chain can be genuine, so nothing above notices;
            # but the server never issued it, and a bundle that says it did is
            # not evidence of anything the server would have allowed.
            if hop.get("client_id") in actors:
                raise _HopFail(
                    f"{hop.get('client_id')!r} already acts earlier in this chain; the server "
                    "refuses a chain in which a client appears twice",
                    "cycle",
                )
            if depth > 1 and hop.get("client_id") == subject:
                raise _HopFail(
                    f"{hop.get('client_id')!r} is the subject of this delegated token and "
                    "cannot also act on it",
                    "cycle",
                )

            if (grant.get("parent_hash") or None) != (previous_hash or None):
                raise _HopFail(
                    f"assertion is bound to parent hash {grant.get('parent_hash')!r}, but this "
                    f"chain's previous hash is {previous_hash!r}",
                    "parent hash mismatch",
                )

            # Lifetime sanity, which does not decay with time.
            iat, exp = claims.get("iat"), claims.get("exp")
            if not _is_time(iat) or not _is_time(exp):
                raise _HopFail("assertion iat/exp are not finite numbers", "bad times")
            if exp <= iat:
                raise _HopFail("assertion expires before it was issued", "bad times")
            if exp - iat > MAX_ASSERTION_LIFETIME_SECONDS:
                raise _HopFail(
                    f"assertion lifetime {int(exp - iat)}s exceeds the permitted "
                    f"{MAX_ASSERTION_LIFETIME_SECONDS}s",
                    "lifetime too long",
                )

            # Was the assertion valid when the server says it issued the token?
            # With the same tolerance the server allowed itself: it accepts an
            # assertion dated slightly ahead of its own clock, or just expired,
            # and evidence it accepted must not fail here for that alone.
            if not (iat - skew <= issued.timestamp() <= exp + skew):
                raise _HopFail(
                    f"assertion was not valid when its token was issued, at "
                    f"{issued.isoformat()} (valid {int(iat)}..{int(exp)}, tolerance {skew}s)",
                    "not valid at that time",
                )
            # A key the auditor's file limits in time signs only inside that time.
            expired = _outside_key_validity(key_jwk, issued.timestamp(), skew)
            if expired:
                raise _HopFail(
                    f"signed by {delegator!r} with key {kid!r}, but {expired}; this token is "
                    f"recorded as issued at {issued.isoformat()}",
                    "key not valid at that time",
                )
            # `nbf`, when the delegator set one, is part of what they signed.
            nbf = claims.get("nbf")
            if nbf is not None:
                if not _is_time(nbf):
                    raise _HopFail("assertion nbf is not a finite number", "bad times")
                if issued.timestamp() < nbf - skew:
                    raise _HopFail(
                        f"assertion was used at {issued.isoformat()}, before its nbf",
                        "not valid at that time",
                    )
            # Nothing in the chain can be dated after the moment the auditor
            # knows the newest token was in use.
            if as_of is not None and iat - skew > as_of.timestamp():
                raise _HopFail(
                    f"assertion is dated after {as_of.isoformat()}, when the chain was "
                    "already in use",
                    "not valid at that time",
                )

            # `or` would be wrong here: max_depth=0 is falsy, so `x or DEFAULT`
            # silently turned "no further hops" into the maximum. Same trap as
            # `store or TokenStore()` in the app factory.
            raw_depth = grant.get("max_depth")
            if isinstance(raw_depth, bool) or not isinstance(raw_depth, int):
                raise _HopFail("assertion max_depth is not an integer", "bad max_depth")
            if raw_depth < 1:
                raise _HopFail(
                    f"assertion permits {raw_depth} hops, so it authorises nothing",
                    "max_depth too low",
                )
            depth_ceiling = min(depth_ceiling, raw_depth)
            if depth > depth_ceiling:
                raise _HopFail(
                    f"chain is {depth} hops deep, above the {depth_ceiling} permitted by the "
                    "assertions in it",
                    "too deep",
                )

            # The registry's own limit on where in a chain this client may stand,
            # which the server applies before it looks at the assertion.
            allowed_depth = depth_limits.get(hop["client_id"])
            if allowed_depth is not None and depth > min(allowed_depth, MAX_CHAIN_DEPTH):
                raise _HopFail(
                    f"{hop['client_id']!r} receives authority {depth} hops deep, and the "
                    f"registry allows it at most {allowed_depth}",
                    "too deep for this client",
                )

            recomputed = _link_hash(previous_hash, raw)
            if recomputed != hop.get("chain_hash"):
                raise _HopFail(
                    f"recorded chain hash {hop.get('chain_hash')!r} does not match the recomputed "
                    f"{recomputed!r} — this link has been altered",
                    "chain hash mismatch",
                )

            granted_raw = grant.get("scope")
            if not isinstance(granted_raw, str):
                raise _HopFail("assertion's granted scope is not a string", "bad grant")
            granted = set(granted_raw.split())
            token_scope = _scope_of(hop) or set()
            if not token_scope <= granted:
                raise _HopFail(
                    f"token carries scope {sorted(token_scope)} beyond the {sorted(granted)} "
                    "that was delegated",
                    "scope exceeds delegation",
                )
            if not token_scope <= previous_scope:
                raise _HopFail(
                    f"scope {sorted(token_scope)} is wider than the previous hop's "
                    f"{sorted(previous_scope)} — scope may only narrow",
                    "scope widened",
                )

            # The act chain must agree with the hops we walked.
            expected_act = {"sub": hop.get("client_id")} | (
                {"act": expected_act} if expected_act else {}
            )
            if hop.get("act") != expected_act:
                raise _HopFail(
                    f"act claim {json.dumps(hop.get('act'))} does not match the walked chain "
                    f"{json.dumps(expected_act)}",
                    "act mismatch",
                )
        except _HopFail as failure:
            result.fail(f"hop {jti}: {failure.message}")
            record["error"] = failure.error
            result.hops.append(record)
            raise _Stop from failure

        record.update(
            {
                "verified": True,
                "delegator": delegator,
                "delegatee": grant.get("to"),
                "scope": sorted(token_scope),
                "chain_hash": recomputed,
            }
        )
        result.hops.append(record)

        previous_hash = recomputed
        previous_scope = token_scope
        expected_delegator = hop.get("client_id")
        previous_jti = jti
        actors.add(hop.get("client_id"))
        previous_bound = bool(hop.get("cnf_jkt"))

    if checking_tokens:
        client_keys = _public_keys(trusted_keys, bundle.get("client_keys"))
        _check_tokens(tokens, server_keys, hops, issuer, result, skew=skew, clients=client_keys)
        if require_bound and not result.bound:
            result.fail(
                "no token the service signed was supplied for the newest record, "
                f"{hops[-1]['jti']}, and one was required"
            )
            raise _Stop

    if as_of is not None:
        newest = hops[-1]
        begins = _parse_time(newest.get("issued_at"))
        ends = _parse_time(newest.get("expires_at"))
        if begins is None or ends is None:  # unreachable, as above
            result.fail("newest record has no usable times")
            raise _Stop
        moment = as_of.timestamp()
        if not (begins.timestamp() - skew <= moment <= ends.timestamp() + skew):
            result.fail(
                f"the newest token was not live at {as_of.isoformat()}: its record runs "
                f"{begins.isoformat()} to {ends.isoformat()}"
            )
            raise _Stop


def _signed_view(record: dict[str, Any]) -> dict[str, Any]:
    """What the token service signs into an access token for this record.

    Without ``iss`` and ``jti``: the issuer is checked on its own, and the
    identifier is how the record was found.
    """
    issued, expires = _parse_time(record.get("issued_at")), _parse_time(record.get("expires_at"))
    return {
        "sub": record.get("subject"),
        "aud": record.get("audience"),
        "client_id": record.get("client_id"),
        "iat": _whole_seconds(issued) if issued else None,
        "exp": _whole_seconds(expires) if expires else None,
        "scope": sorted(_scope_of(record) or set()),
        "act": record.get("act") or None,
        "chain_hash": record.get("chain_hash") or None,
        # The DPoP key a token is bound to (RFC 9449 s6.1). Absent from a bundle
        # written before the server recorded it, and from a bearer token.
        "cnf_jkt": record.get("cnf_jkt") or None,
    }


def _token_view(claims: dict[str, Any]) -> dict[str, Any]:
    """The same fields, read out of a verified access token."""
    scope = claims.get("scope", "")
    return {
        "sub": claims.get("sub"),
        "aud": claims.get("aud"),
        "client_id": claims.get("client_id"),
        "iat": claims.get("iat"),
        "exp": claims.get("exp"),
        # The service writes scope as one string. Anything else matches no
        # record, even a list that happens to hold the same words.
        "scope": sorted(set(scope.split())) if isinstance(scope, str) else ("not a string", scope),
        "act": claims.get("act") or None,
        "chain_hash": claims.get("chain_hash") or None,
        "cnf_jkt": _confirmation(claims.get("cnf")),
    }


def _confirmation(cnf: Any) -> Any:
    """The key thumbprint in a token's ``cnf`` claim, or ``None`` without one.

    A ``cnf`` that is present and is not ``{"jkt": "<string>"}`` is returned as
    something no record can equal, so that an unreadable binding is a mismatch
    and not a bearer token.
    """
    if cnf is None:
        return None
    if isinstance(cnf, dict) and isinstance(cnf.get("jkt"), str) and cnf["jkt"]:
        return cnf["jkt"]
    return ("not a key thumbprint", repr(cnf))


def _check_tokens(
    tokens: list[Any],
    server_keys: dict[str, Any],
    hops: list[dict[str, Any]],
    issuer: str,
    result: Result,
    *,
    skew: int,
    clients: list[tuple[str, Any]],
) -> None:
    """Tie records to access tokens the token service signed.

    Everything above this point is about what the *delegators* signed. A record
    is the server's account of a token, and nothing so far shows the server ever
    gave that account: someone who can write a bundle can write the records. An
    access token is the one thing in a chain that the server signs itself, and
    it carries the chain hash, which commits to every assertion in order. So a
    token for the newest record, verified with the service's own key, shows the
    service issued a token for exactly this chain.

    Run after the hops, so each record's chain hash has already been recomputed
    from the assertions: matching the token's ``chain_hash`` to the record's is
    then matching it to the chain itself.
    """
    by_jti = {hop["jti"]: hop for hop in hops}
    for number, raw in enumerate(tokens, start=1):
        label = f"access token {number}"
        if not isinstance(raw, str) or not raw:
            result.fail(f"{label} is not a JWT")
            raise _Stop
        try:
            header = pyjwt.get_unverified_header(raw)
        except Exception as exc:  # noqa: BLE001
            result.fail(f"{label} is not a well-formed JWT")
            raise _Stop from exc

        # RFC 9068 s2.1. A key that signs access tokens may sign other things
        # some day; only an access token is evidence of an access token.
        typ = header.get("typ")
        if not isinstance(typ, str) or typ.lower() != ACCESS_TOKEN_TYP:
            result.fail(f"{label} has typ {typ!r}; it is not an access token")
            raise _Stop

        kid = header.get("kid")
        found = _key_in_set(server_keys, kid)
        if found is None:
            result.fail(
                f"{label} is signed with key {kid!r}, which is not among the token service's "
                "keys you supplied"
            )
            raise _Stop
        key, key_jwk = found
        # A client's key in the service's key set would let that client sign as
        # the service, and it only takes handing the verifier the wrong file.
        # The verifier holds every client key, so it can tell.
        owner = next((name for name, known in clients if _same_public_key(key, known)), None)
        if owner is not None:
            result.fail(
                f"{label} is signed with a key that is also client {owner!r}'s. A service "
                "key set that contains a client's key lets that client sign as the service; "
                "check where the file came from"
            )
            raise _Stop
        try:
            claims = pyjwt.decode(
                raw,
                key=key,
                # Decided by the key, never by the token's own header.
                algorithms=[_algorithm_for(key)],
                # The token is long dead by the time anyone audits it; what matters
                # is that it was signed, and what was signed into it.
                options={
                    "verify_aud": False,
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                    "require": ["iss", "sub", "exp", "iat", "jti"],
                },
            )
        except Exception as exc:  # noqa: BLE001 - whatever went wrong, it did not verify
            result.fail(f"{label}: signature does not verify with the service's key ({exc})")
            raise _Stop from exc

        if claims.get("iss") != issuer:
            result.fail(f"{label} was issued by {claims.get('iss')!r}, not by this deployment")
            raise _Stop

        jti = claims.get("jti")
        record = by_jti.get(jti) if isinstance(jti, str) else None
        if record is None:
            result.fail(
                f"{label} ({jti!r}) is genuine but belongs to no record in this bundle; it is "
                "evidence for some other token"
            )
            raise _Stop

        expected, signed = _signed_view(record), _token_view(claims)
        differing = sorted(name for name in expected if expected[name] != signed[name])
        if differing:
            first = differing[0]
            result.fail(
                f"record {jti} does not match the token the service signed: {', '.join(differing)} "
                f"differ (record says {first}={expected[first]!r}, the token says "
                f"{signed[first]!r})"
            )
            raise _Stop

        iat = claims.get("iat")
        if not _is_time(iat):  # unreachable: it equals a record time checked above
            result.fail(f"{label} has no usable iat")
            raise _Stop
        expired = _outside_key_validity(key_jwk, iat, skew)
        if expired:
            result.fail(f"{label} is signed with service key {kid!r}, but {expired}")
            raise _Stop

        if jti not in result.server_signed:
            result.server_signed.append(jti)
        for shown in result.hops:
            if shown.get("jti") == jti:
                shown["server_signed"] = True

    result.bound = hops[-1]["jti"] in result.server_signed


def _render(result: Result, bundle: Any) -> str:
    described = bundle if isinstance(bundle, dict) else {}
    lines = [f"chain for {described.get('subject_jti')}  (issuer {described.get('issuer')})", ""]
    for i, hop in enumerate(result.hops):
        mark = "ok  " if hop.get("verified") else "FAIL"
        if hop["role"] == "root":
            lines.append(f"  [{i}] {mark} {hop['client_id']} obtained a token for {hop['subject']}")
            lines.append(f"           scope: {' '.join(hop.get('scope') or []) or '(none)'}")
        else:
            who = f"{hop.get('delegator', '?')} -> {hop.get('delegatee', '?')}"
            lines.append(f"  [{i}] {mark} {who}")
            if hop.get("verified"):
                lines.append(f"           scope: {' '.join(hop.get('scope') or []) or '(none)'}")
                lines.append(f"           link:  {hop.get('chain_hash')}")
            else:
                lines.append(f"           error: {hop.get('error')}")
        if hop.get("cnf_jkt"):
            lines.append(f"           bound: to the key {hop['cnf_jkt']} (DPoP)")
        if hop.get("server_signed"):
            lines.append(
                "           token: signed by the token service, and it matches this record"
            )
        if hop.get("revoked_at"):
            lines.append(f"           REVOKED at {hop['revoked_at']}, according to the server")
    lines.append("")
    for warning in result.warnings:
        lines.append(f"  warning: {warning}")
    if result.warnings:
        lines.append("")
    if result.ok:
        lines.append("PASS - every hop is signed, with a key you supplied, by the party that")
        lines.append("       had to authorise it; every link recomputes; scope never widens.")
        lines.append("")
        if result.bound:
            lines.append("       The token service signed the newest token, with a key you")
            lines.append("       supplied, and that token names this exact chain: its chain hash")
            lines.append("       covers every assertion above, in order. So the service signed")
            lines.append("       for this chain, and a bundle put together by hand would have")
            lines.append("       no such token.")
            lines.append("")
            lines.append("       Still on the server's word: whether anything was revoked, and,")
            lines.append("       for each record not marked as matched by a signed token, its")
            lines.append("       identifier, audience, times and exact scope.")
        elif result.server_signed:
            lines.append("       The token service signed a token for each record marked above.")
            lines.append("       None was supplied for the newest record, so this does not show")
            lines.append("       that the service issued a token for the whole chain. Pass the")
            lines.append("       newest access token with --token to check that, and add")
            lines.append("       --require-bound to fail when it is missing.")
            lines.append("")
            lines.append("       Still on the server's word: whether anything was revoked, and,")
            lines.append("       for each record not marked, that its token was issued at all,")
            lines.append("       its identifier, audience, times and exact scope.")
        else:
            lines.append("       Taken on the server's word, because no delegator signs them:")
            lines.append("       that these tokens were issued at all, and their identifiers;")
            lines.append("       each token's audience and times, and whether it was revoked;")
            lines.append("       the first token's scope, and each later token's exact scope")
            lines.append("       within what was delegated.")
            lines.append("")
            lines.append("       Nothing here was checked against a token the service signed.")
            lines.append("       To check that it issued a token for this chain, pass the")
            lines.append("       newest access token with --token and the service's keys with")
            lines.append("       --server-keys.")
    else:
        lines.append("FAIL")
        for failure in result.failures:
            lines.append(f"  - {failure}")
    # A bundle is somebody else's text, and several of its fields are printed
    # as they came. A line break in one of them would be a line of this report
    # written by whoever wrote the bundle, under a verdict that is not theirs.
    return "\n".join(_one_line(line) for line in lines)


def _one_line(text: str) -> str:
    if text.isprintable():
        return text
    return "".join(
        ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii") for ch in text
    )


def keys_from_registry(registry: Any, *, include_inactive: bool = False) -> dict[str, Any]:
    """Turn a client registry document into the trusted-keys shape.

    The registry is the natural trust anchor: it is a file of public keys that a
    deployment already keeps under change control. Reading it here means an
    auditor needs nothing from the running server except the bundle itself.

    A client marked ``"active": false`` is left out, so a hop it signed does not
    verify. The registry records that a client is disabled, not when, and a
    disabled client is most often one whose key is no longer trusted.
    """
    clients = registry.get("clients") if isinstance(registry, dict) else None
    if not isinstance(clients, dict):
        raise ValueError("registry has no 'clients' object")
    trusted: dict[str, Any] = {}
    for client_id, entry in clients.items():
        if not isinstance(entry, dict):
            continue
        if entry.get("active", True) is not True and not include_inactive:
            continue
        jwks = entry.get("jwks")
        if isinstance(jwks, list) and jwks:
            trusted[client_id] = {"keys": jwks}
    return trusted


def scope_limits_from_registry(registry: Any) -> dict[str, set[str]]:
    """client id -> the scopes the registry lets that client hold."""
    clients = registry.get("clients") if isinstance(registry, dict) else None
    limits: dict[str, set[str]] = {}
    for client_id, entry in (clients if isinstance(clients, dict) else {}).items():
        allowed = entry.get("allowed_scopes", []) if isinstance(entry, dict) else []
        if isinstance(allowed, list):
            limits[client_id] = {scope for scope in allowed if isinstance(scope, str)}
    return limits


def depth_limits_from_registry(registry: Any) -> dict[str, int]:
    """client id -> the deepest chain position the registry gives that client.

    A missing value is 0, as it is for the server: such a client can start a
    chain and can never be delegated to.
    """
    clients = registry.get("clients") if isinstance(registry, dict) else None
    limits: dict[str, int] = {}
    for client_id, entry in (clients if isinstance(clients, dict) else {}).items():
        depth = entry.get("max_delegation_depth", 0) if isinstance(entry, dict) else 0
        if isinstance(depth, int) and not isinstance(depth, bool):
            limits[client_id] = depth
    return limits


def registration_end(value: Any) -> datetime:
    """The first moment a registration is no longer valid, as the server reads
    ``valid_until``: a date and time is that moment, UTC unless it says
    otherwise, and a bare date means the whole of that day. Reimplemented here,
    like the hash, so the two programs share a rule and not a line of code."""
    if not isinstance(value, str):
        raise ValueError(f"valid_until {value!r} is not a string")
    try:
        day = date.fromisoformat(value)
    except ValueError:
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return datetime(day.year, day.month, day.day, tzinfo=UTC) + timedelta(days=1)


def client_ends_from_registry(registry: Any) -> dict[str, datetime]:
    """client id -> when its registration ends, for the clients that have an end.

    A ``valid_until`` that cannot be read is an error, not an absence: reading
    it as "no end" would trust a client the file meant to stop trusting.
    """
    clients = registry.get("clients") if isinstance(registry, dict) else None
    ends: dict[str, datetime] = {}
    for client_id, entry in (clients if isinstance(clients, dict) else {}).items():
        if isinstance(entry, dict) and "valid_until" in entry:
            try:
                ends[client_id] = registration_end(entry["valid_until"])
            except (ValueError, OverflowError) as exc:
                raise ValueError(f"{client_id}: valid_until cannot be read: {exc}") from exc
    return ends


def main(argv: list[str] | None = None) -> int:
    # A bundle is somebody else's text. On a console that cannot show a
    # character in it, print an escape and keep the verdict.
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            stream.reconfigure(errors="backslashreplace")  # type: ignore[union-attr]

    parser = argparse.ArgumentParser(
        prog="verify_chain", description="Verify a delegation chain offline."
    )
    parser.add_argument("bundle", type=Path, help="evidence bundle JSON")
    anchor = parser.add_mutually_exclusive_group(required=True)
    anchor.add_argument(
        "--keys",
        type=Path,
        help="TRUSTED client keys: {client_id: {keys: [jwk, ...]}}. Obtained out of band; "
        "the bundle's own keys are never used to verify.",
    )
    anchor.add_argument(
        "--registry",
        type=Path,
        help="the client registry file (clients.json) as the trust anchor, taken from "
        "wherever it is kept under change control - not from the server being audited.",
    )
    parser.add_argument(
        "--issuer",
        required=True,
        help="the deployment being audited, e.g. https://sts.example.com. Required: a "
        "bundle from another deployment is consistent with itself.",
    )
    parser.add_argument(
        "--as-of",
        help="ISO time at which you independently know the newest token was in use",
    )
    parser.add_argument(
        "--skew",
        type=int,
        default=DEFAULT_CLOCK_SKEW_SECONDS,
        help="clock tolerance in seconds; use the server's (default %(default)s)",
    )
    parser.add_argument(
        "--include-inactive",
        action="store_true",
        help="with --registry: also trust clients the registry marks inactive",
    )
    parser.add_argument(
        "--token",
        type=Path,
        action="append",
        help="a file holding an access token from this chain, as the client or the resource "
        "server received it. Give the newest one to show the service issued a token for this "
        "chain; repeat the option for earlier ones. Needs --server-keys.",
    )
    parser.add_argument(
        "--server-keys",
        type=Path,
        help="the token service's JWK Set, as YOU fetched it from its /jwks.json - not as "
        "handed over with the bundle. Needs --token.",
    )
    parser.add_argument(
        "--require-bound",
        action="store_true",
        help="fail unless the newest record is matched by a token the service signed. "
        "Without it, a run that was given only earlier tokens still exits 0.",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)
    if bool(args.token) != bool(args.server_keys):
        print("--token and --server-keys are used together", file=sys.stderr)
        return 2
    if args.require_bound and not args.token:
        print("--require-bound needs --token and --server-keys", file=sys.stderr)
        return 2

    limits: dict[str, set[str]] | None = None
    depths: dict[str, int] | None = None
    ends: dict[str, datetime] | None = None
    tokens: list[str] | None = None
    server_keys: Any = None
    issuer = args.issuer.rstrip("/")  # the server drops a trailing slash too
    try:
        # "utf-8-sig": Windows tools put a byte-order mark in front of UTF-8, and
        # a genuine token saved that way is still a genuine token.
        bundle = json.loads(args.bundle.read_text(encoding="utf-8-sig"))
        if args.token:
            tokens = [path.read_text(encoding="utf-8-sig").strip() for path in args.token]
            server_keys = json.loads(args.server_keys.read_text(encoding="utf-8-sig"))
            if not isinstance(server_keys, dict) or not isinstance(server_keys.get("keys"), list):
                raise ValueError("--server-keys must be a JWK Set: an object with a 'keys' list")
        if args.keys:
            trusted = json.loads(args.keys.read_text(encoding="utf-8-sig"))
            if not isinstance(trusted, dict):
                raise ValueError("--keys must be an object mapping client id to a JWK Set")
        else:
            registry = json.loads(args.registry.read_text(encoding="utf-8-sig"))
            trusted = keys_from_registry(registry, include_inactive=args.include_inactive)
            limits = scope_limits_from_registry(registry)
            depths = depth_limits_from_registry(registry)
            ends = client_ends_from_registry(registry)
    except (OSError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        print(f"cannot read input: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if args.skew < 0:
        print("--skew must not be negative", file=sys.stderr)
        return 2

    as_of = _parse_time(args.as_of) if args.as_of else None
    if args.as_of and as_of is None:
        print(f"cannot parse --as-of {args.as_of!r}", file=sys.stderr)
        return 2

    result = verify_bundle(
        bundle,
        trusted_keys=trusted,
        expected_issuer=issuer,
        as_of=as_of,
        clock_skew_seconds=args.skew,
        scope_limits=limits,
        tokens=tokens,
        server_keys=server_keys,
        require_bound=args.require_bound,
        depth_limits=depths,
        client_ends=ends,
    )

    if args.json:
        print(
            json.dumps(
                {
                    "ok": result.ok,
                    "bound_to_a_token_the_service_signed": result.bound,
                    "server_signed": result.server_signed,
                    "hops": result.hops,
                    "failures": result.failures,
                    "warnings": result.warnings,
                },
                indent=2,
            )
        )
    else:
        print(_render(result, bundle))

    return 0 if result.ok else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
