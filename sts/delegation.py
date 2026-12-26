"""Signed delegation assertions and the hash-linked chain.

This is the part RFC 8693 leaves out
------------------------------------
RFC 8693 §4.1 records *who acted* in the `act` claim, but the earlier hops are
informational: nothing in the token proves that hop N-1 actually authorised hop
N. A resource server, and an auditor afterwards, must take the token service's
word for the whole chain.

Here each hop carries evidence instead.

**The delegator signs; the delegatee presents.** To exchange a token, the acting
client presents a `delegation_assertion`: a JWT signed with the **delegating**
party's own key, stating that it delegates stated authority to the acting client.
The STS verifies that signature against the delegator's registered public key
before minting anything. A client therefore cannot invent authority it was not
given, because it cannot produce the delegator's signature.

**Who the delegator must be** is not the client's choice:

* first hop — the client the subject token was issued to (`subject.client_id`);
* later hops — the outermost actor already recorded in the chain.

**The assertion is bound to one place in a chain.** It carries `parent_hash`,
which must equal the subject token's `chain_hash`. From the second hop on, the
same assertion therefore fits no other chain, and no other token in this one. On
the first hop there is no hash to carry, and the assertion fits any token its
delegator holds for the same subject, unless it names one with `token_jti`
(ADR 0012), which a deployment can require. Either way it is accepted once.

**The chain is hash-linked.** Each token records

    chain_hash(n) = B64(SHA-256( chain_hash(n-1) || "|" || B64(SHA-256(assertion)) ))

with `chain_hash(0)` the empty string. Changing any stored assertion changes its
digest, which changes every link after it, so tampering is detectable by
recomputation — and `verifier/` does that recomputation offline, from an exported
bundle of the stored assertions and from client keys the auditor supplies,
without trusting the STS's own account of who authorised what.

What this still does not give you
---------------------------------
Hash-linking makes mutation **detectable**, not impossible. Someone who can write
to the store can rewrite an assertion *and* every chain_hash after it, and the
recomputation will then agree with itself. What they cannot do is forge a
delegator's signature, so the assertions themselves remain evidence; an auditor
comparing a chain against independently-held copies of the assertions would still
catch it. A tamper-evident log (or simply publishing the head hash somewhere the
STS does not control) would close this, and is not implemented.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from joserfc import jwt
from joserfc.jws import extract_compact

from .clientauth import names_only_this_issuer
from .clients import Client, ClientRegistry
from .config import SUPPORTED_SIGNING_ALGS, Settings
from .errors import OAuthError, TemporarilyUnavailable
from .jose import INBOUND, media_type, needs_an_extension
from .replay import MAX_JTI_LENGTH, JtiCache, ReplayCacheFull
from .scopes import split_scope

#: ``typ`` required in a delegation assertion's header. Distinct from ``at+jwt``
#: (access token) and from a client assertion, so the three can never be
#: presented in each other's place.
DELEGATION_TYP = "dlg+jwt"  # noqa: S105

#: Longest assertion lifetime accepted. A delegation assertion authorises one
#: exchange; it has no business living for hours.
MAX_DELEGATION_LIFETIME = timedelta(seconds=300)

MAX_ASSERTION_BYTES = 8192

#: Every member ``dlg`` may have. Another one is something the delegator signed
#: and this server would not enforce: a misspelt ``resources``, or a limit from a
#: later version of this format. Accepting it would issue a token with more
#: authority than was delegated, and say nothing.
GRANT_MEMBERS: frozenset[str] = frozenset(
    {"to", "scope", "max_depth", "parent_hash", "token_jti", "resource"}
)

#: Separator used when hashing. ``|`` cannot occur in base64url, so the two
#: halves of the input can never be confused for one another.
_HASH_SEPARATOR = "|"


class InvalidDelegation(OAuthError):
    """The delegation assertion is missing, malformed, or does not authorise this.

    Uniform on the wire with every other subject-token failure, so a caller
    cannot probe which part it got wrong.
    """

    def __init__(self, reason_code: str) -> None:
        super().__init__(
            "invalid_request",
            "subject_token is not valid",
            status_code=400,
            reason_code=reason_code,
        )


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def assertion_digest(assertion_jwt: str) -> str:
    """B64url SHA-256 of the assertion exactly as it was presented."""
    return _b64(hashlib.sha256(assertion_jwt.encode("utf-8")).digest())


def link_hash(previous_chain_hash: str | None, assertion_jwt: str) -> str:
    """The chain hash after appending one hop.

    ``previous_chain_hash`` is the subject token's chain hash, or ``None`` for the
    first hop (hashed as the empty string).
    """
    previous = previous_chain_hash or ""
    material = f"{previous}{_HASH_SEPARATOR}{assertion_digest(assertion_jwt)}"
    return _b64(hashlib.sha256(material.encode("utf-8")).digest())


@dataclass(frozen=True)
class DelegationAssertion:
    """A verified hop: who delegated what, to whom, over which subject."""

    jti: str
    delegator: str
    delegatee: str
    subject: str
    scope: frozenset[str]
    max_depth: int
    parent_hash: str | None
    issued_at: datetime
    expires_at: datetime
    #: The assertion exactly as presented, kept so the digest can be recomputed.
    raw: str
    #: The one token the delegator said this was for, when it said so.
    token_jti: str | None = None
    #: Where the delegator said the delegatee may take it, when it said so.
    resources: frozenset[str] | None = None

    def digest(self) -> str:
        return assertion_digest(self.raw)


def _unverified_header_and_claims(assertion: str) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        signature = extract_compact(assertion.encode("ascii"), registry=INBOUND)
        claims = json.loads(signature.payload)
    except Exception as exc:  # noqa: BLE001
        raise InvalidDelegation("delegation_malformed") from exc
    if not isinstance(claims, dict):
        raise InvalidDelegation("delegation_payload_shape")
    return signature.headers(), claims


def _numeric(claims: dict[str, Any], name: str) -> datetime:
    raw = claims.get(name)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise InvalidDelegation(f"delegation_{name}_invalid")
    try:
        return datetime.fromtimestamp(float(raw), tz=UTC)
    except (ValueError, OSError, OverflowError) as exc:
        raise InvalidDelegation(f"delegation_{name}_invalid") from exc


def verify_delegation_assertion(
    *,
    assertion: str | None,
    expected_delegator: str,
    expected_delegatee: str,
    expected_subject: str,
    expected_parent_hash: str | None,
    registry: ClientRegistry,
    settings: Settings,
    now: datetime,
    expected_token_jti: str | None = None,
    target: str | None = None,
) -> DelegationAssertion:
    """Verify one hop, or raise. Does **not** mark the assertion as used.

    Everything the caller could choose is checked against what the server already
    knows: the delegator is determined by the chain, not by the assertion, and the
    parent hash must match this exact chain.

    Single use is enforced separately, by ``consume_delegation_assertion``, once
    every other check on the request has passed. Consuming it here meant that a
    request refused afterwards for an unrelated reason - a mistyped resource -
    had already burned the delegator's signature.
    """
    if not assertion:
        raise InvalidDelegation("delegation_missing")
    if len(assertion.encode("utf-8", errors="ignore")) > MAX_ASSERTION_BYTES:
        raise InvalidDelegation("delegation_too_large")

    header, unverified = _unverified_header_and_claims(assertion)

    if media_type(header.get("typ")) != DELEGATION_TYP:
        # Stops an access token or a client assertion being presented here.
        raise InvalidDelegation("delegation_typ_unexpected")

    alg = header.get("alg")
    if alg not in SUPPORTED_SIGNING_ALGS:
        raise InvalidDelegation("delegation_alg_unsupported")

    if needs_an_extension(header):
        raise InvalidDelegation("delegation_crit_unsupported")

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise InvalidDelegation("delegation_kid_missing")

    issuer = unverified.get("iss")
    if not isinstance(issuer, str):
        raise InvalidDelegation("delegation_iss_type")
    # The delegator is whoever the chain says it must be. An assertion signed by
    # anyone else is not evidence of this hop, however valid it is in itself.
    if issuer != expected_delegator:
        raise InvalidDelegation("delegation_wrong_delegator")

    delegator: Client | None = registry.get(issuer)
    if delegator is None or not delegator.usable_at(now):
        raise InvalidDelegation("delegation_delegator_unknown")

    key = next((k for k in delegator.jwks.keys if k.kid == kid), None)
    if key is None:
        raise InvalidDelegation("delegation_kid_unknown")

    try:
        verified = jwt.decode(assertion, key, algorithms=[alg], registry=INBOUND).claims
    except Exception as exc:  # noqa: BLE001
        raise InvalidDelegation("delegation_signature_invalid") from exc

    if verified.get("iss") != expected_delegator:
        raise InvalidDelegation("delegation_claims_tampered")

    # The same rule as for a client assertion, and for the same reason: an
    # assertion that names another server as well could be replayed there.
    if not names_only_this_issuer(verified.get("aud"), settings.issuer):
        raise InvalidDelegation("delegation_audience_mismatch")

    if verified.get("sub") != expected_subject:
        # The authority being delegated must concern the token's own subject.
        raise InvalidDelegation("delegation_subject_mismatch")

    grant = verified.get("dlg")
    if not isinstance(grant, dict):
        raise InvalidDelegation("delegation_grant_shape")
    if set(grant) - GRANT_MEMBERS:
        raise InvalidDelegation("delegation_member_unknown")
    if grant.get("to") != expected_delegatee:
        raise InvalidDelegation("delegation_wrong_delegatee")

    raw_scope = grant.get("scope")
    if not isinstance(raw_scope, str):
        raise InvalidDelegation("delegation_scope_shape")
    scope = split_scope(raw_scope)
    if scope is None:
        raise InvalidDelegation("delegation_scope_shape")

    max_depth = grant.get("max_depth")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
        raise InvalidDelegation("delegation_max_depth_invalid")

    parent_hash = grant.get("parent_hash")
    if parent_hash is not None and not isinstance(parent_hash, str):
        raise InvalidDelegation("delegation_parent_hash_shape")
    # Binds the assertion to one place in a chain: without this one made for a
    # later hop would fit any other token of the same delegator's.
    if (parent_hash or None) != (expected_parent_hash or None):
        raise InvalidDelegation("delegation_parent_hash_mismatch")

    # `parent_hash` ties an assertion to a place in a chain. On a first hop that
    # place is "the beginning", which every token the delegator holds for this
    # subject shares, so the assertion could be spent on any of them. Naming the
    # token closes that, and the delegator is the one who knows which it meant.
    token_jti = grant.get("token_jti")
    if "token_jti" in grant:
        # `null` is not the same as leaving it out: somebody meant to name one.
        if not isinstance(token_jti, str) or not token_jti:
            raise InvalidDelegation("delegation_token_jti_shape")
        if token_jti != expected_token_jti:
            raise InvalidDelegation("delegation_token_mismatch")
    elif settings.require_token_bound_delegation:
        raise InvalidDelegation("delegation_token_binding_required")

    # Scope and depth say how much authority and how far. This says where: the
    # resources the delegatee may aim the new token at. Without it that was
    # limited only by the registry, which the delegator does not write.
    resources: frozenset[str] | None = None
    if "resource" in grant:
        raw_resource = grant["resource"]
        named = [raw_resource] if isinstance(raw_resource, str) else raw_resource
        if (
            not isinstance(named, list)
            or not named
            or not all(isinstance(item, str) and item for item in named)
        ):
            raise InvalidDelegation("delegation_resource_shape")
        resources = frozenset(named)
        if target not in resources:
            raise InvalidDelegation("delegation_resource_not_granted")

    expires_at = _numeric(verified, "exp")
    skew = timedelta(seconds=settings.clock_skew_seconds)
    if expires_at <= now - skew:
        raise InvalidDelegation("delegation_expired")
    if expires_at > now + MAX_DELEGATION_LIFETIME + skew:
        raise InvalidDelegation("delegation_lifetime_too_long")

    issued_at = _numeric(verified, "iat")
    if issued_at > now + skew:
        raise InvalidDelegation("delegation_issued_in_future")
    if "nbf" in verified and _numeric(verified, "nbf") > now + skew:
        # Optional, but when the delegator sets it, it is part of what they signed.
        raise InvalidDelegation("delegation_not_yet_valid")
    if expires_at <= issued_at:
        # Within the clock tolerance an assertion could end before it began. The
        # offline verifier has no "now" to be tolerant about, and refuses it.
        raise InvalidDelegation("delegation_exp_before_iat")
    if expires_at - issued_at > MAX_DELEGATION_LIFETIME:
        raise InvalidDelegation("delegation_lifetime_too_long")

    jti = verified.get("jti")
    if not isinstance(jti, str) or not jti or len(jti) > MAX_JTI_LENGTH:
        raise InvalidDelegation("delegation_jti_invalid")

    return DelegationAssertion(
        jti=jti,
        delegator=delegator.client_id,
        delegatee=expected_delegatee,
        subject=expected_subject,
        scope=scope,
        max_depth=max_depth,
        parent_hash=parent_hash or None,
        issued_at=issued_at,
        expires_at=expires_at,
        raw=assertion,
        token_jti=token_jti,
        resources=resources,
    )


def consume_delegation_assertion(
    assertion: DelegationAssertion, *, jti_cache: JtiCache, settings: Settings, now: datetime
) -> None:
    """Mark a verified assertion as used. One assertion authorises one exchange.

    Called last, after everything else about the request has been accepted.
    """
    skew = timedelta(seconds=settings.clock_skew_seconds)
    try:
        first_use = jti_cache.claim(
            # Client ids beginning "dlg:" are refused by the registry, so this
            # namespace cannot collide with a client's own assertion ids.
            f"dlg:{assertion.delegator}",
            assertion.jti,
            assertion.expires_at + skew,
            now=now,
            # Unique among the delegator's assertions, and counted against the
            # client that authenticated and presented it: one allowance per
            # client, however it is spent (as for a DPoP proof).
            charge_to=assertion.delegatee,
        )
    except ReplayCacheFull as exc:
        raise TemporarilyUnavailable("delegation_replay_cache_full") from exc
    if not first_use:
        raise InvalidDelegation("delegation_replayed")


def release_delegation_assertion(assertion: DelegationAssertion, *, jti_cache: JtiCache) -> None:
    """Undo ``consume_delegation_assertion`` for an exchange that issued nothing.

    The delegator signed for one exchange. If the server accepted the request and
    then could not issue the token - a quota, a full store - the signature has
    not been used for anything, and the client is told to retry. It must be able
    to.
    """
    jti_cache.release(f"dlg:{assertion.delegator}", assertion.jti)
