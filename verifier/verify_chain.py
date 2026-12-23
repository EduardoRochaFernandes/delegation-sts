"""Offline verifier for a delegation chain.

    python -m verifier.verify_chain bundle.json --registry clients.json [--issuer URL]
    python -m verifier.verify_chain bundle.json --keys trusted_keys.json [--issuer URL]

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
hop. Everything else in a bundle is the server's own record and is checked only
for consistency: each token's audience, its issue and expiry times, whether it
was revoked, the identifier of the newest token, and the scope of the first
token, which no delegation produced. Someone who can rewrite a bundle can
change those without detection. The output says so every time.

Time, for an audit that happens later
-------------------------------------
Delegation assertions live at most five minutes. An audit happens afterwards, so
verifying ``exp`` against the wall clock made every genuine chain fail minutes
after it was created while forged ones passed — backwards. Signature
verification therefore does **not** check expiry. Instead:

* ``iat`` must precede ``exp`` and the lifetime must be within the permitted
  bound, which is a property of the assertion itself and does not decay; and
* each assertion must have been valid **at the moment the token was issued**,
  taken from the hop record, or from ``--as-of`` when the auditor supplies one.

The record-derived time is bundle-supplied, so on its own it only establishes
internal consistency. ``--as-of`` is how an auditor pins it to something they
know independently.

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
import hashlib
import json
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jwt as pyjwt
from jwt import PyJWKSet

DELEGATION_TYP = "dlg+jwt"
_HASH_SEPARATOR = "|"

#: Must match the server's ``MAX_DELEGATION_LIFETIME``. Duplicated deliberately.
MAX_ASSERTION_LIFETIME_SECONDS = 300

#: Must match the server's ``MAX_CHAIN_DEPTH``.
MAX_CHAIN_DEPTH = 10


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


def _trusted_key(trusted_keys: dict[str, Any], client_id: Any, kid: str):
    entry = trusted_keys.get(client_id) if isinstance(client_id, str) else None
    if not entry:
        return None
    try:
        for key in PyJWKSet.from_dict(entry).keys:
            if key.key_id == kid:
                return key.key
    except Exception:  # noqa: BLE001 - a malformed trusted set is a usage error
        return None
    return None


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
    bundle: dict[str, Any],
    *,
    trusted_keys: dict[str, Any],
    expected_issuer: str | None = None,
    as_of: datetime | None = None,
) -> Result:
    """Verify every hop in a bundle, oldest first.

    :param trusted_keys: client id -> JWK Set, supplied by the auditor. Required:
        a chain cannot be verified without knowing whose keys to trust.
    """
    result = Result()
    try:
        _verify(bundle, trusted_keys, expected_issuer, as_of, result)
    except _Stop:
        pass
    return result


def _verify(  # noqa: C901, PLR0912, PLR0915 - a verifier is a list of checks
    bundle: dict[str, Any],
    trusted_keys: dict[str, Any],
    expected_issuer: str | None,
    as_of: datetime | None,
    result: Result,
) -> None:
    version = bundle.get("version") if isinstance(bundle, dict) else None
    if version != 1:
        result.fail(f"unsupported bundle version {version!r}")
        raise _Stop
    if not trusted_keys:
        result.fail("no trusted keys supplied; a chain cannot be verified without a trust anchor")
        raise _Stop

    issuer = bundle.get("issuer")
    if expected_issuer is not None and issuer != expected_issuer:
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

    result.hops.append(
        {
            "jti": previous_jti,
            "role": "root",
            "client_id": expected_delegator,
            "subject": subject,
            "scope": sorted(previous_scope),
            "verified": True,
        }
    )

    for depth, hop in enumerate(hops[1:], start=1):
        jti = hop.get("jti")
        record: dict[str, Any] = {"jti": jti, "role": "delegated", "verified": False}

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

            kid = header.get("kid")
            key = _trusted_key(trusted_keys, delegator, kid if isinstance(kid, str) else "")
            if key is None:
                raise _HopFail(
                    f"no TRUSTED key for {delegator!r} kid {kid!r} — the bundle's own keys are "
                    "not used",
                    "no trusted key",
                )

            try:
                claims = pyjwt.decode(
                    raw,
                    key=key,
                    algorithms=["ES256", "RS256"],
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
            except pyjwt.InvalidTokenError as exc:
                raise _HopFail(
                    f"assertion signature does not verify ({exc})", "bad signature"
                ) from exc

            # Audience: the assertion must have been minted for *this* deployment.
            audience = claims.get("aud")
            aud_values = (
                {audience}
                if isinstance(audience, str)
                else {v for v in audience if isinstance(v, str)}
                if isinstance(audience, list)
                else set()
            )
            accepted = {issuer, f"{issuer}/token"} if isinstance(issuer, str) else set()
            if not aud_values & accepted:
                raise _HopFail(
                    f"assertion audience {sorted(aud_values)} does not name this issuer",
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
            if grant.get("to") != hop.get("client_id"):
                raise _HopFail(
                    f"assertion delegates to {grant.get('to')!r}, but the token was issued to "
                    f"{hop.get('client_id')!r}",
                    "delegatee mismatch",
                )

            if (grant.get("parent_hash") or None) != (previous_hash or None):
                raise _HopFail(
                    f"assertion is bound to parent hash {grant.get('parent_hash')!r}, but this "
                    f"chain's previous hash is {previous_hash!r}",
                    "parent hash mismatch",
                )

            # Lifetime sanity, which does not decay with time.
            iat, exp = claims.get("iat"), claims.get("exp")
            if not isinstance(iat, (int, float)) or not isinstance(exp, (int, float)):
                raise _HopFail("assertion iat/exp are not numeric", "bad times")
            if exp <= iat:
                raise _HopFail("assertion expires before it was issued", "bad times")
            if exp - iat > MAX_ASSERTION_LIFETIME_SECONDS:
                raise _HopFail(
                    f"assertion lifetime {int(exp - iat)}s exceeds the permitted "
                    f"{MAX_ASSERTION_LIFETIME_SECONDS}s",
                    "lifetime too long",
                )

            # Never skipped: every record was shown above to carry a usable time.
            reference = as_of or _parse_time(hop.get("issued_at"))
            if reference is None:
                raise _HopFail("no time to check the assertion against", "bad times")
            stamp = reference.timestamp()
            if not (iat <= stamp <= exp):
                raise _HopFail(
                    f"assertion was not valid at {reference.isoformat()} "
                    f"(valid {int(iat)}..{int(exp)})",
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


def _render(result: Result, bundle: dict[str, Any]) -> str:
    lines = [f"chain for {bundle.get('subject_jti')}  (issuer {bundle.get('issuer')})", ""]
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
    lines.append("")
    for warning in result.warnings:
        lines.append(f"  warning: {warning}")
    if result.warnings:
        lines.append("")
    if result.ok:
        lines.append("PASS - every hop is signed, with a key you supplied, by the party that")
        lines.append("       had to authorise it; every link recomputes; scope never widens.")
        lines.append("")
        lines.append("       Taken on the server's word, because no delegator signs them:")
        lines.append("       each token's audience and times, whether it was revoked, and")
        lines.append("       the scope of the first token.")
    else:
        lines.append("FAIL")
        for failure in result.failures:
            lines.append(f"  - {failure}")
    return "\n".join(lines)


def keys_from_registry(registry: Any) -> dict[str, Any]:
    """Turn a client registry document into the trusted-keys shape.

    The registry is the natural trust anchor: it is a file of public keys that a
    deployment already keeps under change control. Reading it here means an
    auditor needs nothing from the running server except the bundle itself.
    """
    clients = registry.get("clients") if isinstance(registry, dict) else None
    if not isinstance(clients, dict):
        raise ValueError("registry has no 'clients' object")
    trusted: dict[str, Any] = {}
    for client_id, entry in clients.items():
        jwks = entry.get("jwks") if isinstance(entry, dict) else None
        if isinstance(jwks, list) and jwks:
            trusted[client_id] = {"keys": jwks}
    return trusted


def main(argv: list[str] | None = None) -> int:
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
    parser.add_argument("--issuer", help="issuer the bundle must claim")
    parser.add_argument("--as-of", help="ISO time the chain is being audited as of")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    try:
        bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
        if args.keys:
            trusted = json.loads(args.keys.read_text(encoding="utf-8"))
        else:
            trusted = keys_from_registry(json.loads(args.registry.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"cannot read input: {exc}", file=sys.stderr)
        return 2

    as_of = _parse_time(args.as_of) if args.as_of else None
    if args.as_of and as_of is None:
        print(f"cannot parse --as-of {args.as_of!r}", file=sys.stderr)
        return 2

    result = verify_bundle(bundle, trusted_keys=trusted, expected_issuer=args.issuer, as_of=as_of)

    if args.json:
        print(
            json.dumps(
                {
                    "ok": result.ok,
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
