"""Evidence bundles: everything needed to check a chain without this server.

A bundle is plain JSON holding the token records along one chain, the delegation
assertions that authorised each hop, and the public keys needed to verify them.
Hand it to ``verifier/verify_chain.py`` and the chain can be checked on a
different machine, by a different library, with the STS switched off.

The bundle deliberately contains **no access tokens** — only their records. An
auditor needs to know what was authorised, not to be handed working credentials.
The verifier can also check a record against the token the service signed for
it, and that token is supplied separately, by whoever holds it (ADR 0010).
"""

from __future__ import annotations

from typing import Any

from .clients import ClientRegistry
from .config import Settings
from .delegation import AssertionStore
from .tokens import IssuedToken, TokenStore


def trusted_keys_from_registry(registry: ClientRegistry) -> dict[str, Any]:
    """Export every client's public keys as a trusted-keys file.

    A convenience for the demo and the tests. **In reality an auditor does not get
    these from the server they are auditing** — that would be the circularity the
    verifier exists to avoid. They come from the registry under change control,
    from each client directly, or from a key transparency log. This function just
    saves the demo from inventing a distribution mechanism.
    """
    out: dict[str, Any] = {}
    for client_id in registry.client_ids():
        client = registry.get(client_id)
        if client is None:
            continue
        keys = []
        for key in client.jwks.keys:
            jwk = key.as_dict(private=False)
            jwk["kid"] = key.kid
            keys.append(jwk)
        out[client_id] = {"keys": keys}
    return out


def chain_records(store: TokenStore, jti: str) -> list[IssuedToken]:
    """The records from the given token back to the root, newest first."""
    out: list[IssuedToken] = []
    seen: set[str] = set()
    current = store.get(jti)
    while current is not None and current.jti not in seen:
        seen.add(current.jti)
        out.append(current)
        current = store.get(current.parent_jti) if current.parent_jti else None
    return out


def build_bundle(
    jti: str,
    *,
    store: TokenStore,
    assertion_store: AssertionStore,
    registry: ClientRegistry,
    settings: Settings,
) -> dict[str, Any]:
    """Assemble the evidence for one chain."""
    records = chain_records(store, jti)
    if not records:
        raise KeyError(f"no token recorded for jti {jti!r}")

    hops: list[dict[str, Any]] = []
    for record in records:
        entry: dict[str, Any] = {
            "jti": record.jti,
            "parent_jti": record.parent_jti,
            "client_id": record.client_id,
            "subject": record.subject,
            "audience": record.audience,
            "scope": sorted(record.scope),
            "act": record.act_chain,
            "chain_hash": record.chain_hash,
            # The DPoP key the token is bound to, or null for a bearer token.
            "cnf_jkt": record.dpop_jkt,
            "issued_at": record.issued_at.isoformat(),
            "expires_at": record.expires_at.isoformat(),
            "revoked_at": record.revoked_at.isoformat() if record.revoked_at else None,
        }
        if record.chain_hash:
            assertion = assertion_store.get(record.chain_hash)
            entry["assertion"] = assertion.raw if assertion else None
        hops.append(entry)

    # Only the keys of clients that appear in the chain, so the bundle does not
    # become a copy of the whole registry.
    involved = {r.client_id for r in records} | {r.subject for r in records}
    for record in records:
        if record.chain_hash:
            assertion = assertion_store.get(record.chain_hash)
            if assertion:
                involved.add(assertion.delegator)

    keys: dict[str, Any] = {}
    for client_id in sorted(involved):
        client = registry.get(client_id)
        if client is not None:
            keys[client_id] = {"keys": [k.as_dict(private=False) for k in client.jwks.keys]}
            for jwk, key in zip(keys[client_id]["keys"], client.jwks.keys, strict=False):
                jwk["kid"] = key.kid

    return {
        "version": 1,
        "issuer": settings.issuer,
        "subject_jti": jti,
        # Newest first, matching the chain walk.
        "hops": hops,
        "client_keys": keys,
    }
