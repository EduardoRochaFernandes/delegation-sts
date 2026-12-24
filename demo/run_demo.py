"""The five-minute demo, as a script.

Builds a delegation chain of three parties (two hops) in-process, exports an evidence bundle,
verifies it offline, then tampers with one stored assertion and verifies again.
The second run must fail and name the broken link.

    .venv/Scripts/python.exe -m demo.run_demo
"""

from __future__ import annotations

import base64
import json
import sys
import tempfile
import warnings
from datetime import datetime, timedelta
from pathlib import Path

from demo.parties import R1, R2, R3, Party, claims_of
from demo.resource_server import Refused, check_request
from sts.app import create_app
from sts.clients import ClientRegistry
from sts.config import TOKEN_EXCHANGE_GRANT, Settings
from sts.delegation import AssertionStore
from sts.evidence import build_bundle, trusted_keys_from_registry
from sts.metadata import ACCESS_TOKEN_TYPE
from sts.replay import JtiCache
from sts.tokens import TokenStore
from verifier.verify_chain import verify_bundle


def main() -> int:
    # The in-process test client announces a deprecation of its own HTTP backend
    # when imported; at the top of a demo that is noise about something else.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        from fastapi.testclient import TestClient

    settings = Settings(issuer="http://localhost:8000", resource_audiences=(R1, R2, R3))
    agent, frontend, backend = Party("agent"), Party("frontend"), Party("backend")
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                "agent": {
                    "name": "Reconciliation agent",
                    "kind": "agent",
                    "allowed_scopes": ["inventory.read", "inventory.write"],
                    "max_delegation_depth": 0,
                    "dpop_bound_access_tokens": True,
                    "jwks": [agent.public_jwk()],
                },
                "frontend": {
                    "name": "Inventory API",
                    "kind": "service",
                    "allowed_scopes": ["inventory.read", "inventory.write"],
                    "max_delegation_depth": 4,
                    "serves_audiences": [R1],
                    "dpop_bound_access_tokens": True,
                    "jwks": [frontend.public_jwk()],
                },
                "backend": {
                    "name": "Orders service",
                    "kind": "service",
                    "allowed_scopes": ["inventory.read"],
                    "max_delegation_depth": 4,
                    "serves_audiences": [R2],
                    "dpop_bound_access_tokens": True,
                    "jwks": [backend.public_jwk()],
                },
            }
        }
    )
    tokens, assertions = TokenStore(), AssertionStore()
    http = TestClient(
        create_app(
            settings=settings,
            registry=registry,
            jti_cache=JtiCache(),
            token_store=tokens,
            assertion_store=assertions,
        )
    )

    print("=" * 72)
    print("1. No shared secrets. Each party holds its own keypair.")
    for party in (agent, frontend, backend):
        print(f"     {party.client_id:9} kid {party.kid[:16]}...")

    print("\n2. The agent obtains a token for the inventory API.")
    body = agent.auth(settings) | {"grant_type": "client_credentials", "resource": R1}
    t1 = http.post("/token", data=body, headers=agent.dpop(settings)).json()["access_token"]
    c1 = claims_of(t1)
    print(f"     sub={c1['sub']}  act={c1.get('act')}  scope={c1.get('scope')}")

    print("\n3. Exchange WITHOUT a hop proof - must be refused.")
    body = frontend.auth(settings) | {
        "grant_type": TOKEN_EXCHANGE_GRANT,
        "subject_token": t1,
        "subject_token_type": ACCESS_TOKEN_TYPE,
        "resource": R2,
    }
    r = http.post("/token", data=body, headers=frontend.dpop(settings))
    print(f"     -> {r.status_code} {r.json().get('error')}")

    print("\n4. The agent signs a delegation to the inventory API, which presents it.")
    hop1 = agent.delegate(
        settings,
        to="frontend",
        subject="agent",
        scope="inventory.read",
        parent_hash=None,
        token=t1,
        # Everywhere this authority may ever go, not only the next stop: a
        # later delegator can narrow the list and cannot add to it.
        resource=[R2, R3],
    )
    body = frontend.auth(settings) | {
        "grant_type": TOKEN_EXCHANGE_GRANT,
        "subject_token": t1,
        "subject_token_type": ACCESS_TOKEN_TYPE,
        "resource": R2,
        "delegation_assertion": hop1,
    }
    t2 = http.post("/token", data=body, headers=frontend.dpop(settings)).json()["access_token"]
    c2 = claims_of(t2)
    print(f"     sub={c2['sub']}  act={c2['act']}  chain_hash={c2['chain_hash'][:20]}...")

    print("\n5. The inventory API delegates onward to the orders service.")
    hop2 = frontend.delegate(
        settings,
        to="backend",
        subject="agent",
        scope="inventory.read",
        parent_hash=c2["chain_hash"],
        token=t2,
        resource=R3,
    )
    body = backend.auth(settings) | {
        "grant_type": TOKEN_EXCHANGE_GRANT,
        "subject_token": t2,
        "subject_token_type": ACCESS_TOKEN_TYPE,
        "resource": R3,
        "delegation_assertion": hop2,
    }
    t3 = http.post("/token", data=body, headers=backend.dpop(settings)).json()["access_token"]
    c3 = claims_of(t3)
    print(f"     sub={c3['sub']}  act={json.dumps(c3['act'])}")

    print("\n6. Export the evidence and verify it OFFLINE (PyJWT, keys supplied by")
    print("   the auditor, not by the bundle).")
    bundle = build_bundle(
        c3["jti"],
        store=tokens,
        assertion_store=assertions,
        registry=registry,
        settings=settings,
    )
    out = Path(tempfile.gettempdir()) / "delegation-evidence.json"
    out.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    # The auditor's own copy of the keys. Passing the bundle's own keys would be
    # circular -- that was review 0005's critical finding.
    trusted = trusted_keys_from_registry(registry)
    # The service's public keys, as an auditor would fetch them, and the newest
    # token, as the backend that received it holds it. With both, the verifier
    # can check the record against what the service itself signed.
    server_keys = http.get("/jwks.json").json()
    result = verify_bundle(
        bundle,
        trusted_keys=trusted,
        expected_issuer=settings.issuer,
        tokens=[t3],
        server_keys=server_keys,
    )
    for hop in result.hops:
        if hop["role"] == "root":
            print(f"     [0] ok   {hop['client_id']} obtained a token for {hop['subject']}")
        else:
            print(f"         ok   {hop['delegator']} -> {hop['delegatee']}  scope={hop['scope']}")
    print(f"     => {'PASS' if result.ok else 'FAIL'}")
    if result.bound:
        print("     and the service signed a token naming this exact chain")
    print(f"     bundle written to {out}")

    print("\n7. Tamper with one stored assertion and verify again.")
    tampered = json.loads(json.dumps(bundle))
    victim = tampered["hops"][1]
    header, payload, signature = victim["assertion"].split(".")
    forged_claims = claims_of(victim["assertion"])
    forged_claims["dlg"]["scope"] = "inventory.read inventory.write"
    forged_payload = (
        base64.urlsafe_b64encode(json.dumps(forged_claims).encode()).rstrip(b"=").decode()
    )
    victim["assertion"] = f"{header}.{forged_payload}.{signature}"
    bad = verify_bundle(tampered, trusted_keys=trusted, expected_issuer=settings.issuer)
    print(f"     => {'PASS' if bad.ok else 'FAIL'}")
    for failure in bad.failures:
        print(f"     {failure}")

    print("\n8. A bundle forged from scratch, with the attacker's own key:")
    forger = Party("victim-agent")
    forged_hop = forger.delegate(
        settings, to="evil", subject="victim-agent", scope="admin delete", parent_hash=None
    )
    from verifier.verify_chain import _link_hash

    forged_bundle = {
        "version": 1,
        "issuer": settings.issuer,
        "subject_jti": "forged",
        "hops": [
            {
                "jti": "forged",
                "parent_jti": "forged-root",
                "client_id": "evil",
                "subject": "victim-agent",
                "audience": R3,
                "scope": ["admin", "delete"],
                "act": {"sub": "evil"},
                "chain_hash": _link_hash(None, forged_hop),
                "assertion": forged_hop,
                "issued_at": claims_of(t3)["iat"] and bundle["hops"][0]["issued_at"],
                "expires_at": bundle["hops"][0]["expires_at"],
                "revoked_at": None,
            },
            {
                "jti": "forged-root",
                "parent_jti": None,
                "client_id": "victim-agent",
                "subject": "victim-agent",
                "audience": R3,
                "scope": ["admin", "delete"],
                "act": None,
                "chain_hash": None,
                "assertion": None,
                "issued_at": bundle["hops"][0]["issued_at"],
                "expires_at": bundle["hops"][0]["expires_at"],
                "revoked_at": None,
            },
        ],
        "client_keys": {"victim-agent": {"keys": [forger.public_jwk()]}},
    }
    forged_result = verify_bundle(
        forged_bundle, trusted_keys=trusted, expected_issuer=settings.issuer
    )
    print(f"     => {'PASS' if forged_result.ok else 'FAIL'}")
    for failure in forged_result.failures:
        print(f"     {failure}")

    print("\n9. A record's audience rewritten by hand, every signature left alone:")
    elsewhere = json.loads(json.dumps(bundle))
    elsewhere["hops"][0]["audience"] = "https://api.example.com/payments"
    readdressed = verify_bundle(elsewhere, trusted_keys=trusted, expected_issuer=settings.issuer)
    print(
        f"     => {'PASS' if readdressed.ok else 'FAIL'}  (the delegator signed where it could go)"
    )
    for failure in readdressed.failures:
        print(f"     {failure}")

    print("\n10. A record's expiry moved two minutes earlier, which no delegator signs:")
    rewritten = json.loads(json.dumps(bundle))
    ends = datetime.fromisoformat(rewritten["hops"][0]["expires_at"]) - timedelta(seconds=120)
    rewritten["hops"][0]["expires_at"] = ends.isoformat()
    unnoticed = verify_bundle(rewritten, trusted_keys=trusted, expected_issuer=settings.issuer)
    noticed = verify_bundle(
        rewritten,
        trusted_keys=trusted,
        expected_issuer=settings.issuer,
        tokens=[t3],
        server_keys=server_keys,
    )
    print(
        f"     without the token      => {'PASS' if unnoticed.ok else 'FAIL'}"
        "  (nothing else in the bundle contradicts it)"
    )
    print(f"     with the service's token => {'PASS' if noticed.ok else 'FAIL'}")
    for failure in noticed.failures:
        print(f"     {failure}")

    print("\n11. The newest token, used at the billing service (RFC 9449):")
    url = f"{R3}/invoices"
    seen: set[str] = set()

    def attempt(authorization: str, dpop: str | None) -> str:
        try:
            check_request(
                authorization=authorization,
                dpop=dpop,
                method="GET",
                url=url,
                service_keys=server_keys,
                issuer=settings.issuer,
                audience=R3,
                seen_proofs=seen,
            )
        except Refused as refused:
            return f"refused - {refused.reason}"
        return "let in"

    thief = Party("someone-who-copied-the-token")
    holder = attempt(f"DPoP {t3}", backend.proof("GET", url, token=t3))
    as_bearer = attempt(f"Bearer {t3}", None)
    other_key = attempt(f"DPoP {t3}", thief.proof("GET", url, token=t3))
    print(f"     by the backend, with a proof from its key     => {holder}")
    print(f"     a copy, sent as a bearer token                => {as_bearer}")
    print(f"     a copy, with a proof from somebody else's key => {other_key}")
    sender_constrained = (
        holder == "let in" and as_bearer.startswith("refused") and other_key.startswith("refused")
    )

    print("\n12. What this does NOT prove:")
    print("     What any of these tokens was used for, or whether one was revoked:")
    print("     nobody signs that. And the service's key is the service: whoever holds")
    print("     it can sign a token for any chain the delegators' signatures allow.")
    print("     What they cannot do is forge a delegator's signature -- and both sets")
    print("     of keys above came from the auditor, not from the bundle.")
    print("=" * 72)

    return (
        0
        if (
            result.ok
            and result.bound
            and not bad.ok
            and not forged_result.ok
            and not readdressed.ok
            and sender_constrained
            and unnoticed.ok
            and not noticed.ok
        )
        else 1
    )


if __name__ == "__main__":
    sys.exit(main())
