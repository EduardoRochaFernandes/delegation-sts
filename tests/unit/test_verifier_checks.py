"""One test per verifier check, each able to fail for only one reason.

Review 0005 found that most of the verifier's checks had no test: mutating them
away left the suite green. The cause was the same as in every earlier phase —
the tests broke a *genuine* bundle in ways that tripped an earlier check, so the
target check was never reached. Swapping in a different key, for example, is
caught by "no trusted key" long before the delegator check runs.

So these build a **synthetic bundle that is correct in every respect**, from real
keys, and then break exactly one property. Each test is named for the check it
exercises, and each mutation of that check fails this test and (ideally) only
this test.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from joserfc import jwt as jose
from joserfc.jwk import ECKey

from verifier.verify_chain import _link_hash, verify_bundle

ISSUER = "https://sts.example.com"
SUBJECT = "agent"
R1 = "https://api.example.com/one"
R2 = "https://api.example.com/two"


class Signer:
    def __init__(self, client_id: str) -> None:
        self.client_id = client_id
        self.key = ECKey.generate_key("P-256", auto_kid=True)

    @property
    def kid(self) -> str:
        return self.key.thumbprint()

    def jwks(self) -> dict[str, Any]:
        return {"keys": [self.key.as_dict(private=False) | {"kid": self.kid}]}

    def sign(self, claims: dict[str, Any], header: dict[str, Any] | None = None) -> str:
        head = {"alg": "ES256", "kid": self.kid, "typ": "dlg+jwt"}
        head.update(header or {})
        return jose.encode(head, claims, self.key)


def _assertion(
    signer: Signer,
    *,
    to: str,
    subject: str = SUBJECT,
    scope: str = "read",
    parent_hash: str | None = None,
    max_depth: int = 5,
    aud: str | None = None,
    issued: datetime | None = None,
    lifetime: int = 120,
    header: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
) -> str:
    issued = issued or datetime.now(UTC)
    grant: dict[str, Any] = {"to": to, "scope": scope, "max_depth": max_depth}
    if parent_hash is not None:
        grant["parent_hash"] = parent_hash
    claims: dict[str, Any] = {
        "iss": signer.client_id,
        "sub": subject,
        "aud": aud if aud is not None else ISSUER,
        "jti": str(uuid.uuid4()),
        "iat": int(issued.timestamp()),
        "exp": int((issued + timedelta(seconds=lifetime)).timestamp()),
        "dlg": grant,
    }
    claims.update(extra or {})
    return signer.sign(claims, header)


def build(**overrides: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """A correct two-hop bundle, plus the trusted keys for it.

    ``overrides`` tweak exactly one thing. Anything not overridden stays valid, so
    a failure can only come from the property under test.
    """
    agent = Signer(SUBJECT)
    service = Signer("frontend")
    issued = overrides.get("issued", datetime.now(UTC))

    hop_assertion = overrides.get("assertion") or _assertion(
        agent,
        to=overrides.get("grant_to", "frontend"),
        subject=overrides.get("grant_subject", SUBJECT),
        scope=overrides.get("grant_scope", "read"),
        parent_hash=overrides.get("grant_parent_hash"),
        max_depth=overrides.get("grant_max_depth", 5),
        aud=overrides.get("grant_aud"),
        issued=issued,
        lifetime=overrides.get("grant_lifetime", 120),
        header=overrides.get("grant_header"),
    )
    chain_hash = overrides.get("chain_hash", _link_hash(None, hop_assertion))

    root = {
        "jti": "root",
        "parent_jti": overrides.get("root_parent_jti"),
        "client_id": overrides.get("root_client_id", SUBJECT),
        "subject": SUBJECT,
        "audience": R1,
        "scope": overrides.get("root_scope", ["read"]),
        "act": None,
        "chain_hash": overrides.get("root_chain_hash"),
        "assertion": overrides.get("root_assertion"),
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(seconds=300)).isoformat(),
        "revoked_at": None,
    }
    hop = {
        "jti": "hop1",
        "parent_jti": overrides.get("hop_parent_jti", "root"),
        "client_id": overrides.get("hop_client_id", "frontend"),
        "subject": overrides.get("hop_subject", SUBJECT),
        "audience": R2,
        "scope": overrides.get("hop_scope", ["read"]),
        "act": overrides.get("hop_act", {"sub": "frontend"}),
        "chain_hash": chain_hash,
        "assertion": hop_assertion,
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(seconds=300)).isoformat(),
        "revoked_at": None,
    }
    bundle = {
        "version": 1,
        "issuer": overrides.get("issuer", ISSUER),
        "subject_jti": "hop1",
        "hops": [hop, root],  # newest first
        "client_keys": overrides.get("bundle_keys", {SUBJECT: agent.jwks()}),
    }
    trusted = overrides.get("trusted_keys", {SUBJECT: agent.jwks(), "frontend": service.jwks()})
    return bundle, trusted


def _verify(bundle, trusted, **kwargs):
    kwargs.setdefault("expected_issuer", ISSUER)
    return verify_bundle(bundle, trusted_keys=trusted, **kwargs)


# --- the control --------------------------------------------------------------


def test_the_synthetic_bundle_is_valid() -> None:
    """Without this, every test below could pass by rejecting everything."""
    bundle, trusted = build()

    result = _verify(bundle, trusted)

    assert result.ok is True, result.failures
    assert [h["role"] for h in result.hops] == ["root", "delegated"]


# --- one test per check ----------------------------------------------------------


def test_check_trust_anchor_required() -> None:
    bundle, _ = build()
    assert _verify(bundle, {}).ok is False


def test_check_the_bundles_own_keys_are_not_used() -> None:
    """The bundle carries the right key; the trusted set does not have it."""
    bundle, _ = build()

    result = _verify(bundle, {"frontend": Signer("x").jwks()})

    assert result.ok is False
    assert any("TRUSTED key" in f for f in result.failures), result.failures


def test_check_issuer_matches_when_expected() -> None:
    bundle, trusted = build()
    assert _verify(bundle, trusted, expected_issuer="https://elsewhere").ok is False
    assert _verify(bundle, trusted, expected_issuer=ISSUER).ok is True


def test_check_assertion_audience() -> None:
    """An assertion minted for a different deployment must not verify here."""
    bundle, trusted = build(grant_aud="https://another-sts.example.com/token")

    result = _verify(bundle, trusted)

    assert result.ok is False
    assert any("audience" in f for f in result.failures), result.failures


def test_check_the_delegator_is_the_one_the_chain_requires() -> None:
    """Signed by a trusted, registered client — but not the one that had to sign.

    The signer here *is* in the trusted set, so "no trusted key" cannot be what
    refuses it; only the delegator check can.
    """
    impostor = Signer("frontend")  # trusted, but the root client is `agent`
    bundle, trusted = build(assertion=_assertion(impostor, to="frontend"))
    trusted["frontend"] = impostor.jwks()
    bundle["hops"][0]["chain_hash"] = _link_hash(None, bundle["hops"][0]["assertion"])

    result = _verify(bundle, trusted)

    assert result.ok is False
    assert any("had to be authorised by" in f for f in result.failures), result.failures


def test_check_the_assertion_subject() -> None:
    bundle, trusted = build(grant_subject="someone-else")

    result = _verify(bundle, trusted)

    assert result.ok is False
    assert any("not the chain's subject" in f for f in result.failures), result.failures


def test_check_the_record_subject() -> None:
    bundle, trusted = build(hop_subject="someone-else")
    assert _verify(bundle, trusted).ok is False


def test_check_the_delegatee() -> None:
    bundle, trusted = build(grant_to="somebody-else")

    result = _verify(bundle, trusted)

    assert result.ok is False
    assert any("delegates to" in f for f in result.failures), result.failures


def test_check_the_parent_hash_binding() -> None:
    """The assertion claims a parent hash; the chain's previous hash is None."""
    bundle, trusted = build(grant_parent_hash="a" * 43)

    result = _verify(bundle, trusted)

    assert result.ok is False
    assert any("parent hash" in f for f in result.failures), result.failures


def test_check_the_parent_jti_link() -> None:
    bundle, trusted = build(hop_parent_jti="a-different-token")

    result = _verify(bundle, trusted)

    assert result.ok is False
    assert any("parent" in f for f in result.failures), result.failures


def test_check_the_act_chain_matches_the_hops() -> None:
    bundle, trusted = build(hop_act={"sub": "someone-else"})

    result = _verify(bundle, trusted)

    assert result.ok is False
    assert any("act" in f for f in result.failures), result.failures


def test_check_the_assertion_type() -> None:
    bundle, trusted = build(grant_header={"typ": "at+jwt"})

    result = _verify(bundle, trusted)

    assert result.ok is False
    assert any("typ" in f for f in result.failures), result.failures


def test_check_the_chain_hash_recomputes() -> None:
    bundle, trusted = build(chain_hash="z" * 43)

    result = _verify(bundle, trusted)

    assert result.ok is False
    assert any("altered" in f for f in result.failures), result.failures


def test_check_scope_within_what_was_delegated() -> None:
    """The delegation grants `read`; the token claims `read write`."""
    bundle, trusted = build(hop_scope=["read", "write"], root_scope=["read", "write"])

    result = _verify(bundle, trusted)

    assert result.ok is False
    assert any("beyond" in f for f in result.failures), result.failures


def test_check_scope_narrows_against_the_previous_hop() -> None:
    """The grant permits `read write`, but the previous hop only held `read`."""
    bundle, trusted = build(
        grant_scope="read write", hop_scope=["read", "write"], root_scope=["read"]
    )

    result = _verify(bundle, trusted)

    assert result.ok is False
    assert any("may only narrow" in f for f in result.failures), result.failures


def test_check_the_assertion_lifetime_bound() -> None:
    bundle, trusted = build(grant_lifetime=86_400)

    result = _verify(bundle, trusted)

    assert result.ok is False
    assert any("lifetime" in f for f in result.failures), result.failures


def test_check_the_assertion_was_valid_when_the_token_was_issued() -> None:
    """The assertion expired before the hop record says the token was issued."""
    issued = datetime.now(UTC)
    stale = _assertion(Signer(SUBJECT), to="frontend", issued=issued - timedelta(hours=1))
    bundle, trusted = build()
    bundle["hops"][0]["assertion"] = stale
    bundle["hops"][0]["chain_hash"] = _link_hash(None, stale)
    result = _verify(bundle, trusted)

    assert result.ok is False


def test_check_the_depth_ceiling() -> None:
    """A grant permitting zero further hops cannot authorise this one."""
    bundle, trusted = build(grant_max_depth=0)

    result = _verify(bundle, trusted)

    assert result.ok is False


def test_check_the_root_carries_no_chain_hash() -> None:
    bundle, trusted = build(root_chain_hash="a" * 43)
    assert _verify(bundle, trusted).ok is False


def test_check_the_root_claims_no_parent() -> None:
    bundle, trusted = build(root_parent_jti="something")
    assert _verify(bundle, trusted).ok is False


def test_check_an_as_of_time_inside_validity_passes() -> None:
    issued = datetime.now(UTC)
    bundle, trusted = build(issued=issued)

    assert _verify(bundle, trusted, as_of=issued + timedelta(seconds=30)).ok is True
    assert _verify(bundle, trusted, as_of=issued + timedelta(days=1)).ok is False


@pytest.mark.parametrize(
    "assertion", ["", "not.a.jwt", "a.b", "....", None, 12, {"x": 1}, "ü" * 10]
)
def test_check_garbage_assertions_do_not_crash(assertion) -> None:
    bundle, trusted = build()
    bundle["hops"][0]["assertion"] = assertion

    result = _verify(bundle, trusted)

    assert result.ok is False


def test_check_the_depth_ceiling_with_a_real_chain() -> None:
    """Mutation killed: dropping `depth > depth_ceiling`.

    The earlier depth test used `max_depth=0`, which the sanity check refuses
    first, so the ceiling itself was never reached. This builds a genuine
    two-hop chain whose first assertion permits only one hop.
    """
    agent = Signer(SUBJECT)
    first = Signer("one")
    second = Signer("two")

    hop1 = _assertion(agent, to="one", scope="read", max_depth=1)
    chain1 = _link_hash(None, hop1)
    hop2 = _assertion(first, to="two", scope="read", parent_hash=chain1, max_depth=5)
    chain2 = _link_hash(chain1, hop2)

    issued = datetime.now(UTC)
    stamp = issued.isoformat()
    expires = (issued + timedelta(seconds=300)).isoformat()

    def record(jti, parent, client, act, chain, assertion):
        return {
            "jti": jti,
            "parent_jti": parent,
            "client_id": client,
            "subject": SUBJECT,
            "audience": R2,
            "scope": ["read"],
            "act": act,
            "chain_hash": chain,
            "assertion": assertion,
            "issued_at": stamp,
            "expires_at": expires,
            "revoked_at": None,
        }

    bundle = {
        "version": 1,
        "issuer": ISSUER,
        "subject_jti": "h2",
        "hops": [
            record("h2", "h1", "two", {"sub": "two", "act": {"sub": "one"}}, chain2, hop2),
            record("h1", "root", "one", {"sub": "one"}, chain1, hop1),
            record("root", None, SUBJECT, None, None, None),
        ],
        "client_keys": {},
    }
    trusted = {SUBJECT: agent.jwks(), "one": first.jwks(), "two": second.jwks()}

    result = verify_bundle(bundle, trusted_keys=trusted, expected_issuer=ISSUER)

    assert result.ok is False
    assert any("hops deep" in f or "permitted by" in f for f in result.failures), result.failures


def test_the_same_chain_verifies_when_the_cap_allows_it() -> None:
    """The control for the test above: only the cap should be refusing it."""
    agent = Signer(SUBJECT)
    first = Signer("one")
    second = Signer("two")

    hop1 = _assertion(agent, to="one", scope="read", max_depth=5)
    chain1 = _link_hash(None, hop1)
    hop2 = _assertion(first, to="two", scope="read", parent_hash=chain1, max_depth=5)
    chain2 = _link_hash(chain1, hop2)

    issued = datetime.now(UTC)
    stamp = issued.isoformat()
    expires = (issued + timedelta(seconds=300)).isoformat()

    def record(jti, parent, client, act, chain, assertion):
        return {
            "jti": jti,
            "parent_jti": parent,
            "client_id": client,
            "subject": SUBJECT,
            "audience": R2,
            "scope": ["read"],
            "act": act,
            "chain_hash": chain,
            "assertion": assertion,
            "issued_at": stamp,
            "expires_at": expires,
            "revoked_at": None,
        }

    bundle = {
        "version": 1,
        "issuer": ISSUER,
        "subject_jti": "h2",
        "hops": [
            record("h2", "h1", "two", {"sub": "two", "act": {"sub": "one"}}, chain2, hop2),
            record("h1", "root", "one", {"sub": "one"}, chain1, hop1),
            record("root", None, SUBJECT, None, None, None),
        ],
        "client_keys": {},
    }
    trusted = {SUBJECT: agent.jwks(), "one": first.jwks(), "two": second.jwks()}

    result = verify_bundle(bundle, trusted_keys=trusted, expected_issuer=ISSUER)

    assert result.ok is True, result.failures
