"""The three parties of the demos: each holds its own keypair.

Shared by ``demo.run_demo`` (in-process) and ``demo.live`` (real HTTP), so the
two cannot drift apart in how a client authenticates or signs a delegation.
"""

from __future__ import annotations

import base64
import json
import uuid
from datetime import UTC, datetime, timedelta

from joserfc import jwt as jose
from joserfc.jwk import ECKey

from sts.config import Settings

R1 = "https://api.local/inventory"
R2 = "https://api.local/orders"
R3 = "https://api.local/billing"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"  # noqa: S105


class Party:
    """A client with its own keypair, able to authenticate and to delegate."""

    def __init__(self, client_id: str, key: ECKey | None = None) -> None:
        self.client_id = client_id
        self.key = key or ECKey.generate_key("P-256", auto_kid=True)

    def private_jwk(self) -> dict:
        """The keypair, for a party that has to be restored in another process.

        Only the demos use this, and only for throwaway keys they generated."""
        return self.key.as_dict(private=True)

    @classmethod
    def restore(cls, client_id: str, private_jwk: dict) -> Party:
        return cls(client_id, ECKey.import_key(private_jwk))

    @property
    def kid(self) -> str:
        return self.key.thumbprint()

    def public_jwk(self) -> dict:
        return self.key.as_dict(private=False) | {
            "kid": self.kid,
            "use": "sig",
            "alg": "ES256",
        }

    def auth(self, settings: Settings) -> dict[str, str]:
        now = datetime.now(UTC)
        assertion = jose.encode(
            {"alg": "ES256", "kid": self.kid, "typ": "JWT"},
            {
                "iss": self.client_id,
                "sub": self.client_id,
                "aud": settings.issuer,
                "jti": str(uuid.uuid4()),
                "iat": int(now.timestamp()),
                "exp": int((now + timedelta(seconds=60)).timestamp()),
            },
            self.key,
        )
        return {"client_assertion_type": ASSERTION_TYPE, "client_assertion": assertion}

    def delegate(
        self,
        settings: Settings,
        *,
        to: str,
        subject: str,
        scope: str,
        parent_hash: str | None,
        token: str | None = None,
        resource: str | list[str] | None = None,
    ) -> str:
        """Sign a hop. ``token`` is the access token being delegated and
        ``resource`` every resource this authority may reach from here on; both
        are optional in the protocol, and a careful delegator sets both."""
        now = datetime.now(UTC)
        grant: dict = {"to": to, "scope": scope, "max_depth": 5}
        if parent_hash is not None:
            grant["parent_hash"] = parent_hash
        if token is not None:
            grant["token_jti"] = claims_of(token)["jti"]
        if resource is not None:
            grant["resource"] = resource
        return jose.encode(
            {"alg": "ES256", "kid": self.kid, "typ": "dlg+jwt"},
            {
                "iss": self.client_id,
                "sub": subject,
                "aud": settings.issuer,
                "jti": str(uuid.uuid4()),
                "iat": int(now.timestamp()),
                "exp": int((now + timedelta(seconds=120)).timestamp()),
                "dlg": grant,
            },
            self.key,
        )


def claims_of(token: str) -> dict:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
