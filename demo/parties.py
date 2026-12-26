"""The three parties of the demos: each holds its own keypair.

Shared by ``demo.run_demo`` (in-process) and ``demo.live`` (real HTTP), so the
two cannot drift apart in how a client authenticates or signs a delegation.
"""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from joserfc import jwt as jose
from joserfc.jwk import ECKey

from sts.config import Settings

R1 = "https://api.local/inventory"
R2 = "https://api.local/orders"
R3 = "https://api.local/billing"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"  # noqa: S105


class Party:
    """A client with its own keypair, able to authenticate and to delegate.

    It holds a second key as well, for DPoP: the tokens it is issued are bound
    to that key, and only a request signed with it can use them.
    """

    def __init__(
        self, client_id: str, key: ECKey | None = None, dpop_key: ECKey | None = None
    ) -> None:
        self.client_id = client_id
        self.key = key or ECKey.generate_key("P-256", auto_kid=True)
        self.dpop_key = dpop_key or ECKey.generate_key("P-256")

    def private_jwk(self) -> dict[str, Any]:
        """Both keypairs, for a party that has to be restored in another process.

        Only the demos use this, and only for throwaway keys they generated."""
        return {"auth": self.key.as_dict(private=True), "dpop": self.dpop_key.as_dict(private=True)}

    @classmethod
    def restore(cls, client_id: str, stored: dict[str, Any]) -> Party:
        return cls(client_id, ECKey.import_key(stored["auth"]), ECKey.import_key(stored["dpop"]))

    def proof(self, method: str, url: str, *, token: str | None = None) -> str:
        """A DPoP proof (RFC 9449) for one request: this method, this address,
        now. With ``token``, for using that token at a resource server."""
        claims = {
            "jti": str(uuid.uuid4()),
            "htm": method,
            "htu": url,
            "iat": int(datetime.now(UTC).timestamp()),
        }
        if token is not None:
            digest = hashlib.sha256(token.encode("ascii")).digest()
            claims["ath"] = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        return jose.encode(
            {"typ": "dpop+jwt", "alg": "ES256", "jwk": self.dpop_key.as_dict(private=False)},
            claims,
            self.dpop_key,
        )

    def dpop(self, settings: Settings) -> dict[str, str]:
        """The header that makes a token request a DPoP one."""
        return {"DPoP": self.proof("POST", settings.token_endpoint)}

    @property
    def kid(self) -> str:
        return self.key.thumbprint()

    def public_jwk(self) -> dict[str, Any]:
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
        grant: dict[str, Any] = {"to": to, "scope": scope, "max_depth": 5}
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


def claims_of(token: str) -> dict[str, Any]:
    payload = token.split(".")[1]
    claims: dict[str, Any] = json.loads(
        base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
    )
    return claims
