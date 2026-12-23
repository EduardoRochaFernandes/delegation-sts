"""A throwaway Keycloak realm to compare this STS against.

Not a test module. It drives a real Keycloak over its Admin REST API and its
OpenID Connect endpoints, builds what the comparison needs, and removes it
afterwards. Nothing here is specific to this project's server.

It needs a running Keycloak and the credentials of an administrator, taken from
the environment and never written anywhere:

    STS_KEYCLOAK_URL             e.g. http://127.0.0.1:8089
    STS_KEYCLOAK_ADMIN           bootstrap admin username
    STS_KEYCLOAK_ADMIN_PASSWORD  bootstrap admin password

``docs/keycloak-comparison.md`` says how to start one.
"""

from __future__ import annotations

import base64
import html
import json
import os
import re
import secrets
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"  # noqa: S105
ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105
ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token"  # noqa: S105
SAML2 = "urn:ietf:params:oauth:token-type:saml2"  # noqa: S105
REDIRECT_URI = "http://127.0.0.1:9/callback"  # never contacted; only parsed

ENV_URL = "STS_KEYCLOAK_URL"
ENV_ADMIN = "STS_KEYCLOAK_ADMIN"
ENV_PASSWORD = "STS_KEYCLOAK_ADMIN_PASSWORD"  # noqa: S105 - the variable's name


def configured() -> bool:
    return all(os.environ.get(name) for name in (ENV_URL, ENV_ADMIN, ENV_PASSWORD))


def claims_of(token: str) -> dict[str, Any]:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


class KeycloakLab:
    """One realm, built for the comparison and deleted when done."""

    def __init__(self) -> None:
        self.base = os.environ[ENV_URL].rstrip("/")
        self.realm = "dsts-diff-" + secrets.token_hex(4)
        self.secrets: dict[str, str] = {}
        self.ids: dict[str, str] = {}
        self._user_password = secrets.token_urlsafe(16)
        self._http = httpx.Client(timeout=30.0)

        response = self._http.post(
            f"{self.base}/realms/master/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": os.environ[ENV_ADMIN],
                "password": os.environ[ENV_PASSWORD],
            },
        )
        response.raise_for_status()
        self._admin = {"Authorization": "Bearer " + response.json()["access_token"]}

        # Admin Permissions (fine-grained admin permissions v2) is what the
        # delegation feature consults to decide who may be named as an actor.
        self._admin_post(
            f"{self.base}/admin/realms",
            {"realm": self.realm, "enabled": True, "adminPermissionsEnabled": True},
        )
        self.version = self._http.get(f"{self.base}/admin/serverinfo", headers=self._admin).json()[
            "systemInfo"
        ]["version"]

    # --- administration -------------------------------------------------------

    @property
    def _admin_url(self) -> str:
        return f"{self.base}/admin/realms/{self.realm}"

    @property
    def token_endpoint(self) -> str:
        return f"{self.base}/realms/{self.realm}/protocol/openid-connect/token"

    def _admin_post(self, url: str, body: dict[str, Any]) -> httpx.Response:
        response = self._http.post(url, headers=self._admin, json=body)
        if response.status_code not in (200, 201, 204):
            raise RuntimeError(f"Keycloak refused {url}: {response.status_code} {response.text}")
        return response

    def add_client(
        self,
        client_id: str,
        *,
        audiences: tuple[str, ...] = (),
        token_exchange: bool = True,
        **overrides: Any,
    ) -> None:
        """A confidential client with a service account.

        ``audiences`` become audience mappers: in Keycloak a client may only ask
        for a target that its own configuration already makes available.
        """
        self.secrets[client_id] = secrets.token_urlsafe(24)
        representation: dict[str, Any] = {
            "clientId": client_id,
            "secret": self.secrets[client_id],
            "publicClient": False,
            "serviceAccountsEnabled": True,
            "standardFlowEnabled": False,
            "directAccessGrantsEnabled": False,
            "attributes": {"standard.token.exchange.enabled": str(token_exchange).lower()},
            "protocolMappers": [
                {
                    "name": f"audience-{audience}",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-audience-mapper",
                    "config": {
                        "included.client.audience": audience,
                        "access.token.claim": "true",
                        "id.token.claim": "false",
                    },
                }
                for audience in audiences
            ],
        }
        representation.update(overrides)
        response = self._admin_post(f"{self._admin_url}/clients", representation)
        self.ids[client_id] = response.headers["location"].rsplit("/", 1)[-1]

    def add_user(self, username: str) -> None:
        self._admin_post(
            f"{self._admin_url}/users",
            {
                "username": username,
                "enabled": True,
                "email": f"{username}@example.test",
                "emailVerified": True,
                "firstName": username.title(),
                "lastName": "Example",
                "credentials": [
                    {"type": "password", "value": self._user_password, "temporary": False}
                ],
            },
        )

    def allow_delegation_to(self, *actor_client_ids: str) -> None:
        """Grant the ``delegate`` permission over all users to these actors."""
        found = self._http.get(
            f"{self._admin_url}/clients",
            headers=self._admin,
            params={"clientId": "admin-permissions"},
        ).json()
        authz = f"{self._admin_url}/clients/{found[0]['id']}/authz/resource-server"
        policy = self._admin_post(
            f"{authz}/policy/client",
            {
                "name": "permitted-actors",
                "clients": [self.ids[c] for c in actor_client_ids],
                "logic": "POSITIVE",
            },
        ).json()
        self._admin_post(
            f"{authz}/permission/scope",
            {
                "name": "may-be-delegated-to",
                "resourceType": "Users",
                "scopes": ["delegate"],
                "policies": [policy["id"]],
            },
        )

    def close(self) -> None:
        try:
            self._http.delete(self._admin_url, headers=self._admin)
        finally:
            self._http.close()

    # --- what a client does ---------------------------------------------------

    def client_credentials(self, client_id: str) -> str:
        response = self._http.post(
            self.token_endpoint,
            data={
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": self.secrets[client_id],
            },
        )
        response.raise_for_status()
        return response.json()["access_token"]

    def exchange(self, client_id: str, **parameters: str | None) -> httpx.Response:
        """An RFC 8693 request. Pass ``None`` to leave a parameter out."""
        data: dict[str, str | None] = {
            "grant_type": TOKEN_EXCHANGE,
            "client_id": client_id,
            "client_secret": self.secrets[client_id],
            "subject_token_type": ACCESS_TOKEN,
        }
        data.update(parameters)
        return self._http.post(
            self.token_endpoint, data={k: v for k, v in data.items() if v is not None}
        )

    def login_with_consent(self, client_id: str, username: str, scope: str) -> str:
        """The authorization-code flow, with the login and consent forms submitted.

        Delegation in Keycloak starts from a user who consents on a screen, so
        there is no way to reach it without walking the browser flow.
        """
        # Keycloak marks its cookies Secure. A browser still returns them to a
        # loopback address over plain http; an HTTP library does not, so they
        # are carried by hand.
        jar: dict[str, str] = {}

        def send(method: str, url: str, **kwargs: Any) -> httpx.Response:
            cookie = "; ".join(f"{name}={value}" for name, value in jar.items())
            response = self._http.request(method, url, headers={"Cookie": cookie}, **kwargs)
            for raw in response.headers.get_list("set-cookie"):
                name, _, rest = raw.partition("=")
                value = rest.split(";", 1)[0]
                if value:
                    jar[name] = value
                else:
                    jar.pop(name, None)
            return response

        response = send(
            "GET",
            f"{self.base}/realms/{self.realm}/protocol/openid-connect/auth",
            params={
                "client_id": client_id,
                "response_type": "code",
                "scope": scope,
                "redirect_uri": REDIRECT_URI,
                "state": "differential",
            },
        )
        for _ in range(8):
            if response.status_code in (302, 303):
                location = response.headers["location"]
                if location.startswith(REDIRECT_URI):
                    query = parse_qs(urlparse(location).query)
                    if "code" not in query:
                        raise RuntimeError(f"login ended without a code: {query}")
                    token = self._http.post(
                        self.token_endpoint,
                        data={
                            "grant_type": "authorization_code",
                            "code": query["code"][0],
                            "redirect_uri": REDIRECT_URI,
                            "client_id": client_id,
                            "client_secret": self.secrets[client_id],
                        },
                    )
                    token.raise_for_status()
                    return token.json()["access_token"]
                response = send("GET", self._absolute(location))
                continue

            form = re.search(r'<form[^>]*action="([^"]+)"', response.text)
            if form is None:
                raise RuntimeError(f"unexpected page during login (HTTP {response.status_code})")
            action = self._absolute(html.unescape(form.group(1)))
            if 'name="password"' in response.text:
                fields = {"username": username, "password": self._user_password}
            else:
                # The consent screen: keep its hidden fields, press "Yes".
                fields = {"accept": "Yes"}
                for tag in re.findall(r"<input[^>]*>", response.text):
                    name = re.search(r'name="([^"]*)"', tag)
                    value = re.search(r'value="([^"]*)"', tag)
                    if name and 'type="hidden"' in tag:
                        fields[name.group(1)] = html.unescape(value.group(1)) if value else ""
            response = send("POST", action, data=fields)
        raise RuntimeError("login did not complete")

    def _absolute(self, url: str) -> str:
        return url if url.startswith("http") else self.base + url
