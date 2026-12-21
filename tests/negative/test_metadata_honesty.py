"""Every URL the server advertises must actually be served.

Advertising a ``token_endpoint`` that 404s is worse than advertising none: a
client treats the server as usable and fails at the worst moment.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sts.app import METADATA_PATH

pytestmark = pytest.mark.negative

#: Metadata members that hold a URL this server is responsible for.
_URL_MEMBERS = (
    "jwks_uri",
    "token_endpoint",
    "introspection_endpoint",
    "revocation_endpoint",
    "authorization_endpoint",
    "registration_endpoint",
    "device_authorization_endpoint",
)


def test_every_advertised_url_resolves(client: TestClient, settings) -> None:
    doc = client.get(METADATA_PATH).json()

    advertised = {m: doc[m] for m in _URL_MEMBERS if m in doc}
    assert advertised, "expected at least jwks_uri to be advertised"

    for member, url in advertised.items():
        assert url.startswith(settings.issuer), f"{member} is not under the issuer: {url}"
        path = url[len(settings.issuer) :] or "/"
        response = client.get(path)
        assert response.status_code != 404, (
            f"metadata advertises {member}={url} but {path} is not served"
        )


def test_unadvertised_endpoints_are_really_absent(client: TestClient) -> None:
    """The converse: the routes we have not built must not answer."""
    for path in ("/register", "/device_authorization", "/authorize", "/userinfo"):
        assert client.get(path).status_code == 404, f"{path} answers but is not advertised"


def test_advertised_grant_types_are_all_implemented(client: TestClient) -> None:
    """An empty list is honest; a non-empty one must match SUPPORTED_GRANT_TYPES."""
    from sts.app import SUPPORTED_GRANT_TYPES

    doc = client.get(METADATA_PATH).json()
    assert doc.get("grant_types_supported", []) == list(SUPPORTED_GRANT_TYPES)


def test_unknown_paths_404(client: TestClient) -> None:
    assert client.get("/definitely-not-a-route").status_code == 404
