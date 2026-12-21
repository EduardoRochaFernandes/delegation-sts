"""Differential tests: compare this STS's behaviour against another implementation.

Keycloak is the comparison target because its token-exchange delegation is the
implementation whose audit gap motivated this project. Requires Docker, which is
not installed yet — install it at the start of Phase 3, not before.

Planned (Phase 3):
  * same token-exchange request against both, with the two responses diffed;
  * the shape of Keycloak's ``act`` chain recorded verbatim for comparison;
  * every place the two disagree documented with a reason, in an ADR.
"""

import pytest

pytestmark = pytest.mark.differential


@pytest.mark.skip(reason="Phase 3: needs Docker and a Keycloak container")
def test_token_exchange_matches_keycloak_shape() -> None:
    raise AssertionError("not implemented")


@pytest.mark.skip(reason="Phase 3: needs Docker and a Keycloak container")
def test_documented_divergences_from_keycloak_are_intentional() -> None:
    raise AssertionError("not implemented")
