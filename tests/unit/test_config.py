"""Settings validation.

The issuer rules matter more than they look: a prefix check such as
``startswith("http://localhost")`` accepts ``http://localhost.evil.com``.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from sts.config import Settings


@pytest.mark.parametrize(
    "issuer",
    [
        "http://localhost.evil.com",  # prefix match, different host
        "https://localhost.evil.com/../x",
        "http://localhost@evil.com",  # userinfo hides the real host
        "http://user:pw@localhost",  # credentials in the issuer
        "https://",  # no host at all
        "http://",
        "https://example.com?x=1",  # query
        "https://example.com#f",  # fragment
        "http://example.com",  # plain http on a non-local host
        "http://10.0.0.5:8000",
        "ftp://example.com",
        "not-a-url",
        "",
    ],
)
def test_invalid_issuers_are_rejected(issuer: str) -> None:
    with pytest.raises(ValidationError):
        Settings(issuer=issuer)


@pytest.mark.parametrize(
    "issuer",
    [
        "https://sts.example.com",
        "https://sts.example.com:8443",
        "https://sts.example.com/",  # trailing slash stripped
        "http://localhost",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ],
)
def test_valid_issuers_are_accepted(issuer: str) -> None:
    assert Settings(issuer=issuer).issuer == issuer.rstrip("/")


def test_path_bearing_issuer_is_rejected() -> None:
    """RFC 8414 s3 needs path insertion for these, which is not implemented."""
    with pytest.raises(ValidationError, match="path component"):
        Settings(issuer="https://sts.example.com/tenant1")


def test_grace_shorter_than_a_token_lifetime_is_rejected() -> None:
    """Otherwise rotation strands tokens that have not expired yet."""
    with pytest.raises(ValidationError, match="key_retirement_grace_seconds"):
        Settings(
            access_token_ttl_seconds=300, clock_skew_seconds=60, key_retirement_grace_seconds=359
        )


def test_grace_exactly_covering_a_token_lifetime_is_accepted() -> None:
    settings = Settings(
        access_token_ttl_seconds=300, clock_skew_seconds=60, key_retirement_grace_seconds=360
    )
    assert settings.key_retirement_grace_seconds == 360


def test_staging_shorter_than_the_jwks_cache_is_rejected() -> None:
    """Otherwise a cached verifier will not know the new kid when it starts signing."""
    with pytest.raises(ValidationError, match="key_staging_seconds"):
        Settings(jwks_cache_max_age_seconds=300, key_staging_seconds=299)


@pytest.mark.parametrize("alg", ["HS256", "none", "ES512", "RS1", ""])
def test_unsafe_signing_algorithms_are_rejected(alg: str) -> None:
    with pytest.raises(ValidationError):
        Settings(signing_alg=alg)


def test_non_positive_token_lifetime_is_rejected() -> None:
    with pytest.raises(ValidationError, match="access_token_ttl_seconds"):
        Settings(access_token_ttl_seconds=0)


def test_negative_clock_skew_is_rejected() -> None:
    with pytest.raises(ValidationError, match="clock_skew_seconds"):
        Settings(clock_skew_seconds=-1)


def test_unrelated_dotenv_entries_do_not_crash_startup(tmp_path, monkeypatch) -> None:
    """A shared .env must not take the server down at import time."""
    env = tmp_path / ".env"
    env.write_text("SOME_UNRELATED_VAR=1\nDATABASE_URL=postgres://x\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert Settings().issuer == "http://localhost:8000"


def test_derived_endpoints_hang_off_the_issuer() -> None:
    settings = Settings(issuer="https://sts.example.com")
    assert settings.jwks_uri == "https://sts.example.com/jwks.json"
    assert settings.token_endpoint == "https://sts.example.com/token"
