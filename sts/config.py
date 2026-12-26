"""Configuration.

Values come from environment variables prefixed ``STS_`` or a local ``.env``.
"""

from __future__ import annotations

import difflib
import os
import re
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import dotenv_values
from pydantic import ValidationError, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict, SettingsError

#: Algorithms this STS will sign with.
#:
#: ES256 is the default: compact signatures, and universally supported by JOSE
#: libraries. RS256 is retained only because some resource servers and SDKs still
#: cannot verify EC signatures. Note that RS256 *is* RSASSA-PKCS1-v1_5 -- it is
#: kept for interoperability, not because it is preferable. PS256 (RSASSA-PSS)
#: would be the better RSA choice and is a candidate for a later phase.
#:
#: Deliberately absent: ``none`` (no signature at all) and the ``HS*`` family
#: (symmetric keys cannot be published in a JWKS for third parties to verify
#: against, which defeats the purpose of this server).
SUPPORTED_SIGNING_ALGS: tuple[str, ...] = ("ES256", "RS256")

#: RFC 8693 grant type identifier.
TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"  # noqa: S105

#: Hosts for which a plain ``http://`` issuer is tolerated, for local development.
#: Matched against the parsed hostname, never as a string prefix.
LOCAL_DEV_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})


_DEFAULT_PORTS = {"http": 80, "https": 443}


def _comparable(address: str) -> tuple[str, ...]:
    """An address with the differences that do not matter removed: the case of
    scheme and host, a default port, a slash at the end."""
    try:
        split = urlsplit(address)
        port = split.port
    except ValueError:
        return (address,)
    if not split.scheme or not split.hostname:
        return (address,)
    scheme = split.scheme.lower()
    named_port = "" if port is None or port == _DEFAULT_PORTS.get(scheme) else str(port)
    return (scheme, split.hostname.lower(), named_port, split.path.rstrip("/"), split.query)


class Settings(BaseSettings):
    """Runtime configuration for the STS."""

    # extra="ignore", not "forbid": the dotenv source hands pydantic every
    # variable in the file, so "forbid" makes an unrelated entry in a shared
    # .env crash the server at import time.
    model_config = SettingsConfigDict(env_prefix="STS_", env_file=".env", extra="ignore")

    #: RFC 8414 requires the issuer to be an https URL with no query or fragment.
    #: http:// is permitted only for the hosts in LOCAL_DEV_HOSTS.
    issuer: str = "http://localhost:8000"

    signing_alg: str = "ES256"

    #: Access token lifetime. Short by design: these are machine credentials and
    #: there is no refresh token in scope.
    access_token_ttl_seconds: int = 300

    #: Tolerance applied to ``iat``/``nbf``/``exp`` when validating inbound
    #: assertions, to absorb clock drift between clients and the STS.
    clock_skew_seconds: int = 60

    #: How long a demoted key stays published so tokens signed before rotation
    #: remain verifiable. Must cover a full token lifetime plus clock skew,
    #: otherwise rotation can strand tokens that have not yet expired.
    key_retirement_grace_seconds: int = 3600

    #: How long a new key is published *before* it starts signing. Must be at
    #: least the JWKS cache lifetime, or a verifier holding a cached JWKS will
    #: not know the new ``kid`` and will reject otherwise-valid tokens.
    key_staging_seconds: int = 600

    #: How often the signing key is replaced. 0 disables rotation, which is the
    #: default: with keys in process memory a restart rotates them anyway. When
    #: set, a new key is published this long after the active one started
    #: signing, and takes over ``key_staging_seconds`` later.
    key_rotation_interval_seconds: int = 0

    #: Level of the ``sts`` logger, which carries the audit trail (``sts.audit``).
    log_level: str = "INFO"

    #: Cache lifetimes advertised on the discovery responses.
    jwks_cache_max_age_seconds: int = 300
    metadata_cache_max_age_seconds: int = 3600

    #: Advertised in metadata as ``service_documentation``.
    service_documentation: str = "https://github.com/EduardoRochaFernandes/delegation-sts"

    #: Path to the JSON client registry. When unset the registry is empty, which
    #: means no client can authenticate -- a server with no registered clients
    #: should reject everything rather than invent a default identity.
    client_registry_path: str | None = None

    #: Upper bound on tracked client assertions for replay detection.
    replay_cache_max_entries: int = 50_000
    replay_cache_max_entries_per_client: int = 2_000

    #: Resource identifiers this server will mint tokens for (RFC 8707). Empty by
    #: default and deliberately so: an access token's ``aud`` decides where it can
    #: be replayed, and a server that guesses an audience issues tokens nobody
    #: asked for. With one configured value the ``resource`` parameter is
    #: optional; with several it is required.
    resource_audiences: tuple[str, ...] = ()

    #: Whether a token exchange must carry a signed delegation assertion proving
    #: that the previous hop authorised this one. **On by default**, because an
    #: unproven chain is the gap this project exists to close. Turning it off
    #: returns the server to RFC 8693's informational `act` chain, which is the
    #: behaviour of Phase 3 and of every other implementation — useful for
    #: migrating an existing estate, and recorded as a weakening in the threat
    #: model rather than presented as a neutral option.
    require_delegation_assertions: bool = True

    #: Whether a hop assertion must name the token it delegates (``dlg.token_jti``).
    #: A delegator may always include it, and then it is enforced. Off by
    #: default so that assertions written before the member existed keep
    #: working; without it a first-hop assertion can be spent on any token the
    #: delegator holds for that subject.
    require_token_bound_delegation: bool = False

    #: Whether an *absent* ``may_request_audiences`` or ``may_target_audiences``
    #: means "none" instead of "any". (A list that is written is always the
    #: list, and an empty one always means none.) Off by default, which is the
    #: behaviour before those lists existed: a client is limited only once
    #: somebody writes its list. On, the registry is an allow-list and a client
    #: with no list can obtain no token.
    require_audience_entitlements: bool = False

    #: How long after its ``iat`` a DPoP proof is accepted (RFC 9449 s11.1 asks
    #: for "seconds or minutes"). The clock tolerance is added on both sides.
    dpop_proof_max_age_seconds: int = 60

    #: Whether every token request must carry a DPoP proof, so that every token
    #: this server issues is bound to a key. Off by default: a client opts in by
    #: sending a proof, or the registry marks it ``dpop_bound_access_tokens``.
    #: On, there are no bearer tokens.
    require_dpop: bool = False

    #: Whether every client in the registry must record an owner, a purpose and
    #: an approver. The server cannot verify them; it can refuse to run without
    #: them.
    require_client_governance: bool = False

    #: Upper bounds on recorded issued tokens, so revocation stays possible.
    token_store_max: int = 50_000
    token_store_max_per_client: int = 2_000

    @model_validator(mode="after")
    def _validate(self) -> Settings:
        self._validate_issuer()
        self._validate_alg()
        self._validate_audiences()
        self._validate_key_timings()
        for name in (
            "replay_cache_max_entries",
            "replay_cache_max_entries_per_client",
            "token_store_max",
            "token_store_max_per_client",
        ):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be at least 1")
        if not 1 <= self.dpop_proof_max_age_seconds <= 300:
            raise ValueError(
                "dpop_proof_max_age_seconds must be between 1 and 300: a proof is for one "
                "request, and one accepted for longer is a credential to replay"
            )
        if self.require_token_bound_delegation and not self.require_delegation_assertions:
            raise ValueError(
                "require_token_bound_delegation needs require_delegation_assertions: an "
                "assertion that is not required cannot be required to name its token"
            )
        return self

    def _validate_alg(self) -> None:
        if self.signing_alg not in SUPPORTED_SIGNING_ALGS:
            raise ValueError(
                f"signing_alg must be one of {SUPPORTED_SIGNING_ALGS}, got {self.signing_alg!r}"
            )

    def _validate_issuer(self) -> None:
        # The URL parser drops some of these quietly, and this string is compared
        # byte for byte with the `aud` of every assertion.
        if "@" in self.issuer:
            # First, and without repeating the value: it may hold a password. It
            # also stops http://localhost@evil.com, where a prefix check would
            # see "localhost" and the host is evil.com.
            raise ValueError("issuer must not contain userinfo")
        if any(ch.isspace() or not ch.isprintable() for ch in self.issuer):
            raise ValueError(f"issuer {self.issuer!r} contains a space or a control character")
        raw = self.issuer.rstrip("/")
        try:
            parsed = urlsplit(raw)
        except ValueError as exc:
            raise ValueError(f"issuer {self.issuer!r} is not a URL: {exc}") from exc

        if parsed.scheme not in ("https", "http"):
            raise ValueError(f"issuer must be http or https, got scheme {parsed.scheme!r}")
        if "?" in raw or "#" in raw:
            raise ValueError("issuer must not contain a query or fragment (RFC 8414 s2)")
        if wrong := _why_not_a_url(raw):
            raise ValueError(f"issuer {self.issuer!r} {wrong}")
        if parsed.path not in ("", "/"):
            # RFC 8414 s3 requires the well-known segment to be inserted between
            # host and path for a path-bearing issuer. This server serves the
            # well-known URI at a fixed path, so a path-bearing issuer would
            # make discovery fail. Reject it rather than serve a broken document.
            raise ValueError(
                f"issuer must not have a path component, got {parsed.path!r} "
                "(path-bearing issuers need RFC 8414 s3 path insertion, not implemented)"
            )
        if parsed.scheme == "http" and parsed.hostname not in LOCAL_DEV_HOSTS:
            raise ValueError(
                f"issuer must use https; http is permitted only for {sorted(LOCAL_DEV_HOSTS)}, "
                f"got host {parsed.hostname!r}"
            )

        object.__setattr__(self, "issuer", raw)

    def _validate_audiences(self) -> None:
        """A resource audience must name a *resource*, not this server.

        A client assertion's ``aud`` is the issuer identifier. If the issuer, or
        one of this server's own endpoints, were also a token audience, an access
        token and a client assertion would share an audience and the two could
        start to be confused for one another.
        """
        reserved = {
            _comparable(address)
            for address in (
                self.issuer,
                self.token_endpoint,
                self.introspection_endpoint,
                self.revocation_endpoint,
                self.evidence_endpoint,
                self.jwks_uri,
                f"{self.issuer}/healthz",
                f"{self.issuer}/.well-known/oauth-authorization-server",
            )
        }
        for audience in self.resource_audiences:
            if not audience:
                raise ValueError("resource_audiences must not contain an empty value")
            if any(ch.isspace() or not ch.isprintable() for ch in audience):
                raise ValueError(
                    f"resource audience {audience!r} contains a space or a control character"
                )
            if "#" in audience:
                raise ValueError(
                    f"resource audience {audience!r} has a fragment, which a resource "
                    "identifier must not have (RFC 8707 s2)"
                )
            is_a_url = audience.lower().startswith(("https://", "http://"))
            if is_a_url and (wrong := _why_not_a_url(audience)):
                raise ValueError(f"resource audience {audience!r} {wrong}")
            if _comparable(audience) in reserved:
                raise ValueError(
                    f"resource audience {audience!r} is this server's own identifier or one "
                    "of its endpoints; an audience must name a resource server"
                )
        if len(set(self.resource_audiences)) != len(self.resource_audiences):
            raise ValueError("resource_audiences must not contain duplicates")

    def _validate_key_timings(self) -> None:
        if self.access_token_ttl_seconds <= 0:
            raise ValueError("access_token_ttl_seconds must be positive")
        if self.clock_skew_seconds < 0:
            raise ValueError("clock_skew_seconds must not be negative")

        minimum_grace = self.access_token_ttl_seconds + self.clock_skew_seconds
        if self.key_retirement_grace_seconds < minimum_grace:
            raise ValueError(
                "key_retirement_grace_seconds must be at least "
                f"access_token_ttl_seconds + clock_skew_seconds ({minimum_grace}), "
                f"got {self.key_retirement_grace_seconds}; a shorter grace strands tokens "
                "that are still valid when their signing key stops being published"
            )
        if self.key_rotation_interval_seconds < 0:
            raise ValueError("key_rotation_interval_seconds must not be negative")
        if 0 < self.key_rotation_interval_seconds <= self.key_staging_seconds:
            raise ValueError(
                "key_rotation_interval_seconds must be longer than key_staging_seconds "
                f"({self.key_staging_seconds}), or a new key would be due before the "
                "previous one had finished staging"
            )
        if (
            0
            < self.key_rotation_interval_seconds * 2
            < (self.access_token_ttl_seconds + self.clock_skew_seconds)
        ):
            # The JWKS holds at most four keys: the active one, the next, and two
            # on their way out. Rotating faster than this pushes a key out while
            # tokens it signed are still valid.
            raise ValueError(
                "key_rotation_interval_seconds must be at least half of "
                "access_token_ttl_seconds + clock_skew_seconds "
                f"({(self.access_token_ttl_seconds + self.clock_skew_seconds + 1) // 2}), or a "
                "key would leave the JWKS while tokens it signed could still be presented"
            )
        if self.log_level.upper() not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError(f"log_level {self.log_level!r} is not a logging level")
        if self.key_staging_seconds < self.jwks_cache_max_age_seconds:
            raise ValueError(
                "key_staging_seconds must be at least jwks_cache_max_age_seconds "
                f"({self.jwks_cache_max_age_seconds}), got {self.key_staging_seconds}; "
                "otherwise a verifier with a cached JWKS will not know the new kid"
            )

    @property
    def jwks_uri(self) -> str:
        return f"{self.issuer}/jwks.json"

    @property
    def token_endpoint(self) -> str:
        return f"{self.issuer}/token"

    @property
    def introspection_endpoint(self) -> str:
        return f"{self.issuer}/introspect"

    @property
    def revocation_endpoint(self) -> str:
        return f"{self.issuer}/revoke"

    @property
    def evidence_endpoint(self) -> str:
        return f"{self.issuer}/evidence"


#: A host name as it appears in a URL, or an IPv6 address in brackets.
_HOST = re.compile(
    r"(?=.{1,253}\Z)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?"
    r"(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*"
)


def _why_not_a_url(address: str) -> str | None:
    """What is wrong with the authority of this URL, or ``None``."""
    try:
        split = urlsplit(address)
        port = split.port
    except ValueError as exc:
        return f"is not a URL: {exc}"
    if not split.hostname:
        return "has no host"
    if port == 0:
        return "has no valid port: 0"
    # urlsplit has already checked what stands between brackets.
    if "[" not in split.netloc and not _HOST.fullmatch(split.hostname):
        return f"has a host that is not a host name: {split.hostname!r}"
    return None


#: Read by the tests and tools that ship with the project, not by the server.
_NOT_SETTINGS = ("STS_KEYCLOAK_", "STS_MUTATE_")


def unknown_variables(
    environ: Mapping[str, str] | None = None, env_file: str | Path = ".env"
) -> dict[str, str | None]:
    """``STS_*`` names that are set and are not settings, each with the setting
    it was probably meant to be.

    ``Settings`` ignores a name it does not know, because a ``.env`` is often
    shared. For a name that begins with this server's own prefix that is a
    typing mistake, and ``STS_REQUIRE_DPOPS=true`` looks to whoever wrote it like
    a server that requires DPoP.
    """
    names = set(os.environ if environ is None else environ)
    if Path(env_file).is_file():
        names |= set(dotenv_values(env_file))
    known = {f"STS_{name.upper()}" for name in Settings.model_fields}
    found: dict[str, str | None] = {}
    for name in sorted(names):
        upper = name.upper()
        if upper.startswith("STS_") and upper not in known and not upper.startswith(_NOT_SETTINGS):
            close = difflib.get_close_matches(upper, known, n=1, cutoff=0.8)
            found[name] = close[0] if close else None
    return found


def explain(error: ValueError | SettingsError) -> str:
    """A configuration error, in the words an operator needs and no others."""
    if isinstance(error, ValidationError):
        return "; ".join(
            f"STS_{str(problem['loc'][0]).upper()}: {problem['msg']}"
            if problem["loc"]
            else str(problem["msg"]).removeprefix("Value error, ")
            for problem in error.errors(include_url=False)
        )
    if isinstance(error, SettingsError) and "resource_audiences" in str(error):
        return (
            "STS_RESOURCE_AUDIENCES must be a JSON list, such as "
            '["https://api.example.com/inventory"]'
        )
    return str(error)
