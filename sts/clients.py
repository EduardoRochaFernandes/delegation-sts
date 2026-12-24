"""Client registry.

Clients register out of band: there is no dynamic registration (RFC 7591), so
this file is trusted input and is validated strictly on load. In particular a
registry entry may only carry **public** keys -- a private key in a registry file
is a configuration error serious enough to refuse to start.
"""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any

from joserfc.jwk import KeySet

from .config import SUPPORTED_SIGNING_ALGS
from .keystore import PRIVATE_JWK_MEMBERS

#: JWK members that date a key (OpenID Federation 1.0 s8.7.2). See ``_build_key_set``.
KEY_VALIDITY_MEMBERS: frozenset[str] = frozenset({"iat", "nbf", "exp", "revoked"})


class ClientKind(StrEnum):
    """What sort of non-human identity this is.

    Carried so later phases can apply different delegation rules per kind; it has
    no effect on authentication.
    """

    AGENT = "agent"
    SERVICE = "service"
    HUMAN_PROXY = "human-proxy"


class ClientRegistryError(ValueError):
    """The registry could not be loaded or is not valid."""


@dataclass(frozen=True)
class Client:
    client_id: str
    name: str
    kind: ClientKind
    allowed_scopes: frozenset[str]
    max_delegation_depth: int
    active: bool
    jwks: KeySet
    #: Whether this client may introspect tokens issued to *other* clients.
    #: Off by default: a resource server needs it, an agent does not, and
    #: RFC 7662 §4 warns that introspection is an oracle in the wrong hands.
    may_introspect: bool = False

    #: Resource identifiers this client *is*. A token whose ``aud`` is one of
    #: these was presented **to** this client, so this client may exchange it
    #: onward (RFC 8693 delegation). Empty for an agent that only ever holds
    #: tokens issued to itself.
    #:
    #: This is the audience-to-client mapping review 0003 found missing. Without
    #: it, `aud` is only a replay guard and cannot answer "is this caller
    #: entitled to act on this token", which is the question delegation turns on.
    serves_audiences: frozenset[str] = frozenset()

    #: Audiences this client may aim an *exchanged* token at. ``None``, which
    #: is what a registry entry without the field gives, means "any configured
    #: audience": the permissive default. A list that is written is the list,
    #: and an empty one means none.
    may_target_audiences: frozenset[str] | None = None

    #: Audiences this client may ask a token for in its own name. The same
    #: shape and the same default as ``may_target_audiences``, for the other
    #: way of obtaining a token. Without it any registered client could request
    #: a token for any configured resource.
    may_request_audiences: frozenset[str] | None = None

    #: Audiences whose tokens this client may introspect and export evidence
    #: for, whoever holds them. What a resource server needs: to look up the
    #: tokens presented *to it*, and nobody else's. ``may_introspect`` is the
    #: older, global form of the same right.
    may_introspect_audiences: frozenset[str] = frozenset()

    #: RFC 9449 s5.2: this client always uses DPoP. A token request from it
    #: without a proof is refused, so it can never be issued a bearer token.
    dpop_bound_access_tokens: bool = False

    #: Who answers for this identity, what it is for, and who approved it. The
    #: server cannot check any of the three against the world; it records them,
    #: refuses a registry where owner and approver are the same party, and can
    #: be told to refuse one where they are missing. ``sts.review`` reports on
    #: them.
    owner: str = ""
    purpose: str = ""
    approved_by: str = ""

    #: After this moment the client is no longer usable, as if it were inactive.
    #: A non-human identity with no end date is one nobody has to look at again.
    valid_until: datetime | None = None

    def usable_at(self, now: datetime) -> bool:
        """Active, and not past the date its registration was good until."""
        return self.active and (self.valid_until is None or now < self.valid_until)

    def may_request(self, audience: str, *, strict: bool) -> bool:
        """Whether it may ask for its own token aimed at ``audience``."""
        if self.may_request_audiences is None:
            return not strict
        return audience in self.may_request_audiences

    def may_target(self, audience: str, *, strict: bool) -> bool:
        """Whether it may aim an exchanged token at ``audience``."""
        if self.may_target_audiences is None:
            return not strict
        return audience in self.may_target_audiences

    def may_read(self, holder: str, audience: str) -> bool:
        """Whether it may introspect, or export evidence for, a token held by
        ``holder`` and addressed to ``audience``."""
        return (
            holder == self.client_id
            or self.may_introspect
            or audience in self.may_introspect_audiences
        )

    def __post_init__(self) -> None:
        if not self.client_id:
            raise ClientRegistryError("client_id must not be empty")
        if self.max_delegation_depth < 0:
            raise ClientRegistryError(
                f"{self.client_id}: max_delegation_depth must not be negative"
            )
        if not self.jwks.keys:
            raise ClientRegistryError(f"{self.client_id}: at least one public key is required")


def _build_key_set(client_id: str, raw_keys: Any) -> KeySet:
    if not isinstance(raw_keys, list) or not raw_keys:
        raise ClientRegistryError(f"{client_id}: 'jwks' must be a non-empty list of JWKs")

    for jwk in raw_keys:
        if not isinstance(jwk, Mapping):
            raise ClientRegistryError(f"{client_id}: each JWK must be an object")
        leaked = PRIVATE_JWK_MEMBERS & set(jwk)
        if leaked:
            raise ClientRegistryError(
                f"{client_id}: registry contains PRIVATE key material {sorted(leaked)}. "
                "A client registry must hold public keys only; the client keeps its private key."
            )
        if not jwk.get("kid"):
            raise ClientRegistryError(f"{client_id}: each JWK must carry a 'kid'")
        # Only what the server can verify with: ES256 means P-256, RS256 means
        # RSA. Another curve or key type would load and then never match an
        # accepted algorithm, which reads as a working client that is not one.
        kty = jwk.get("kty")
        if kty == "EC":
            if jwk.get("crv") != "P-256":
                raise ClientRegistryError(
                    f"{client_id}: EC key {jwk['kid']!r} uses curve {jwk.get('crv')!r}; "
                    "only P-256 (ES256) is supported"
                )
        elif kty != "RSA":
            raise ClientRegistryError(
                f"{client_id}: key {jwk['kid']!r} has type {kty!r}; only EC P-256 and RSA "
                "keys are supported"
            )
        if jwk.get("use", "sig") != "sig":
            raise ClientRegistryError(
                f"{client_id}: key {jwk['kid']!r} is marked use={jwk.get('use')!r}; a client "
                "key here is a signature key"
            )
        # A validity period on a key is honoured by the offline verifier, for an
        # auditor's key history. This server does not enforce one: a key listed
        # here authenticates until it is removed. Loading such a key would leave
        # an operator believing it expires on its own.
        timed = KEY_VALIDITY_MEMBERS & set(jwk)
        if timed:
            raise ClientRegistryError(
                f"{client_id}: key {jwk['kid']!r} carries {sorted(timed)}. This server does not "
                "enforce a key's validity period; a registered key is accepted until it is "
                "removed. Remove a retired key from the registry, and keep its dates in the "
                "auditor's key file instead."
            )
        alg = jwk.get("alg")
        if alg is not None and alg not in SUPPORTED_SIGNING_ALGS:
            raise ClientRegistryError(
                f"{client_id}: JWK alg {alg!r} is not supported; "
                f"expected one of {SUPPORTED_SIGNING_ALGS}"
            )

    kids = [jwk["kid"] for jwk in raw_keys]
    if len(kids) != len(set(kids)):
        raise ClientRegistryError(f"{client_id}: duplicate 'kid' within the same client")

    try:
        key_set = KeySet.import_key_set({"keys": list(raw_keys)})
    except Exception as exc:  # noqa: BLE001 - surfaced as a config error
        raise ClientRegistryError(f"{client_id}: could not import JWKS: {exc}") from exc

    for key in key_set.keys:
        if key.is_private:
            raise ClientRegistryError(f"{client_id}: imported key is private")
        if key.key_type == "RSA":
            bits = key.as_dict().get("n", "")
            modulus_bits = len(_b64url_decode(bits)) * 8
            if modulus_bits < MIN_RSA_BITS:
                raise ClientRegistryError(
                    f"{client_id}: RSA key {key.kid!r} is {modulus_bits} bits; "
                    f"at least {MIN_RSA_BITS} are required"
                )
    return key_set


def _b64url_decode(value: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


#: RFC 6749 §3.3 scope-token syntax, enforced at load so a registry cannot define
#: a "scope" that re-splits into two when it reaches a token.
_FORBIDDEN_SCOPE_CHARS = frozenset('"\\')


def _strict_bool(client_id: str, entry: Mapping[str, Any], field: str, default: bool) -> bool:
    """Read a boolean without coercion.

    ``bool("false")`` is ``True``. Coercing here meant ``"active": "false"``
    silently re-enabled a client someone meant to disable, and
    ``"may_introspect": "false"`` silently granted cross-client introspection.
    """
    if field not in entry:
        return default
    value = entry[field]
    if not isinstance(value, bool):
        raise ClientRegistryError(
            f"{client_id}: {field} must be true or false, not {type(value).__name__} "
            f'{value!r} -- a quoted string such as "false" is not a boolean'
        )
    return value


def _build_scopes(client_id: str, raw: Any) -> frozenset[str]:
    if raw is None:
        return frozenset()
    if not isinstance(raw, list):
        raise ClientRegistryError(f"{client_id}: allowed_scopes must be a list")
    scopes: set[str] = set()
    for scope in raw:
        if not isinstance(scope, str) or not scope:
            raise ClientRegistryError(f"{client_id}: each scope must be a non-empty string")
        if any(c.isspace() for c in scope):
            raise ClientRegistryError(
                f"{client_id}: scope {scope!r} contains whitespace; scopes are "
                "space-delimited, so this would become two scopes in a token"
            )
        if _FORBIDDEN_SCOPE_CHARS & set(scope) or not scope.isprintable():
            raise ClientRegistryError(
                f"{client_id}: scope {scope!r} uses characters RFC 6749 s3.3 does not allow"
            )
        scopes.add(scope)
    return frozenset(scopes)


def _build_audiences(client_id: str, entry: Mapping[str, Any], field: str) -> frozenset[str]:
    raw = entry.get(field)
    if raw is None:
        # `null` is how some tools write "nothing here"; it has always loaded.
        return frozenset()
    if not isinstance(raw, list):
        raise ClientRegistryError(f"{client_id}: {field} must be a list")
    out: set[str] = set()
    for audience in raw:
        if not isinstance(audience, str) or not audience.strip():
            raise ClientRegistryError(
                f"{client_id}: each entry of {field} must be a non-empty string"
            )
        # A resource identifier is a URI: no spaces, no line breaks. One that had
        # either could be read as two resources, or as a line of its own, by
        # anything that prints this file.
        if not audience.isprintable() or any(ch.isspace() for ch in audience):
            raise ClientRegistryError(
                f"{client_id}: {field} entry {audience!r} contains whitespace or a "
                "character that cannot be printed"
            )
        out.add(audience)
    return frozenset(out)


def _optional_audiences(
    client_id: str, entry: Mapping[str, Any], field: str
) -> frozenset[str] | None:
    """A list that limits a client once it is written, and not before.

    Absent is "nobody has decided", and keeps the behaviour from before the
    field existed. Present is the decision, and an empty list is a decision
    too: none. Treating the two alike left no way to write "this service never
    asks for a token of its own".
    """
    if entry.get(field) is None:
        return None
    return _build_audiences(client_id, entry, field)


#: Longest owner, purpose or approver recorded for a client.
MAX_GOVERNANCE_TEXT = 200


def _governance_text(client_id: str, entry: Mapping[str, Any], field: str) -> str:
    """An optional line of text about who answers for a client."""
    if field not in entry:
        return ""
    value = entry[field]
    if (
        not isinstance(value, str)
        or not value.strip()
        or value != value.strip()
        or not value.isprintable()
        or len(value) > MAX_GOVERNANCE_TEXT
    ):
        raise ClientRegistryError(
            f"{client_id}: {field} must be a single line of text, at most "
            f"{MAX_GOVERNANCE_TEXT} characters, with nothing before or after it"
        )
    return value


def _valid_until(client_id: str, entry: Mapping[str, Any]) -> datetime | None:
    """The end of a registration, as an ISO 8601 date or date and time."""
    if "valid_until" not in entry:
        return None
    value = entry["valid_until"]
    try:
        return registration_end(value)
    except (ValueError, OverflowError) as exc:
        raise ClientRegistryError(
            f"{client_id}: valid_until must be an ISO 8601 date or date and time, such as "
            f"2027-06-30 or 2027-06-30T12:00:00+00:00, not {value!r}"
        ) from exc


def registration_end(value: Any) -> datetime:
    """The first moment at which a registration is no longer valid.

    A date and time is that moment. A bare date means the whole of that day,
    UTC: "valid until 30 June" is still valid on 30 June. Reading it as midnight
    at the start of the day would end a registration a day before anyone
    reading the file expected.
    """
    if not isinstance(value, str):
        raise ValueError("not a string")
    try:
        day = date.fromisoformat(value)
    except ValueError:
        parsed = datetime.fromisoformat(value)
        # No zone is read as UTC, the zone every other time here is in.
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return datetime(day.year, day.month, day.day, tzinfo=UTC) + timedelta(days=1)


def _same_party(one: str, other: str) -> bool:
    """Whether two names are the same once the ways of writing one name are
    removed: case, compatibility forms (full-width letters, composed and
    decomposed accents) and runs of spaces.

    It does not catch a look-alike from another alphabet, or a full stop added
    at the end. Two strings that differ are what a file can show; that they are
    two *people* is for whoever reviews the change.
    """

    def folded(name: str) -> str:
        return " ".join(unicodedata.normalize("NFKC", name).casefold().split())

    return folded(one) == folded(other)


#: Every member a registry entry may have. Anything else is refused: a
#: misspelt `may_introspect` or `serves_audience` would otherwise be ignored and
#: leave the client with a default nobody chose.
_KNOWN_FIELDS = frozenset(
    {
        "name",
        "kind",
        "allowed_scopes",
        "max_delegation_depth",
        "active",
        "jwks",
        "may_introspect",
        "serves_audiences",
        "may_target_audiences",
        "may_request_audiences",
        "may_introspect_audiences",
        "dpop_bound_access_tokens",
        "owner",
        "purpose",
        "approved_by",
        "valid_until",
    }
)

#: What ``require_client_governance`` asks every client to carry.
GOVERNANCE_FIELDS = ("owner", "purpose", "approved_by")

#: Smallest RSA modulus accepted for a client key.
MIN_RSA_BITS = 2048


def _strict_depth(client_id: str, entry: Mapping[str, Any]) -> int:
    value = entry.get("max_delegation_depth", 0)
    # bool is an int in Python; "3" and 2.9 would both pass through int().
    if isinstance(value, bool) or not isinstance(value, int):
        raise ClientRegistryError(
            f"{client_id}: max_delegation_depth must be a whole number, not {value!r}"
        )
    return value


def _build_client(client_id: str, entry: Mapping[str, Any]) -> Client:
    if not isinstance(client_id, str) or not client_id.strip() or client_id != client_id.strip():
        raise ClientRegistryError(f"client_id {client_id!r} is empty or padded with whitespace")
    if not client_id.isprintable():
        raise ClientRegistryError(
            f"client_id {client_id!r} contains a character that cannot be printed"
        )
    if client_id.startswith(("dlg:", "dpop:")):
        raise ClientRegistryError(
            f"client_id {client_id!r}: ids beginning 'dlg:' or 'dpop:' are reserved for the "
            "server's own bookkeeping of delegation assertions and DPoP proofs"
        )
    if not isinstance(entry, Mapping):
        raise ClientRegistryError(f"{client_id}: entry must be an object")
    unknown = sorted(set(entry) - _KNOWN_FIELDS - {k for k in entry if k.startswith("_")})
    if unknown:
        raise ClientRegistryError(
            f"{client_id}: unknown field(s) {unknown}; known fields are {sorted(_KNOWN_FIELDS)}"
        )
    try:
        kind = ClientKind(entry.get("kind", ClientKind.SERVICE))
    except ValueError as exc:
        raise ClientRegistryError(
            f"{client_id}: kind must be one of {[k.value for k in ClientKind]}"
        ) from exc

    owner = _governance_text(client_id, entry, "owner")
    approved_by = _governance_text(client_id, entry, "approved_by")
    # Separation of duties, as far as a file can hold it: whoever answers for an
    # identity is not the one who approves what it may do.
    if owner and approved_by and _same_party(owner, approved_by):
        raise ClientRegistryError(
            f"{client_id}: owner and approved_by are the same party ({owner!r}); the one "
            "who answers for a client cannot also be the one who approved it"
        )

    return Client(
        client_id=client_id,
        name=_governance_text(client_id, entry, "name") or client_id,
        kind=kind,
        allowed_scopes=_build_scopes(client_id, entry.get("allowed_scopes", [])),
        max_delegation_depth=_strict_depth(client_id, entry),
        active=_strict_bool(client_id, entry, "active", default=True),
        jwks=_build_key_set(client_id, entry.get("jwks")),
        may_introspect=_strict_bool(client_id, entry, "may_introspect", default=False),
        dpop_bound_access_tokens=_strict_bool(
            client_id, entry, "dpop_bound_access_tokens", default=False
        ),
        serves_audiences=_build_audiences(client_id, entry, "serves_audiences"),
        may_target_audiences=_optional_audiences(client_id, entry, "may_target_audiences"),
        may_request_audiences=_optional_audiences(client_id, entry, "may_request_audiences"),
        may_introspect_audiences=_build_audiences(client_id, entry, "may_introspect_audiences"),
        owner=owner,
        purpose=_governance_text(client_id, entry, "purpose"),
        approved_by=approved_by,
        valid_until=_valid_until(client_id, entry),
    )


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Refuse a JSON object that says the same thing twice.

    The standard parser keeps the last of two members with one name and says
    nothing. In the file that is the whole inventory of identities, that is a
    client, or a field of one, silently replaced by a line further down.
    """
    seen: dict[str, Any] = {}
    for name, value in pairs:
        if name in seen:
            raise ClientRegistryError(
                f"{name!r} appears twice in the same object; the second would silently "
                "replace the first"
            )
        seen[name] = value
    return seen


class ClientRegistry:
    """An immutable, in-memory set of registered clients."""

    def __init__(self, clients: Iterable[Client]) -> None:
        self._clients: dict[str, Client] = {}
        owners: dict[str, str] = {}
        for client in clients:
            if client.client_id in self._clients:
                raise ClientRegistryError(f"duplicate client_id {client.client_id!r}")
            # A key identifies one client. Two clients sharing one could each
            # sign as the other, and a chain could no longer say who delegated.
            for key in client.jwks.keys:
                fingerprint = key.thumbprint()
                other = owners.setdefault(fingerprint, client.client_id)
                if other != client.client_id:
                    raise ClientRegistryError(
                        f"{client.client_id} and {other} are registered with the same key "
                        f"({key.kid!r}); each client needs its own"
                    )
            self._clients[client.client_id] = client

    def __len__(self) -> int:
        return len(self._clients)

    def __contains__(self, client_id: object) -> bool:
        return client_id in self._clients

    def get(self, client_id: str) -> Client | None:
        """The client, or None. Does not distinguish unknown from inactive."""
        return self._clients.get(client_id)

    def client_ids(self) -> tuple[str, ...]:
        return tuple(self._clients)

    @classmethod
    def from_mapping(
        cls, data: Mapping[str, Any], *, require_governance: bool = False
    ) -> ClientRegistry:
        clients = data.get("clients")
        if not isinstance(clients, Mapping):
            raise ClientRegistryError("registry must have a 'clients' object keyed by client_id")
        registry = cls(_build_client(cid, entry) for cid, entry in clients.items())
        if require_governance:
            for client_id in registry.client_ids():
                client = registry._clients[client_id]
                missing = [name for name in GOVERNANCE_FIELDS if not getattr(client, name)]
                if missing:
                    raise ClientRegistryError(
                        f"{client_id}: {', '.join(missing)} missing. This deployment requires "
                        "every client to record who owns it, what it is for and who approved it"
                    )
        return registry

    @classmethod
    def from_file(cls, path: str | Path, *, require_governance: bool = False) -> ClientRegistry:
        p = Path(path)
        if not p.is_file():
            raise ClientRegistryError(f"client registry not found: {p}")
        try:
            data = json.loads(p.read_text(encoding="utf-8-sig"), object_pairs_hook=_no_duplicates)
        except json.JSONDecodeError as exc:
            raise ClientRegistryError(f"{p}: invalid JSON: {exc}") from exc
        except UnicodeDecodeError as exc:
            raise ClientRegistryError(f"{p}: not UTF-8 text: {exc}") from exc
        except RecursionError as exc:
            raise ClientRegistryError(f"{p}: nested too deeply to be a registry") from exc
        if not isinstance(data, Mapping):
            raise ClientRegistryError(f"{p}: top level must be an object")
        return cls.from_mapping(data, require_governance=require_governance)

    @classmethod
    def empty(cls) -> ClientRegistry:
        return cls(())
