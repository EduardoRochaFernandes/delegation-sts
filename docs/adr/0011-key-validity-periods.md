# ADR 0011 — A trusted key may have a validity period, in the auditor's file

**Status:** accepted · **Date:** 2026-12-24

## Context

The verifier is given keys to trust, per client, and until now a key it was
given was valid at any time. That is fine until a client rotates its key, which
every client should. Then the auditor has two choices and both are wrong:

- drop the old key, and every chain made before the rotation stops verifying;
- keep the old key, and a key that was retired — perhaps because it leaked —
  goes on being accepted as that client's signature on new chains.

The verifier already picked a key by `kid` from a list, so a file with both keys
in it worked. What it could not express was *when* each key counted.

## Decision

**A key in the trusted set may carry `nbf` and `exp`**, as numbers of seconds
since the epoch. These are the JWK members OpenID Federation 1.0 registered for
exactly this purpose, a history of keys
([§8.7.2](https://openid.net/specs/openid-federation-1_0.html#name-federation-historical-keys-res),
listed in the [IANA JWK parameters registry](https://www.iana.org/assignments/jose/jose.xhtml#web-key-parameters)).

A hop verifies only if the moment its token was issued falls inside the validity
period of the key that signed its assertion, with the usual clock tolerance. A
key with neither member is valid at any time, as before.

```json
{"frontend": {"keys": [
  {"kty": "EC", "kid": "2025-key", "crv": "P-256", "x": "…", "y": "…", "exp": 1798761600},
  {"kty": "EC", "kid": "2026-key", "crv": "P-256", "x": "…", "y": "…", "nbf": 1798761600}
]}}
```

Three smaller rules follow from having dates in the file:

- A value that is present and is not a usable time **fails** the hop, `null`
  included. A limit that is quietly ignored is worse than no limit.
- A period that **ends before it begins** fails. With the clock tolerance on
  both edges, one up to two tolerances inside out would otherwise let a hop in.
- **Two keys with the same `kid`** for one client: the one whose period contains
  the moment is taken, which is how a client that calls every key `sig` still
  gets a history. If two are valid at that moment, or neither is dated, there is
  no key. Picking one would be choosing the signer's validity period on their
  behalf.
- A key marked for something other than signatures (`use` other than `sig`, or
  `key_ops` without `verify`) is not a key here, as it is not for the server.
- The same members are honoured on the **service's** keys when a token is
  checked ([ADR 0010](0010-token-bound-evidence.md)), against the token's `iat`.

Only `nbf` and `exp` are read. `iat` and `revoked` are registered alongside them
and are not interpreted here.

## The server does not enforce this, and says so

The server's registry is a list of keys that authenticate **now**. It has no
notion of a key's dates, and a key listed there is accepted until the entry is
removed. If the registry loaded a key carrying `exp`, an operator would
reasonably believe the key stops working on that date, and it would not.

So the registry **refuses** a key that carries `iat`, `nbf`, `exp` or `revoked`,
with a message saying where such dates belong. Retiring a key on the server
means removing it from the registry; remembering when it was valid is the
auditor's file's job. The two files have different purposes and now cannot be
confused for each other.

An auditor who uses `--registry` as the trust anchor, and not a key file of
their own, already has a history: the registry is under change control, so the
revision in force when the chain was made is the one to verify against.

## Honest limitations

- **The moment compared is the record's `issued_at`, which is the server's
  word** unless that record is matched by a token the service signed. An
  assertion's own `iat` is no better: it is signed by the very key in question,
  so someone holding a retired key can backdate it. With the token supplied, the
  time is the service's signed `iat` and the check means what it says.
- The dates are the auditor's assertion about a key. Nothing proves them; they
  are as good as the process that maintains the file.
- There is no revocation with a reason and no distinction between a key that
  expired and one that was compromised. A compromised key should have its `exp`
  set to the moment of compromise, not the moment of discovery — and every chain
  it signed before then deserves a second look regardless.

## Consequences

- `verifier/verify_chain.py`: `_key_in_set` returns the JWK along with the key,
  and `_outside_key_validity` applies the dates.
- `sts/clients.py` refuses dated keys in the registry.
- `tests/unit/test_verifier_binding.py` covers both edges, the tolerance,
  unreadable values, a two-key history, and a retired key signing afterwards.
