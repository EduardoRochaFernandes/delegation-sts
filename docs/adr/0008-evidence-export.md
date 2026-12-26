# ADR 0008 — Exporting evidence from a running server

**Status:** accepted · **Date:** 2026-12-23 · **Phase:** 5

## Context

Phase 4 produced an offline verifier and a function, `build_bundle`, that
assembles what it needs. That function could only be called from inside the
process holding the stores, so the only way to obtain a bundle was the
in-process demo. A verifier nobody can feed is a claim, not a tool.

The obvious fix, `GET /evidence/{jti}`, is wrong twice over: unauthenticated, it
hands the whole chain of custody to anyone who can guess or observe a token
identifier; and identifiers in a URL end up in logs.

## Decision

`POST /evidence`, with the token in the form body and the caller authenticated
with `private_key_jwt` like every other endpoint.

**Who may ask** is the rule introspection already uses, so there is one rule to
reason about and to audit: the client the token was issued to, or a client the
registry flags `may_introspect`. (Since [ADR 0013](0013-who-answers-for-a-client.md),
also a client whose `may_introspect_audiences` names the resource the token is
addressed to. A bundle is the whole chain, so such a reader sees the earlier
records as well.)

**A refusal says nothing.** A caller who is not entitled gets exactly the
response given for a token that does not exist — same status, same body — so the
endpoint cannot be used to discover which tokens are real or whose they are.

**What a bundle contains:** the token records along the chain, the signed
assertion for each hop, and the public keys of the clients involved. **No access
token**, and nothing private. A bundle is meant to be handed to someone else.

**A revoked chain stays exportable.** The bundle records the revocation and the
verifier prints it beside the record. The audit that matters most is the one
after something went wrong.

**The trust anchor stays outside.** The bundle includes public keys for
convenience, and the verifier still never uses them (review 0005). It takes
`--registry` — the deployment's own client registry file — or `--keys`. An
auditor needs the bundle from the server and the keys from somewhere else; if
both came from the server there would be nothing to check them against.

Alongside this, two things changed so that asking for evidence is not defeated
by the server having thrown it away:

- `/healthz` no longer purges the token store. It is unauthenticated, and a
  health probe that discards records is a way for anyone to erase evidence.
- Expired records are kept until space is needed, and then only the
  longest-expired go. The first version purged everybody's, so any client could
  erase the evidence for every other client's chains. The second still let
  whoever started a chain erase its beginning, and kept the assertions in a
  store with no quota at all; [ADR 0015](0015-evidence-is-part-of-the-token.md)
  replaced both, and then had to be amended for the *last* client of a chain.

## Honest limitations

- **There is no auditor role.** Someone auditing a chain needs the cooperation
  of the token's holder, or a client with `may_introspect`, which is a broad
  permission, or `may_introspect_audiences` for one resource. A narrower, read-only audit credential would be better and is not
  implemented.
- **Evidence does not survive a restart.** Every store is in process memory. The
  endpoint makes export possible while the process lives; it does not make the
  records durable.
- **A holder can only export up to its own token.** A client in the middle of a
  chain sees the hops before it, not what was later built on top. That is
  intended — being in a chain is not ownership of what follows — but it means no
  single client other than the last can produce the full picture.
- **Not everything in a bundle is proven.** Audiences, timestamps, revocation and
  the first token's scope are the server's records. See the threat model.
  Supplying the token the service signed for a record fixes that record's
  audience, times and scope ([ADR 0010](0010-token-bound-evidence.md)); the
  token is deliberately not part of the bundle.
- `evidence_endpoint` in the metadata document is this project's own member, not
  an RFC 8414 one.
