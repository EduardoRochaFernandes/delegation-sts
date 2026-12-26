# Review 0009 — A full audit of version 0.8.0

**Date:** 2026-12-26 · **Method:** the published repository was
audited from a fresh clone: run, attacked, a client re-implemented from the
documents alone, code mutated outside the reach of `tools/mutate.py`, and 112
statements in the documents checked one by one. The report came with a script
for nearly every finding. Each finding was reproduced here before anything was
changed.

The report does not name its author, so this is **not offered as an independent
review by an identified expert**; that is still missing, as
[review 0007](0007-after-publication.md) says. What it found can be checked
without knowing who found it: each row below has a test.

The attacks on the protocol itself were all refused, and no bundle got a PASS it
should not have had when the key files were what they claim to be. What the
audit found instead is more uncomfortable for a project like this one: **honest
evidence that could not be verified, and evidence that others could erase.**

50 findings: 8 high, 16 medium, the rest low or informative. This is what became
of them.

## Evidence that no auditor could verify

One mistake in several forms. The server and the verifier are separate programs
on purpose, so every rule exists twice. One test compared them, on which clients may
stand where in a chain; nothing did for the assertion or the keys. Where the server was the laxer one, a client got a token whose hop would fail an
audit for ever, and nobody was told at the time.

| Found | Now |
|---|---|
| An assertion whose `exp` was not after its `iat` was accepted inside the clock tolerance and refused by the verifier (VER-001) | Refused by both |
| A `crit` header that was empty, or listed ordinary header names, was let through by one JOSE library and not by the other (VER-002) | `crit` is refused by both, before any library is asked |
| An EC key with a coordinate that is not 32 bytes long loaded in the registry and could not be read by the verifier, whose message suggested fraud (VER-003) | The registry reads a key with the same strict code as a DPoP proof, `sts/jose.py`, and does not load it |
| A registry with one client written twice was refused by the server and read by the verifier (VER-009) | Refused by both |
| With `--registry`, a delegatee that is disabled, or in no registry at all, passed (VER-007) | Fails the chain. `--include-inactive` still allows a disabled one, on purpose |
| Nothing compared the two programs on any of this (ARCH-001) | `tests/interop/test_server_verifier_agreement.py` makes assertions with odd things about them, alone and combined, and requires that **whatever the server issues, the verifier passes** |

The last row is the one that matters: it would have found the first three.

## Evidence that others could erase

VER-005 and VER-008: described, with the decision, in
[ADR 0015](../adr/0015-evidence-is-part-of-the-token.md). The threat model had a
row saying a client's quota displaces only that client's records. The row was
true of one store and false of the other, and even in the first it missed that
the oldest record of a chain belongs to somebody else's evidence too.

The same change removed the sorting of a full store on every request (PERF-001).

## Keys compared by their spelling

An RSA modulus written with zero bytes in front measured 2048 bits when it was
1024 (SEC-001), and a key written two ways could be registered to two clients
(SEC-002). [Review 0008](0008-phase-6.md) had found this exact defect in DPoP
proofs, fixed it there, and did not look at the registry, which had the same
logic in another file. Now there is one function. The verifier compares
keys by their numbers, so a service key file holding a client's key in another
spelling is recognised too, and so is the key of a disabled client (VER-004).

The three need a bad entry in a file under change control, or an auditor given a
bad key file, which is why "high" is arguable. They are fixed all the same: each
was a protection the threat model claimed.

## Limits that were signed and not enforced

A delegator who wrote `resources` for `resource` signed a restriction, got no
error, and the token went anywhere (SEC-003). A member of `dlg` that the server
does not know is now refused, by the verifier as well; a limit the parties agreed
on and the server ignores is worse than no limit. The verifier prints what each
delegator limited, so an auditor sees the restriction or its absence.

The same shape on the operator's side: `STS_REQUIRE_DPOPP=true` was ignored in
silence (OPS-001). The server now warns about an `STS_` name it does not
know, suggests the one that was probably meant, and logs which optional
requirements are switched on.

## The rest

| Finding | Now |
|---|---|
| `/revoke` answered 200 to a request with no `token` in it, so a misspelt parameter looked like a revocation (FUNC-001) | `400 invalid_request`; also at `/introspect` |
| The PASS text did not say that a DPoP binding is the server's word without the token (VER-006) | It does |
| Failed authentication answered `invalid_request` in five cases, against RFC 7521 §4.2.1 (SPEC-003) | `invalid_client`. The description still says what was wrong with the *shape* of the request |
| `Authorization` and `client_secret` were ignored (SPEC-004) | `401` with a challenge for the first, a clear refusal for the second, and `invalid_request` for two methods at once |
| Unknown JOSE header members caused a refusal (SPEC-005) | Ignored, as RFC 7515 §4 requires; `crit` is checked separately |
| `error_description` could hold characters RFC 6749 §5.2 forbids (SPEC-002); the syntax of `scope` was wider than §3.3 (SPEC-008); a missing `grant_type` had the wrong error (SPEC-007); `HEAD` was refused (SPEC-009); `application/` was refused as a prefix in `typ` (SPEC-010) | Fixed |
| Empty optional members in the metadata (SPEC-001) | Left out. `response_types_supported` stays; see below |
| Two `Content-Type` headers got a multipart body past the check (SEC-004) | `Content-Type` and `Content-Length` may be sent once each |
| Impossible issuers and audiences were accepted (OPS-002, SPEC-006 in part) | Refused at start-up |
| Keys no client could ever use loaded (FUNC-002), an unhelpful message for a padded one (DX-004), a traceback for a configuration mistake (DX-001), two messages that blamed the wrong party (DX-002), a UTF-16 file with no hint (DX-003), registry text printed raw in a verifier error (VER-010), a missing field in the access review (OPS-003) | Fixed |
| The minimum versions in `pyproject.toml` did not work (SUPPLY-001) | Raised, and CI installs exactly those and runs the suite. The first correct `joserfc` turned out to be later than the audit's 1.4: releases before 1.6.4 wrote about one EC key in 128 with a short coordinate, which is VER-003 from the other side |
| A test failed on Windows with Python 3.12 (PORT-001), another on a Windows that is not in English (PORT-002) | Fixed, and CI has a Windows job |
| Four rows of the threat model named a test that passes without the defence (TEST-001) | They name the test that fails without it |
| Client authentication and the token store were outside the mutation tool, and hid untested checks (TEST-002) | Four new targets. The tool also reports a mutation that is labelled *equivalent* and gets killed, which is how three wrong labels were found, two of them written for these targets. The first run of the two for authentication and tokens left thirteen survivors: two were equivalent, some had a test the tool was not running, and the rest got one |
| The verifier's main function was too long to read, and no type checker ran (CODE-001) | Split by phase; `mypy --strict` is part of the gate |
| CI actions were pinned by tag (SUPPLY-002) | By commit, and the Keycloak image by digest. The Python base image is not; see below |
| Documents that claimed too much, were out of date, or left out what a client needs (DOC-001 to 006) | Corrected, here and there in most of them. One source was cited for something it does not say |

Running the suite on the oldest supported versions found one thing that was not
in the report: an older Starlette has no limit on form fields, and counting
repeated ones took time in proportion to the square of their number. A request
may have 100 parameters.

## What reviewing the fixes found

The fixes were attacked in the same way before they were published.

That found eight more defects, three of them brought in by the fixes themselves:

| Found | Now |
|---|---|
| **The rewritten verifier passed, as tied to a token, a chain whose token a client had signed**, if the service key file held that client's key with characters in it that are not base64. The library skipped them and used the key; the new comparison could not read it, and took that for "nobody's". The published version refused it | The key compared is the key the library loaded. What is not an EC or RSA public key is not used |
| A `jti` used again after its first use had expired could end in a bare 500, when the client using it was at its quota | One entry forgotten in both places it was kept |
| A client was refused for quota while holding a record that could go, when the whole store was full as well | Room is looked for again after each record given up |
| **The server still issued a hop the verifier refuses**: an assertion longer than 300 seconds by less than a microsecond | Both read times to the microsecond, and it is one of the oddities tried |
| Evidence that failed because the server's clock had been set back between two tokens | A token is never dated before the one it came from |
| A password in a malformed `STS_ISSUER` was printed in the start-up error, and a limit of zero was refused without naming the setting | Neither |
| Host names such as `a..b` or `-` still got through as issuers, and URLs without a host as audiences | Refused |
| A record with a list for its audience reached the verifier's safety net instead of a check | It fails the check |

The first row is the reason the fixes were reviewed at all. The defect was in the
code written to compare keys more carefully, and every test passed. So did
comparing the published verifier with the new one on 123,000 altered bundles. It
was found by reading.

A further test was written for something noticed on the way: a mutation whose
line of source has been rewritten does nothing, and that was only visible at the
end of a long run. Now it fails the ordinary suite.

## What was run at the end

- Nearly all of the audit's own scripts. What they still report is what the next
  section keeps on purpose. A few cannot run to the end, because the server now
  refuses to start with the key or the resource they give it, and one imports a
  class that no longer exists.
- The audit's generator of random chains, which had found the server and the
  verifier at odds: 1,259 chains issued, all verified.
- The whole suite, on the current versions and on the oldest supported ones.
- 334 mutations: 322 noticed by a test, 12 labelled equivalent with the reason.
- The published verifier against the new one on altered bundles: none passes
  only with the new one.

## Not changed, and why

- **`response_types_supported: []` stays.** RFC 8414 lists the member as required
  (§2) and says that members with nothing in them must be omitted (§3.2). No
  document for this server satisfies both, and a client that finds a required
  member missing may refuse the document.
  [ADR 0001](../adr/0001-no-authorization-endpoint.md) now quotes both.
- **A resource may be a name and not a URI** (the other part of SPEC-006). RFC
  8707 wants a URI in `resource`; RFC 8693 allows a logical name in `audience`,
  and this server has one list for both. A fragment, a space, a URL with
  no possible host and the server's own address are refused; `backend` is not.
- **A repeated `resource` is `invalid_request`, and `/introspect` answers 400 to
  a caller that fails to authenticate** (SPEC-011). RFC 6749 §3.2 forbids the
  repetition before RFC 8707 gives it a meaning, and one token names one
  resource here. The 400 is [ADR 0003](../adr/0003-invalid-client-status-code.md).
  Both are now written down in [protocol.md](../protocol.md).
- **The verifier is still in the same package as the server** (ARCH-002). It is a
  fair criticism: an auditor who wants the verifier installs a web framework.
  `verifier/` imports nothing from `sts/` and needs only PyJWT and
  `cryptography`, so the directory can be copied and run. A second package is
  worth having when somebody outside this repository uses it.
- **The Python base image is pinned by tag.** It is a demonstration image, and a
  digest nobody updates keeps last year's vulnerabilities on purpose.

## Still open

Everything the threat model lists under "Not defended", and first among them the
one this audit came back to from several sides: **all state is in memory.**
Whatever evidence is kept now reaches its root, but it is still kept only while
the process lives and the store has room.

## Addendum: the fixes, audited in turn

**Same day, version 0.9.0.** A second report, in the same form, checked this document against a
fresh clone. All eight high findings were confirmed fixed, and nothing announced
here was missing from the code. Three new problems, none of them high:

| Found | Now |
|---|---|
| **The last client of a chain could erase the evidence of its own hop** (R2-002, medium). Nothing depends on the newest record, so asking for 2,000 tokens after it expired was enough, and no line of the log said so. The gaps in the threat model gave evidence up only at a restart or when the whole store was full | A hop another client signed no longer makes room for its holder's own tokens, and every hop that is discarded is named in the audit log. [ADR 0015](../adr/0015-evidence-is-part-of-the-token.md) is amended |
| `tools/mutate.py` stopped halfway on Windows when a test printed a byte the console's code page does not have (R2-001, low) | The output is read as UTF-8, and what is not is replaced. The same defect had been fixed in a test (PORT-002) without looking for it elsewhere; two other places that could have had it were changed as well |
| Three defences could be removed with no test failing (R2-003, low): a released `jti` forgotten in both places it is kept, the client keys in the bundle being compared with the service's, and a request being judged no earlier than its token | Each has a test and a mutation, and so has the answer to a chain that does not reach its root. The report's fifth, `application/` taken off a `typ` only once, changes no verdict, and is labelled equivalent |

**What was recommended for the first and not done.** The report's preferred fix
was to keep delegated hops out of the client's quota and discard them only when
the whole store is full. That undoes the 0.9.0 fix from the other side: one client
could then fill the store with expired hops, and what goes next is other people's
evidence. The hops have an allowance of their own instead, with a limit.

**What that leaves.** Two clients that work together, one signing and the other
exchanging, can still push an old hop out, with 2,000 new ones at most. Each one lost is in
the log. Only evidence that is written somewhere outside the process answers this
properly, and that is still not done.

**What reviewing this fix found.** The first version of it moved expired hops out
of the quota when the holder next needed room, and discarded those over the limit
at that moment. A client with more hops than its limit could therefore still
get rid of the oldest by asking for a token of its own. The limit is now applied
when a hop arrives and at no other time. The property-based test for it could also
fail on correct code, though rarely, and states a stronger rule now.

The first finding is worth a sentence more. The ADR said that evidence leaves
"from the newest end of a chain", which was true, and nobody asked whose end that
is.
