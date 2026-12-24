# Review 0007 — After publication

**Date:** 2026-12-24 · **Method:** two passes. First, a written assessment of
the published repository at commit `0a1c6fa`: it read the server core, the
verifier, the README and the threat model, did not run the tests, and listed
eight weaknesses. Each was checked against the code before anything was changed.
Second, an adversarial review of the three fixes that followed, with a probe
script for every claim.

## The eight weaknesses, and what each turned out to be

| Weakness named | Accurate? | Outcome |
|---|---|---|
| **Nothing ties a bundle to anything the server signed**, so one can be assembled around a single genuine assertion. The token already carries a signed `chain_hash`; reading it would close most of this | Yes. Recorded as open in review 0006 | **Fixed**, §1 |
| The first-hop assertion is not bound to one particular token | Yes. In the threat model since Phase 4 | Open |
| The delegator does not control the target audience | Yes. Documented | Open |
| Bearer tokens, no DPoP or mTLS | Yes. Documented as the largest gap | Open |
| No persistence, single process | Yes. Documented | Open |
| **The verifier does not know a key's history**: after a client rotates, legitimate old hops stop verifying | Partly. It already picked a key by `kid` from a list, so a file holding both keys worked. What it could not say was *when* each key counted, so the old key, once kept, signed for ever | **Fixed**, §3 |
| **The server refuses cycles and the verifier does not** | Yes, and written down nowhere | **Fixed**, §2 |
| Maturity: days of work, one author, no outside users; the "adversarial reviews" are the project's own, there is no independent review of the mechanism, and `dlg+jwt` is not a standard | Yes | Not something a commit fixes. See "Still open" |

Three of eight were things the code could fix. The numbers quoted in the
assessment were checked too: 486 test functions and 4 772 lines in `sts/` and
`verifier/` at that commit, against "about 490" and "about 4 800".

## 1. A bundle can now be checked against a token the service signed

[ADR 0010](../adr/0010-token-bound-evidence.md) has the decision. In short: the
verifier takes the newest access token and the service's public keys, both from
the auditor, and requires the record to agree with the token in every claim the
service signs, including the chain hash it has just recomputed from the
assertions. A rewritten record no longer agrees; a bundle typed by hand has no
token.

The claim had been in the token since Phase 4, with a comment saying a resource
server could hand it to the verifier. For two phases and two cold reads nobody,
including the author of the comment, noticed that the verifier had no way to
receive it.

`test_what_a_bundle_takes_on_the_servers_word` was left exactly as it was. It
pins what an auditor with only a bundle gets, and that has not changed. Its new
companion pins where the boundary moves to when the tokens are supplied: the
audience and both scopes stop being free, and revocation does not.

## 2. The verifier refuses the chains the server refuses

The server will not issue a chain in which a client acts twice, or in which the
subject of an already delegated token acts on it. Every signature in such a
chain can be genuine, so no existing check noticed one.

The test for this does not trust either side's reading of the rule. It takes
every chain of up to three hops among three clients — thirty-nine of them — asks
a real server for each, builds the same chain by hand with the same clients'
real keys, and requires the verifier's verdict to equal the server's. Before the
fix the verifier accepted all thirty-nine. The server issues nine.

A client exchanging its own fresh token is allowed by the server
([ADR 0006](../adr/0006-who-may-exchange.md)) and so is allowed here; one
mutation in the harness is the mistake of refusing it.

## 3. A trusted key may have dates

[ADR 0011](../adr/0011-key-validity-periods.md). A JWK in the auditor's file may
carry `nbf` and `exp`, and a hop counts only if its token was issued inside its
key's period. The server's registry refuses those members, because it would not
enforce them and a key that looked as if it expired by itself is a trap.

## What the adversarial review of the fixes found

It found no way to be told "the service signed for this chain" without a key the
auditor had supplied as the service's. It did find these, each reproduced before
it was touched:

| Found | Cause | Now |
|---|---|---|
| **A client could be shown as the service**: `agent` starts a chain with itself, types the bundle, signs an access token with its own client key, and gets the full verdict whenever the file given as the service's keys has that key in it — the bundle's own keys, the client key file, or the two sets merged | The token check trusted the key set it was given and never asked whose keys were in it. It takes an auditor's mistake, and the verifier was holding everything needed to catch it | A key that verifies a token must not also be a client's key, from the trusted set or the bundle. A key marked for encryption is not used at all |
| **A genuine token saved by Windows PowerShell failed** as "not a well-formed JWT" | A UTF-8 byte-order mark in front of it; the documents use PowerShell and did not say how to save a token | All four input files are read with or without the mark, and `operating.md` says how to save one |
| `"exp": null` on a key was read as no limit, against what ADR 0011 said | `is not None` where "is present" was meant | Present is present, and fails |
| A validity period up to two clock tolerances inside out let a hop through | The tolerance was applied to each edge separately | A period that ends before it begins is refused |
| A 400-digit `exp` reached the catch-all net instead of a check | `math.isfinite` converts an integer to a float first | Integers are bounded before that |
| `bound: true` was reported on a FAIL | The token matched, then `--as-of` failed | A chain that fails is never reported as bound |
| An older token alone printed "matches this record" and, two lines down, "nothing here was checked against a token"; and a test pinned the second sentence | Two verdict texts for three situations | A third text, and `--require-bound` for a caller that reads only the exit status |
| A client that kept its `kid` across a rotation could not have a history at all | Two keys with one `kid` were always "no key" | The one valid at that moment is used; if that does not single one out, there is no key |
| The text output died with a traceback on a character the console could not show, taking the verdict with it. The token's `typ` and `kid`, echoed in messages, were two new ways to cause it | Printing somebody else's text with the console's own codec | Escaped instead |
| With the registry as anchor, the verifier passed chains the server refuses for depth (`max_delegation_depth`) | Only the assertion's own `max_depth` was checked. This predates the fixes; the review found it while testing the new cycle rule | Applied, and added to the server-versus-verifier test under three registries |
| Five checks no test pinned: the key judged at the record's time and not the assertion's; the algorithm taken from the key; the `kid` guard; the tolerance on the service key's period; rounding down to the second | In each case the tests used inputs where the right rule and the wrong one agree | One test each, built so that they disagree, and a mutation for each |
| ADR 0010 argued for the token over a signed export partly on grounds that do not hold: that a token proves *when* it was signed, and that it reaches the auditor from a second source. The PASS text inherited the first | Reasoning written before the limits were | Rewritten. The verifier cannot tell when a token was signed, and in both demos token and bundle arrive together |
| Smaller overstatements: "exactly that record's" where scope is compared as a set and times to the second; a threat-model row about chains the server would never issue that was true only of cycles; and a superseded ADR citing a test that no longer exists | | Corrected |

The same lesson as review 0006, a third time: a test that names a rule has to
use an input on which that rule and its nearest wrong neighbour give different
answers. Five of the new tests did not.

## What was checked

- `check.ps1`: format, lint, and 763 tests passing — 429 unit, 320 negative,
  14 interoperability. The 21 comparisons against Keycloak are skipped without a
  Keycloak and run in CI.
- `tools/mutate.py`: 112 mutations across the four targets, 104 killed, 8
  equivalent, none surviving. The verifier's share went from 41 to 75; all 34
  new ones are killed. One of them, the console encoding, was added after the
  local run and checked by hand against a mutated copy; CI runs the whole list.
- Both demos run and exit 0. Each now rewrites a record without touching a
  signature and shows PASS without the token and FAIL with it.
- The differential tests against Keycloak are unaffected by this change and run
  in CI.

## Addendum: a hands-on evaluation

A third pass, from outside the code: the repository at `17e8430` was cloned,
installed, run and attacked as a hiring committee would, with some 175 requests
of the evaluator's own against a live server. It reported no authentication
bypass, privilege escalation, scope widening, replay or server error, and that
every significant design weakness it reproduced was already in the threat
model. It also found two things that were not.

| Found | Cause | Now |
|---|---|---|
| **An unauthenticated request could forge a line in the audit log.** `POST /token%0A<a whole fake log line>` with the wrong content type left the refusal on one line and `token_issued client_id=admin …` on the next, timestamp and all. Reproduced with one request | The path of a refused request was logged as it arrived. Client ids were already quoted; the path, which an unauthenticated caller chooses, was not. No test had ever put a control character in a path | The rule is on the audit logger, not at each call: a line that is not printable has every such character escaped, so it holds for values not logged yet. The path is also quoted and cut at 200 characters |
| **"The server refuses to start" with several workers was not what happened.** With `WEB_CONCURRENCY=2` the process never exited: the application raised at import, `uvicorn`'s supervisor restarted the worker, and that repeated for as long as it was left | The guard was written and tested as a function that raises. Nobody ran it under the supervisor it exists for | It refuses to *serve*: every request, the health check included, gets `503`, nothing is configured, and the reason is logged at `CRITICAL`. One test starts `uvicorn` with two workers as a real process and asks it |

Both are the same kind of mistake as the others in this file: a claim checked
at the level of a function, where the failure was in how that function met
something outside it — a log reader, a process supervisor.

The evaluation's reservations about scope are fair and are not fixed by this
change. They are listed below as item 7.

Checked after these two fixes: `check.ps1` green with 776 tests passing (429
unit, 333 negative, 14 interoperability; the 21 Keycloak comparisons run in CI);
the mutation target that covers `sts/app.py` run again, 10 mutations, 9 killed
and 1 equivalent, which brings the list to 115 with 107 killed and the same 8
equivalent; and both demos.

## Second addendum: the declared gaps that were within reach

The same evaluation reproduced, at runtime, five weaknesses the threat model
already listed, and gave its two lowest scores to identity governance and to
governance, risk and compliance. Declaring a gap is not closing it. Four of the
five were small enough to close, and the governance criticism was fair.

| Gap, as it was | Now |
|---|---|
| Any registered client could ask for a token for any configured resource | `may_request_audiences` per client; `require_audience_entitlements` for a deployment that wants allow-lists throughout. A refusal looks like an unknown resource |
| A client allowed to introspect could introspect everything | `may_introspect_audiences`: the tokens addressed to the resources named, for introspection and evidence export, not revocation. The global flag stays for compatibility and is reported by the review |
| A first-hop assertion could be spent on any token its delegator held | A delegator may name the token (`dlg.token_jti`), and a deployment may require it. [ADR 0012](../adr/0012-assertion-names-token-and-destination.md) |
| A delegator could not say where its authority might be taken | It may (`dlg.resource`). Same ADR |
| A registration never ended, and nothing said who answered for it | `owner`, `purpose`, `approved_by`, `valid_until`; owner and approver may not be the same party; a registration stops on its date, checked on every request; `python -m sts.review` prints the registry as an access review. [ADR 0013](../adr/0013-who-answers-for-a-client.md), [governance.md](../governance.md) |
| Nothing related the project to a control framework | [control-mapping.md](../control-mapping.md), which keeps "supports a control" apart from "is a control", and claims no compliance |

Two things were learned on the way.

**An empty list and an absent list are different statements.** The first
version of the audience lists treated both as "any", as `may_target_audiences`
always had. The access review then reported every service as able to request a
token for any resource, and there was no way to write "this one never asks for
a token of its own" short of the deployment-wide switch. Absent now means
nobody decided; written means decided, and empty means none. It was the review
tool, run on the project's own example file, that showed this.

**A stronger mechanism changed what the demo could demonstrate.** Once the demo's
delegators named their destinations, rewriting a record's audience by hand
stopped passing without the token: the delegator's own signature caught it. The
step that showed "passes without the token, fails with it" had to move to a
field no delegator signs, the expiry. Both are now in the demo, one after the
other.

Not attempted, and still the two largest gaps: **sender-constrained tokens**
(DPoP) and **durable state**. Each is a phase of work in its own right and
neither is something to add in the margin of a review.

### What the adversarial review of this round found

No way to obtain a token outside a limit in strict mode, to tell "not entitled"
from "no such resource" on the wire, to read another audience's token, or to
spend an assertion on a token it did not name. It did find these, and each was
reproduced before it was changed.

| Found | Cause | Now |
|---|---|---|
| **A client held to one resource reached any other in two requests**: ask for the one it may have, sign a hop to itself, exchange its own token for anything | The request limit was applied to requests and not to the other way of getting a token of one's own. The threat model said such an exchange "gains nothing it could not request directly", which this change had just made false | The request limit applies to an exchange of one's own token |
| **`dlg.resource` limited one hop and no further.** The next delegator said nothing, and the authority went on to a resource the first had never named | The set was checked once, stored on the assertion, and never read again. Scope and depth are carried down a chain; this was not | Carried on the token and intersected at every hop, in the server and in the verifier. A delegator names everywhere its authority may *ever* go |
| **The verifier ignored `valid_until`.** With the registry as anchor, a client marked inactive was not trusted and a client years past its end date was | The date was new and only the server learned it | The verifier, given the registry, refuses a hop that involves a client after its end date |
| **A chain went on growing after the identity it acted for had ended**, and with hop proofs switched off nobody's status was consulted at all. ADR 0013 said the opposite | Only the *delegator* of each hop was checked | An exchange is refused when the chain's subject, or the holder of the token, is not usable |
| A client name, an audience or a client id with a line break in it printed as a forged block in the access review | The governance fields were validated as one printable line; the older fields were not | All of them are, and the report escapes what it prints regardless |
| `"serves_audiences": null` had always loaded and stopped loading; `"may_target_audiences": []` changed meaning with no note for someone upgrading | The first was an accident of the rewrite. The second was deliberate and under-announced | `null` is absent again; operating.md has an upgrade note |
| The audit log gave one reason, `invalid_target`, for an unknown resource, a resource the client may not have, and two parameters that disagree; a list with a typing mistake in it refused everything with no sign of why | The wire answer has to be uniform. The log did not | Four distinct reasons in the log, and a warning at start-up for a list naming a resource the server does not serve |
| The metadata could say a token binding was required while an exchange with no assertion at all went through | Two settings that contradict each other were both accepted | Refused at start-up |
| An access review could not come out clean for a resource server that only receives tokens, so a pipeline using it as a gate pushed towards *more* privilege | A finding that mistook "serves a resource" for "must be able to call onward" | Removed. Placeholders (`-`, `n/a`) and an end date decades away are reported instead |
| The review tool exited 1, the status for "there are findings", on a file it could not decode | Exceptions the loader did not expect | Unreadable is always 2 |
| A client or a field written twice in the registry loaded, the second silently replacing the first | The JSON parser's default | Refused |
| Owner and approver differing only by a double space, full-width letters or the encoding of an accent passed as two parties | Compared after case-folding only | Compared after normalisation. A look-alike from another alphabet still passes, and a test pins that as the boundary |
| `valid_until: "2027-06-30"` stopped working as 30 June began | A date was read as midnight at its start | A bare date is the whole of that day |
| Several statements in the new documents were stale within hours of being written: a roadmap item already done, three documents still naming only the old introspection flag, a claim about the review tool that is untrue under one setting | Written before the code settled | Corrected |

Two of these are the lesson of review 0006 again, in a new place. A limit was
added in one place and not in the other way of reaching the same thing: the
request limit and the exchange of one's own token. And a rule that narrows down
a chain was added without being carried down the chain. Scope, depth and now
destination are the three things a delegator bounds, and the third was
implemented as if it were a property of one hop.

Checked after this round: `check.ps1` green with 969 tests passing (566 unit,
389 negative, 14 interoperability; the 21 Keycloak comparisons run in CI).
`tools/mutate.py` over all five targets: 156 mutations, 146 killed, 10
equivalent, none surviving. The whole list was run once and left four
survivors, each a check with no test that only it could fail; four tests were
added and those four mutations run again by themselves. CI runs the list from
the top. Both demos, and the reviewer's own scripts for the findings above.

## Still open

1. **No independent review of the mechanism.** Every review in this directory
   was done inside the project. `dlg+jwt` has not been read by anyone working on
   the IETF drafts it borrows from, and nobody outside has tried to break it.
   That is the next thing worth having, and it is not something more tests can
   stand in for.
2. **Naming the token and the destination is the delegator's option.** A chain
   whose assertions use neither has the gaps it had; a deployment can require
   the first and not the second.
3. **Records without a token are still the server's word**, and revocation is
   signed by nobody. A signed export would cover the first.
4. **The verifier does not re-check who may exchange** (`serves_audiences`,
   `may_target_audiences`). Those rules are about audiences, which are unsigned
   without the tokens.
5. **The service's keys have to be archived by the operator** while they are
   published. Nothing in the project does it.
6. Bearer tokens; no persistence; one process; no lock file or dependency
   audit. Unchanged from review 0006.
7. **Identity governance beyond the registry.** The registry now records an
   owner, a purpose, an approver and an end date, and can be reviewed. There is
   still no directory behind those names, no joiner-mover-leaver process, no
   entitlement catalogue, no certification campaign and no federation, and the
   limits on what a client may reach are opt-in. [governance.md](../governance.md)
   says where the line is.
8. **No operator-side revocation and no registry reload.** Ending an identity
   early still means a restart, which loses the evidence about it.
