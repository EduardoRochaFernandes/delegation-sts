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

## Still open

1. **No independent review of the mechanism.** Every review in this directory
   was done inside the project. `dlg+jwt` has not been read by anyone working on
   the IETF drafts it borrows from, and nobody outside has tried to break it.
   That is the next thing worth having, and it is not something more tests can
   stand in for.
2. **The first-hop assertion is not bound to one root token**, and the delegator
   cannot name a target audience.
3. **Records without a token are still the server's word**, and revocation is
   signed by nobody. A signed export would cover the first.
4. **The verifier does not re-check who may exchange** (`serves_audiences`,
   `may_target_audiences`). Those rules are about audiences, which are unsigned
   without the tokens.
5. **The service's keys have to be archived by the operator** while they are
   published. Nothing in the project does it.
6. Bearer tokens; no persistence; one process; no lock file or dependency
   audit. Unchanged from review 0006.
