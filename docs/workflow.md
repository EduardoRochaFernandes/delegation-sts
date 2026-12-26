# How this project is built

Two rules, applied to every increment. They exist because the failure mode of a
security project is *looking* finished.

## 1. The step gate

Nothing advances on red.

```powershell
.\check.ps1
```

Runs, in order: format check → lint → types (`mypy --strict`) → unit tests → negative tests → interop and
differential → the whole suite again. The differential tests need a running
Keycloak and are skipped without one ([keycloak-comparison.md](keycloak-comparison.md));
CI starts one and runs them on every push. Run it **before** starting a change and
**after** finishing one, so a failure is always attributable to the change in
front of you.

Warnings are errors (`filterwarnings = ["error", ...]` in `pyproject.toml`). Known
third-party deprecations are listed individually, so a *new* warning in a
security-sensitive dependency fails the build instead of scrolling past.

The gate has already earned its place: it caught two test files sharing the
basename `test_placeholder.py`, which pytest cannot import together. The unit
tests passed; the gate did not.

### What the layers are for

Rejecting correctly is the skill this project is about, so most of the suite is
about refusals.

| Layer | What it establishes |
|---|---|
| `tests/unit` | Each component does what it says |
| `tests/negative` | Bad input is refused, including property-based tests that state rules ("no altered assertion ever verifies") and let Hypothesis look for counter-examples |
| `tests/interop` | A different JOSE library accepts the server's tokens; the verifier passes every hop the server issues for a long list of odd assertions; both demos run end to end |
| `tests/differential` | Same requests against a real Keycloak |
| `tools/mutate.py` | Removes a listed set of security checks one at a time — in the verifier, the hop-assertion code, the exchange, client authentication, keys, the token store, the evidence path, the registry's rules, the DPoP checks and the HTTP surface — and requires a test to notice each. A test that survives its own mutation is decoration |

```powershell
.\check.ps1                                   # format, lint, types, every layer   (./check.sh elsewhere)
.\.venv\Scripts\python.exe tools\mutate.py    # mutation tests, on copies of the tree; takes the best part of an hour
```

The mutation list is hand-written and covers what it lists, not every line. Give
it the name of a target, such as `exchange`, to run part of it.

## 2. Adversarial review of every increment

Each increment gets an adversarial review pass that works from the code and the
increment's stated claim only — never from the conclusions already drawn about
it. It looks for defects in this priority order:

1. Security: key leakage, key confusion, unsafe algorithms, rotation states where
   tokens cannot be verified or cannot be signed, and whether the locking is real
   or decorative.
2. Spec conformance, member by member, against the RFC text — including anything
   advertised in metadata that the server does not actually implement.
3. Test quality: which tests would still pass if the implementation were subtly
   wrong. Tautological assertions and tests that test the mock.
4. Python and library correctness.

The pass is explicitly not a sign-off: findings that could not be confirmed are
kept separate from findings that were verified by running something. Findings are fixed and the gate re-run
before the next increment starts.

### Review log

| Increment | Date | Outcome |
|---|---|---|
| Phase 1a — keystore, JWKS, metadata | 2026-12-19/20 | 14 findings fixed, 1 further defect found by the new tests, 7 accepted with reasons. Verdict: "not sound enough to build Phase 1b on". [Review 0001](reviews/0001-phase-1a.md) |
| Phase 1b — client authentication | 2026-12-20 | 2 high defects (replay in the skew window, cross-client lockout) plus 7 smaller ones fixed; 4 accepted. Verdict: "not yet sound enough for Phase 2". [Review 0002](reviews/0002-phase-1b.md) |
| Phase 2 — token issuance, introspection, revocation | 2026-12-20 | 8 defects fixed, 4 accepted. The decisive finding was that the suite could not detect missing signature verification at all. [Review 0003](reviews/0003-phase-2.md) |
| Phase 3 — RFC 8693 token exchange | 2026-12-20 | 5 code defects fixed, 3 accepted; **five protections had no test at all**, each confirmed by a surviving mutation. All nine now fail a test. [Review 0004](reviews/0004-phase-3.md) |
| Phase 4 — signed hop assertions, offline verifier | 2026-12-20/21 | 1 critical (the verifier trusted keys from the bundle it was checking), 2 high, several smaller; all fixed. [Review 0005](reviews/0005-phase-4.md) |
| Phase 5 — evidence export, comparison, hardening | 2026-12-23 | Found by the work itself: the project could not be installed from a clean clone, four verifier defects surfaced by property-based tests, and a public claim about a Keycloak issue that the issue did not support. [Review 0006](reviews/0006-phase-5.md) |
| A cold read of the published repository | 2026-12-23 | The central claim held; revocation did not reach the exchange endpoint, any client could erase others' evidence, the verifier failed genuine evidence and crashed on some input, the audit log was never written, and the hands-on commands did not work. All fixed. [Review 0006, addendum](reviews/0006-phase-5.md) |
| A second cold read, after those fixes | 2026-12-23 | The server-side claim held again. The verifier passed a bundle with no signature in it and a chain over a subject who never signed; a 503 still spent the delegator's assertion; an RFC was claimed and half implemented. All fixed. [Review 0006, second addendum](reviews/0006-phase-5.md) |
| After publication — token-bound evidence, governance | 2026-12-23/24 | Three of eight weaknesses in a written assessment fixed, then two defects and the gaps within reach from a hands-on evaluation. [Review 0007](reviews/0007-after-publication.md) |
| Phase 6 — sender-constrained tokens | 2026-12-24 | A 512-bit key accepted as a proof key, one key with many thumbprints, a reference check that let any proof in. All fixed. [Review 0008](reviews/0008-phase-6.md) |
| A full audit of 0.8.0 | 2026-12-26 | 50 findings. No forged chain passed; genuine ones could be unverifiable or be erased by others. [Review 0009](reviews/0009-full-audit.md) |
| A second audit, of 0.9.0 | 2026-12-26 | The fixes confirmed. The last client of a chain could still erase its own hop, and three defences had no test. [Review 0009, addendum](reviews/0009-full-audit.md) |

**Every review ended with defects that had to be fixed before the next phase.**
That is the process working, not failing. In each case the fix was re-verified
with the same probe that demonstrated the defect, because a passing suite is
weaker evidence than reproducing the original attack and watching it stop
working.

Review claims are reproduced before being acted on. Across the reviews
every claim checked this way was real, but the habit is still worth keeping:
a reviewer's confidence is not evidence, and fixing a non-defect adds risk for
nothing. What a review recommends is a separate question from what it found:
review 0009 lists the recommendations that were not followed, and why.

## Mutation testing

Added at Phase 2, because review 0003 showed a green suite proving nothing where
it mattered most: deleting signature verification from `lookup_token` left all 64
token tests passing. The forgery tests used `jti` values that were not in the
store, so the lookup failed for the wrong reason and the tests passed by accident.

From here on, a test that claims to prove a *verification* step is itself checked
by breaking that step and watching the test fail. The mutations used so far:
remove signature verification, remove the issuer check, remove the `typ` check —
0 failures before, 4 / 1 / 1 after.

At Phase 3 the same exercise found **five protections with no test whatsoever**:
the subject-token scope ceiling, the lifetime cap, the own-token entitlement
branch, the `actor_token` liveness check and the hard chain ceiling. In every
case the reason was the same — **the fixture let the test fire on a different
condition from the one it named.** An actor registered too narrowly, a client
that satisfied both entitlement branches, two timestamps taken in the same
second. The lesson is narrower than "write more tests": when a test names a
rule, build the fixture so that *only* that rule can make it pass.

**A test that survives its own mutation is decoration.**

### What the harness can and cannot tell you

`tools/mutate.py` reports these outcomes per protection. At the end of Phase 5:
78 mutations, 70 killed, 8 equivalent, none surviving. After the fixes in
[review 0007](reviews/0007-after-publication.md): 115, then 156 with a fifth
target for the registry's rules; 146 killed, 10 equivalent, none surviving.
After Phase 6, with a sixth target for DPoP: 219. After
[review 0009](reviews/0009-full-audit.md), with four more for keys, client
authentication, the token store and the HTTP surface: 334, and 352 after its
addendum.

- **killed** — a test fails when the check is removed, and the harness names it.
  The protection is tested.
- **equivalent** — removing the check alone cannot change any outcome, because
  another check covers it. Every one is labelled with the reason, and each
  demonstrated rather than assumed. Two mutations that are equivalent in what
  they accept can still differ in the reason they log.
- **wrongly labelled** — a mutation labelled equivalent was killed. The label is
  wrong, and would have hidden the day the test stopped noticing. Reported as a
  failure since review 0009, which found three.
- **SURVIVED** — every test still passed. The protection has no test.
- **BROKEN RUN** — pytest did not reach a verdict (it could not collect the
  tests, or was interrupted). Reported separately and never counted as killed.

**For a while survivors moved between runs of the same code**, and each one was
killed when run on its own. Two causes were found. Test assertions had a
60-second life and could expire mid-run under load. And the harness mutated the
working tree in place and counted `FAILED` lines: anything that touched the tree
during a run — an edit, another test run — could turn a run into a collection
error, which prints `ERROR`, not `FAILED`, and was therefore read as "nothing
failed". Phase 5 reproduced this exactly, by editing a file during a run and
watching five tested protections be reported as survivors. The harness now works
on a copy and reads the exit status. See [review 0006](reviews/0006-phase-5.md).

### Mutate a copy, never the working tree

At Phase 3 the review mutated project files in place and restored them
afterwards — and because the suite was being run at the same time, the two
raced. The result looked like an intermittent
failure in the cycle rule: the same test passed alone, failed in the full suite,
and a different test failed on each run. There was no such bug. `sts/exchange.py`
simply had `if actor.client_id in actors:` rewritten to `if False:` at the moment
the suite ran.

Two rules follow, and they cost nothing:

1. Mutation runs work on a **copy of the repository**, never the shared working
   tree. `tools/mutate.py` copies the project to a temporary directory, once
   for each mutation it tries at the same time (`--jobs`), and mutates only
   those.
2. A run is judged by pytest's exit status, after checking that the unmutated
   copy passes.

The wasted effort here was small. The dangerous version of this mistake is the
opposite one: a mutation left in place, a green suite, and a conclusion drawn
from it.

## Increment checklist

- [ ] `.\check.ps1` green before starting
- [ ] Change made, with tests written alongside, not after
- [ ] Negative tests added for anything the change should now reject
- [ ] `.\check.ps1` green again
- [ ] Adversarial review pass run against the new code
- [ ] Findings fixed, or recorded in the threat model as accepted with a reason
- [ ] `.\check.ps1` green a third time
- [ ] ADR written if a real decision was made
- [ ] `docs/threat-model.md` updated if the defended/not-defended lists changed

## A note on what the tests do not prove

Almost every test drives the application in-process through `TestClient`. That
does not prove that `sts.app:app`, the application `uvicorn` is pointed at, boots
under a real ASGI server from environment variables alone. A few do:
`tests/interop/test_live_demo.py` starts `uvicorn` as a separate process,
configured only through the environment, and runs the whole chain over a socket;
`test_audit_log.py` and `test_startup.py` start it to see what it logs and how
it refuses.
CI also builds the container image and runs the same demo with
`docker compose`, which is the only place the image is exercised.
