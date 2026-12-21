# How this project is built

Two rules, applied to every increment. They exist because the failure mode of a
security project is *looking* finished.

## 1. The step gate

Nothing advances on red.

```powershell
.\check.ps1
```

Runs, in order: format check → lint → unit tests → negative tests → interop and
differential → the whole suite again. Run it **before** starting a change and
**after** finishing one, so a failure is always attributable to the change in
front of you.

Warnings are errors (`filterwarnings = ["error", ...]` in `pyproject.toml`). Known
third-party deprecations are listed individually, so a *new* warning in a
security-sensitive dependency fails the build instead of scrolling past.

The gate has already earned its place: it caught two test files sharing the
basename `test_placeholder.py`, which pytest cannot import together. The unit
tests passed; the gate did not.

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

**All three reviews so far ended in "not sound enough to build the next phase
on".** That is the process working, not failing. In each case the fix was
re-verified with the same probe that demonstrated the defect, because a passing
suite is weaker evidence than reproducing the original attack and watching it
stop working.

Review claims are reproduced before being acted on. Across the three reviews
every claim checked this way was real, but the habit is still worth keeping:
a reviewer's confidence is not evidence, and fixing a non-defect adds risk for
nothing.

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

`tools/mutate.py` reports three outcomes per protection:

- **killed** — at least one test fails when the check is removed. The protection
  is tested.
- **equivalent** — removing the check alone cannot change any outcome, because
  another check covers it. Six are labelled, each with the reason, and each
  demonstrated rather than assumed. A wrongly labelled equivalent is an untested
  protection hiding behind a comment.
- **SURVIVED** — nothing failed. Either the protection has no test, or the suite
  is flaky.

**That last ambiguity is real and currently unresolved.** Survivors move between
runs of the same code. One cause was found and fixed — test assertions had a
60-second life and could expire mid-test under load — but the rest is not
diagnosed. So a survivor is a prompt to check that protection on its own, not a
conclusion. Every survivor reported so far has been killed when run individually.

### Mutate a copy, never the working tree

At Phase 3 the review was told to mutate project files in place and restore
them afterwards. It did exactly that — and because the author kept running the
suite at the same time, the two raced. The result looked like an intermittent
failure in the cycle rule: the same test passed alone, failed in the full suite,
and a different test failed on each run. There was no such bug. `sts/exchange.py`
simply had `if actor.client_id in actors:` rewritten to `if False:` at the moment
the suite ran.

Two rules follow, and they cost nothing:

1. Mutation runs work on a **copy of the repository**, never the shared working
   tree. `tools/mutate.py` enforces this and refuses to start on a dirty tree.
2. While a mutation run is in flight, nothing else runs the suite. If a result
   must be checked, check `git status` first.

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

`TestClient` exercises the app in-process. It does not prove the module-level
`app = create_app()` boots under a real ASGI server with default settings, so a
boot smoke test against `uvicorn` is run separately at each phase boundary. The
first one found nothing, but it is the only check that would catch a broken
default configuration.
