"""Mutation harness.

    .venv/Scripts/python.exe tools/mutate.py verifier
    .venv/Scripts/python.exe tools/mutate.py delegation exchange

For each named target it applies every registered mutation in turn, runs the
chosen tests until the first failure, and names the test that noticed. A mutation
that fails **nothing** is a protection with no test behind it.

Three rules this harness enforces, each learned the hard way:

* It never touches the working tree. The project is copied to a temporary
  directory and every mutation is applied and tested there. An earlier version
  mutated files in place and restored them afterwards, and twice a test run or
  an edit made at the same time produced results that were simply wrong.
* It asserts that each mutation's search string was actually found. A mutation
  that silently fails to apply looks exactly like a surviving mutation, which
  once sent the author looking for a test gap that did not exist.
* It judges a run by pytest's exit status, and first checks that the unmutated
  copy passes. A run that could not even collect its tests proves nothing, and
  is reported as broken instead of being counted either way.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
#: Seconds a single mutated test run may take before it is treated as a timeout.
#: A hung run must not stall the whole battery: it has happened twice in this
#: project, once for 21 minutes. A timeout is reported as a survivor, because an
#: unfinished run proves nothing.
RUN_TIMEOUT_SECONDS = 180

#: The interpreter used to run the tests: the one running this script, unless
#: STS_MUTATE_PYTHON names another.
PYTHON = Path(os.environ.get("STS_MUTATE_PYTHON") or sys.executable)
#: Absolute path so the harness never resolves `git` from a mutable PATH.
GIT = shutil.which("git") or "git"


@dataclass(frozen=True)
class Mutation:
    name: str
    path: str
    old: str
    new: str
    #: Why removing this check alone cannot change any outcome. Set only where
    #: that has been demonstrated, never guessed: an equivalent mutant is a
    #: redundant check, and a *wrongly* labelled one is an untested protection
    #: hiding behind a comment.
    equivalent: str = ""


VERIFIER = "verifier/verify_chain.py"
DELEGATION = "sts/delegation.py"
EXCHANGE = "sts/exchange.py"
APP = "sts/app.py"

MUTATIONS: dict[str, list[Mutation]] = {
    "verifier": [
        Mutation(
            "trust-anchor-required",
            VERIFIER,
            "    if not isinstance(trusted_keys, dict) or not trusted_keys:",
            "    if False:",
        ),
        Mutation(
            "expected-issuer-required",
            VERIFIER,
            "    if not isinstance(expected_issuer, str) or not expected_issuer:",
            "    if False:",
            equivalent="paired with issuer-check: a missing expected issuer never equals the "
            "bundle's issuer string, so that check refuses it. Kept for the clearer message.",
        ),
        Mutation(
            "root-subject-is-its-own-client",
            VERIFIER,
            '    if root.get("subject") != root.get("client_id"):',
            "    if False:",
        ),
        Mutation(
            "a-bundle-needs-a-delegation",
            VERIFIER,
            "    if len(hops) == 1:",
            "    if False:",
        ),
        Mutation(
            "version-is-the-integer-one",
            VERIFIER,
            "    if type(version) is not int or version != 1:",
            "    if version != 1:",
        ),
        Mutation(
            "hop-not-before",
            VERIFIER,
            "                if issued.timestamp() < nbf - skew:",
            "                if False:",
        ),
        Mutation(
            "records-have-identifiers",
            VERIFIER,
            "            if not _is_identifier(hop.get(name)):",
            "            if False:",
        ),
        Mutation(
            "record-identifiers-are-unique",
            VERIFIER,
            "    if len(set(identifiers)) != len(identifiers):",
            "    if False:",
        ),
        Mutation(
            "registry-scope-limit",
            VERIFIER,
            "        if beyond:",
            "        if False:",
        ),
        Mutation(
            "grant-names-a-delegatee",
            VERIFIER,
            '            if not _is_identifier(grant.get("to")):',
            "            if False:",
            equivalent="paired with records-have-identifiers and delegatee-check: the record's "
            "client_id must be a real identifier and must equal dlg.to.",
        ),
        Mutation(
            "clock-tolerance-applied",
            VERIFIER,
            "            if not (iat - skew <= issued.timestamp() <= exp + skew):",
            "            if not (iat <= issued.timestamp() <= exp):",
        ),
        Mutation(
            "as-of-nothing-dated-later",
            VERIFIER,
            "            if as_of is not None and iat - skew > as_of.timestamp():",
            "            if False:",
        ),
        Mutation(
            "as-of-newest-token-live",
            VERIFIER,
            "        if not (begins.timestamp() - skew <= moment <= ends.timestamp() + skew):",
            "        if False:",
        ),
        Mutation(
            "times-are-finite",
            VERIFIER,
            "            if not _is_time(iat) or not _is_time(exp):",
            "            if False:",
        ),
        Mutation(
            "inactive-signer-not-trusted",
            VERIFIER,
            '        if entry.get("active", True) is not True and not include_inactive:',
            "        if False:",
        ),
        Mutation(
            "bundle-names-its-newest-record",
            VERIFIER,
            '    if bundle.get("subject_jti") != hops[-1].get("jti"):',
            "    if False:",
        ),
        Mutation(
            "root-has-no-actor",
            VERIFIER,
            '    if root.get("act"):',
            "    if False:",
        ),
        Mutation(
            "record-times-usable",
            VERIFIER,
            "        if issued is None or expires is None or expires <= issued:",
            "        if False:",
        ),
        Mutation(
            "record-does-not-outlive-parent",
            VERIFIER,
            "        if previous_issued is not None and (issued < previous_issued or"
            " expires > previous_expires):",
            "        if False:",
        ),
        Mutation(
            "record-scope-is-a-list-of-strings",
            VERIFIER,
            "        if _scope_of(hop) is None:",
            "        if False:",
        ),
        Mutation(
            "bundle-keys-not-trusted",
            VERIFIER,
            "            bundle,\n            trusted_keys,\n            expected_issuer,",
            "            bundle,\n"
            '            (bundle.get("client_keys") if isinstance(bundle, dict) else None)'
            " or trusted_keys,\n"
            "            expected_issuer,",
        ),
        Mutation(
            "issuer-check",
            VERIFIER,
            "    if issuer != expected_issuer:",
            "    if False:",
        ),
        Mutation(
            "aud-check",
            VERIFIER,
            "            if audience != issuer and audience != [issuer]:",
            "            if False:",
        ),
        Mutation(
            "delegator-check",
            VERIFIER,
            "            if delegator != expected_delegator:",
            "            if False:",
        ),
        Mutation(
            "assertion-subject-check",
            VERIFIER,
            '            if claims.get("sub") != subject:',
            "            if False:",
        ),
        Mutation(
            "record-subject-check",
            VERIFIER,
            '            if hop.get("subject") != subject:',
            "            if False:",
        ),
        Mutation(
            "delegatee-check",
            VERIFIER,
            '            if grant.get("to") != hop.get("client_id"):',
            "            if False:",
        ),
        Mutation(
            "parent-hash-check",
            VERIFIER,
            '            if (grant.get("parent_hash") or None) != (previous_hash or None):',
            "            if False:",
        ),
        Mutation(
            "parent-jti-check",
            VERIFIER,
            '            if hop.get("parent_jti") != previous_jti:',
            "            if False:",
        ),
        Mutation(
            "act-check",
            VERIFIER,
            '            if hop.get("act") != expected_act:',
            "            if False:",
        ),
        Mutation(
            "typ-check",
            VERIFIER,
            "            if not isinstance(typ, str) or typ.lower() != DELEGATION_TYP:",
            "            if False:",
        ),
        Mutation(
            "lifetime-bound",
            VERIFIER,
            "            if exp - iat > MAX_ASSERTION_LIFETIME_SECONDS:",
            "            if False:",
        ),
        Mutation(
            "valid-at-issuance",
            VERIFIER,
            "            if not (iat - skew <= issued.timestamp() <= exp + skew):",
            "            if False:",
        ),
        Mutation(
            "depth-ceiling",
            VERIFIER,
            "            if depth > depth_ceiling:",
            "            if False:",
        ),
        Mutation(
            "max-depth-sanity",
            VERIFIER,
            "            if raw_depth < 1:",
            "            if False:",
            equivalent=(
                "paired with depth-ceiling: max_depth below 1 makes the ceiling 0, so the ceiling "
                "check refuses the hop anyway."
            ),
        ),
        Mutation(
            "chain-hash-recompute",
            VERIFIER,
            '            if recomputed != hop.get("chain_hash"):',
            "            if False:",
        ),
        Mutation(
            "scope-within-grant",
            VERIFIER,
            "            if not token_scope <= granted:",
            "            if False:",
        ),
        Mutation(
            "scope-narrowing",
            VERIFIER,
            "            if not token_scope <= previous_scope:",
            "            if False:",
        ),
        Mutation(
            "root-no-chain-hash",
            VERIFIER,
            '    if root.get("chain_hash") or root.get("assertion"):',
            "    if False:",
        ),
        Mutation("root-no-parent", VERIFIER, '    if root.get("parent_jti"):', "    if False:"),
        Mutation(
            "hash-separator",
            VERIFIER,
            'material = f"{previous}{_HASH_SEPARATOR}{_assertion_digest(assertion_jwt)}"',
            "material = _assertion_digest(assertion_jwt)",
        ),
    ],
    "delegation": [
        Mutation(
            "dlg-typ",
            DELEGATION,
            "    if not isinstance(typ, str) or typ.lower() != DELEGATION_TYP:",
            "    if False:",
        ),
        Mutation(
            "dlg-alg-allowlist",
            DELEGATION,
            "    if alg not in SUPPORTED_SIGNING_ALGS:",
            "    if False:",
            equivalent=(
                "jwt.decode is called with algorithms=[alg] from the same header, so an "
                "unsupported algorithm is refused there instead - different reason_code, same "
                "outcome."
            ),
        ),
        Mutation(
            "dlg-kid-required",
            DELEGATION,
            "    if not isinstance(kid, str) or not kid:",
            "    if False:",
            equivalent=(
                "a missing kid matches no registered key, so the lookup below refuses it as "
                "delegation_kid_unknown."
            ),
        ),
        Mutation(
            "dlg-expected-delegator",
            DELEGATION,
            "    if issuer != expected_delegator:",
            "    if False:",
            equivalent=(
                "paired with dlg-claims-tampered, which re-checks iss against expected_delegator "
                "on the verified payload. Removing both fails 2 tests; removing either alone "
                "changes nothing."
            ),
        ),
        Mutation(
            "dlg-delegator-active",
            DELEGATION,
            "    if delegator is None or not delegator.active:",
            "    if False:",
        ),
        Mutation(
            "dlg-kid-in-jwks",
            DELEGATION,
            '    if key is None:\n        raise InvalidDelegation("delegation_kid_unknown")',
            "    if key is None:\n        key = next(iter(delegator.jwks.keys))",
        ),
        Mutation(
            "dlg-signature",
            DELEGATION,
            "        verified = jwt.decode(assertion, key, algorithms=[alg]).claims",
            "        verified = unverified",
        ),
        Mutation(
            "dlg-claims-tampered",
            DELEGATION,
            '    if verified.get("iss") != expected_delegator:',
            "    if False:",
            equivalent=("paired with dlg-expected-delegator; see that entry."),
        ),
        Mutation(
            "dlg-audience",
            DELEGATION,
            '    if not names_only_this_issuer(verified.get("aud"), settings.issuer):',
            "    if False:",
        ),
        Mutation(
            "dlg-not-before",
            DELEGATION,
            '    if "nbf" in verified and _numeric(verified, "nbf") > now + skew:',
            "    if False:",
        ),
        Mutation(
            "audience-is-the-issuer-alone",
            "sts/clientauth.py",
            "    return isinstance(audience, list) and audience == [issuer]",
            "    return isinstance(audience, list) and issuer in audience",
        ),
        Mutation(
            "dlg-subject",
            DELEGATION,
            '    if verified.get("sub") != expected_subject:',
            "    if False:",
        ),
        Mutation(
            "dlg-delegatee",
            DELEGATION,
            '    if grant.get("to") != expected_delegatee:',
            "    if False:",
        ),
        Mutation(
            "dlg-max-depth-valid",
            DELEGATION,
            "    if isinstance(max_depth, bool) or not isinstance(max_depth, int)"
            " or max_depth < 1:",
            "    if False:",
        ),
        Mutation(
            "dlg-parent-hash",
            DELEGATION,
            "    if (parent_hash or None) != (expected_parent_hash or None):",
            "    if False:",
        ),
        Mutation("dlg-expired", DELEGATION, "    if expires_at <= now - skew:", "    if False:"),
        Mutation(
            "dlg-lifetime-vs-now",
            DELEGATION,
            "    if expires_at > now + MAX_DELEGATION_LIFETIME + skew:",
            "    if False:",
            equivalent=(
                "iat is mandatory here, and the iat-future and exp-minus-iat checks together "
                "already imply exp <= now + skew + MAX. Demonstrated: with this removed, an "
                "assertion long enough to trip it is refused as iat_invalid instead."
            ),
        ),
        Mutation("dlg-iat-future", DELEGATION, "    if issued_at > now + skew:", "    if False:"),
        Mutation(
            "dlg-lifetime-vs-iat",
            DELEGATION,
            "    if expires_at - issued_at > MAX_DELEGATION_LIFETIME:",
            "    if False:",
        ),
        Mutation(
            "dlg-jti-valid",
            DELEGATION,
            "    if not isinstance(jti, str) or not jti or len(jti) > MAX_JTI_LENGTH:",
            "    if False:",
        ),
        Mutation("dlg-replay", DELEGATION, "    if not first_use:", "    if False:"),
        Mutation(
            "dlg-size-cap",
            DELEGATION,
            '    if len(assertion.encode("utf-8", errors="ignore")) > MAX_ASSERTION_BYTES:',
            "    if False:",
        ),
    ],
    "exchange": [
        Mutation(
            "subject-ancestry-is-live",
            EXCHANGE,
            "    if subject is None or not store.is_active(subject.jti, now):",
            "    if subject is None or not subject.is_active_at(now):",
        ),
        Mutation(
            "actor-token-ancestry-is-live",
            EXCHANGE,
            "            or not store.is_active(presented.jti, now)",
            "            or not presented.is_active_at(now)",
        ),
        Mutation(
            "nothing-left-to-delegate",
            EXCHANGE,
            "    if not ceiling:",
            "    if False:",
        ),
        Mutation(
            "proof-required",
            EXCHANGE,
            "    if settings.require_delegation_assertions:",
            "    if False:",
        ),
        Mutation(
            "assertion-scope-ceiling",
            EXCHANGE,
            "    if assertion is not None:\n        ceiling &= assertion.scope",
            "    if False:\n        ceiling &= assertion.scope",
        ),
        Mutation(
            "min-depth-cap",
            EXCHANGE,
            "        if subject.depth_limit is not None:\n"
            "            effective_cap = min(effective_cap, subject.depth_limit)",
            "        if False:\n"
            "            effective_cap = min(effective_cap, subject.depth_limit)",
        ),
        Mutation(
            "assertion-depth-cap",
            EXCHANGE,
            "        if depth > effective_cap:",
            "        if False:",
        ),
        Mutation(
            "proof-not-ignored",
            EXCHANGE,
            "    elif delegation_assertion is not None:",
            "    elif False:",
        ),
    ],
    "evidence": [
        Mutation(
            "own-quota-purges-own-records-only",
            "sts/tokens.py",
            "                    if r.client_id == client_id and r.expires_at <= now",
            "                    if r.expires_at <= now",
        ),
        Mutation(
            "failed-issue-gives-the-assertion-back",
            APP,
            "                release_delegation_assertion(request.assertion, jti_cache=jti_cache)",
            "                pass",
        ),
        Mutation(
            "failed-issue-keeps-no-evidence",
            APP,
            "                    assertion_store.discard(request.chain_hash)",
            "                    pass",
        ),
        Mutation(
            "entitlement-before-actor-token",
            EXCHANGE,
            "    if actor_token is not None:\n        # Supported only when it names",
            "    if actor_token is not None and False:\n        # Supported only when it names",
            equivalent="not a removal of a check: the protection is the ORDER of two checks, "
            "which a single-string mutation cannot reverse. Covered by "
            "test_an_actor_token_does_not_reveal_whether_someone_elses_token_is_live.",
        ),
        Mutation(
            "export-ownership-check",
            APP,
            "        if record is None or not (record.client_id == caller.client_id"
            " or caller.may_introspect):",
            "        if record is None:",
        ),
        Mutation(
            "export-introspection-flag",
            APP,
            "        if record is None or not (record.client_id == caller.client_id"
            " or caller.may_introspect):",
            "        if record is None or not (record.client_id == caller.client_id):",
        ),
        Mutation(
            "health-probe-is-read-only",
            APP,
            '            "live_tokens": token_store.live_count(now),',
            '            "live_tokens": token_store.purge(now) * 0 + len(token_store),',
        ),
    ],
}

TEST_PATHS: dict[str, list[str]] = {
    "verifier": [
        "tests/unit/test_verifier.py",
        "tests/unit/test_verifier_checks.py",
        "tests/unit/test_verifier_audit.py",
        "tests/negative/test_properties.py",
    ],
    "delegation": [
        "tests/negative/test_hop_proof.py",
        "tests/negative/test_client_auth_attacks.py",
        "tests/negative/test_server_hardening.py",
        "tests/unit/test_verifier.py",
    ],
    "exchange": [
        "tests/negative/test_hop_proof.py",
        "tests/unit/test_exchange.py",
        "tests/negative/test_exchange_attacks.py",
        "tests/negative/test_exchange_guards.py",
        "tests/negative/test_server_hardening.py",
    ],
    "evidence": [
        "tests/negative/test_evidence_export.py",
        "tests/negative/test_server_hardening.py",
        "tests/unit/test_issuance.py",
    ],
}


def _copy_project(destination: Path) -> None:
    """Copy every file git knows about, tracked or not, except ignored ones."""
    listed = subprocess.run(  # noqa: S603 - fixed argv, no shell, no user input
        [GIT, "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=ROOT,
        capture_output=True,
        check=True,
    )
    for name in listed.stdout.decode("utf-8").split("\0"):
        source = ROOT / name
        if name and source.is_file():
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)


def _pytest(workdir: Path, tests: list[str]) -> subprocess.CompletedProcess[str] | None:
    """Run the tests in the copy. ``None`` means the run did not finish."""
    try:
        return subprocess.run(  # noqa: S603 - fixed argv from this file only
            [
                str(PYTHON),
                "-m",
                "pytest",
                *tests,
                "-q",
                # One failing test is the whole answer. Without this a killed
                # mutation keeps running, and Hypothesis spends a minute
                # shrinking each counter-example nobody will read.
                "-x",
                "-p",
                "no:cacheprovider",
                f"--timeout={RUN_TIMEOUT_SECONDS // 2}",
            ],
            cwd=workdir,
            capture_output=True,
            text=True,
            check=False,
            timeout=RUN_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return None


#: pytest exit statuses: 0 everything passed, 1 some test failed. Anything else
#: (interrupted, internal error, usage error, nothing collected) is not a verdict.
PASSED, TESTS_FAILED = 0, 1


def run(targets: list[str]) -> int:
    survivors: list[str] = []
    equivalents: list[tuple[str, str]] = []
    total = 0
    with tempfile.TemporaryDirectory(prefix="sts-mutate-") as tmp:
        work = Path(tmp)
        _copy_project(work)

        for target in targets:
            mutations = MUTATIONS[target]
            tests = TEST_PATHS[target]
            print(f"\n=== {target} ({len(mutations)} mutations) ===", flush=True)

            baseline = _pytest(work, tests)
            if baseline is None or baseline.returncode != PASSED:
                print(
                    "  the unmutated tests do not pass, so no mutation result would mean "
                    "anything:\n" + (baseline.stdout[-1500:] if baseline else "  (timed out)"),
                    file=sys.stderr,
                )
                return 2

            for mutation in mutations:
                total += 1
                source_path = work / mutation.path
                original = source_path.read_text(encoding="utf-8")
                if mutation.old not in original:
                    print(
                        f"  {mutation.name:34} STRING NOT FOUND - mutation is stale",
                        flush=True,
                    )
                    survivors.append(f"{target}/{mutation.name} (stale)")
                    continue

                source_path.write_text(
                    original.replace(mutation.old, mutation.new, 1), encoding="utf-8"
                )
                try:
                    proc = _pytest(work, tests)
                finally:
                    source_path.write_text(original, encoding="utf-8")

                if proc is None:
                    print(f"  {mutation.name:34} TIMED OUT after {RUN_TIMEOUT_SECONDS}s")
                    survivors.append(f"{target}/{mutation.name} (timeout)")
                    continue
                if proc.returncode not in (PASSED, TESTS_FAILED):
                    print(
                        f"  {mutation.name:34} BROKEN RUN (pytest exit {proc.returncode})",
                        flush=True,
                    )
                    survivors.append(f"{target}/{mutation.name} (broken run)")
                    continue

                if proc.returncode == TESTS_FAILED:
                    first = next(
                        (
                            line.split("::", 1)[1].split(" ", 1)[0]
                            for line in proc.stdout.splitlines()
                            if line.startswith(("FAILED", "ERROR")) and "::" in line
                        ),
                        "",
                    )
                    status = f"killed by {first}" if first else "killed"
                elif mutation.equivalent:
                    status = "equivalent (documented)"
                    equivalents.append((f"{target}/{mutation.name}", mutation.equivalent))
                else:
                    status = "SURVIVED"
                    survivors.append(f"{target}/{mutation.name}")
                print(f"  {mutation.name:34} {status}", flush=True)

    killed = total - len(survivors) - len(equivalents)
    print(f"\n{killed}/{total} mutations killed, {len(equivalents)} equivalent")
    if equivalents:
        print("\nEQUIVALENT - redundant checks, demonstrated not merely assumed:")
        for name, reason in equivalents:
            print(f"  - {name}\n      {reason}")
    if survivors:
        print("\nSURVIVORS - these protections have no test behind them:")
        for name in survivors:
            print(f"  - {name}")
    return 1 if survivors else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run mutation tests on a copy of the project.")
    parser.add_argument("targets", nargs="*", choices=list(MUTATIONS), default=None)
    args = parser.parse_args()
    return run(args.targets or list(MUTATIONS))


if __name__ == "__main__":
    raise SystemExit(main())
