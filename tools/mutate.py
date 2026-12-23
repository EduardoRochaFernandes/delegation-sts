"""Mutation harness.

    .venv/Scripts/python.exe tools/mutate.py verifier
    .venv/Scripts/python.exe tools/mutate.py delegation exchange

For each named target it applies every registered mutation in turn, runs the
chosen tests, and reports how many failed. A mutation that fails **nothing** is a
protection with no test behind it.

Two rules this harness enforces, both learned the hard way:

* It works on a **copy** of the file and restores from that copy, and it refuses
  to start if the tree is already dirty. Review 0004 raced a reviewer's in-place
  mutations against the author's test runs for ten minutes.
* It asserts that each mutation's search string was actually found. A mutation
  that silently fails to apply looks exactly like a surviving mutation, which
  once sent the author looking for a test gap that did not exist.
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

#: The interpreter used to run the tests. A local checkout has a .venv; a CI
#: runner does not, so STS_MUTATE_PYTHON overrides it.
PYTHON = Path(os.environ.get("STS_MUTATE_PYTHON") or ROOT / ".venv" / "Scripts" / "python.exe")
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
        Mutation("trust-anchor-required", VERIFIER, "    if not trusted_keys:", "    if False:"),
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
            "        _verify(bundle, trusted_keys, expected_issuer, as_of, result)",
            '        _verify(bundle, bundle.get("client_keys") or trusted_keys,'
            " expected_issuer, as_of, result)",
        ),
        Mutation(
            "issuer-check",
            VERIFIER,
            "    if expected_issuer is not None and issuer != expected_issuer:",
            "    if False:",
        ),
        Mutation(
            "aud-check",
            VERIFIER,
            "            if not aud_values & accepted:",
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
            "                if not (iat <= stamp <= exp):",
            "                if False:",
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
        Mutation("dlg-audience", DELEGATION, "    if not aud_values & accepted:", "    if False:"),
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
        "tests/negative/test_properties.py",
    ],
    "delegation": ["tests/negative/test_hop_proof.py", "tests/unit/test_verifier.py"],
    "exchange": [
        "tests/negative/test_hop_proof.py",
        "tests/unit/test_exchange.py",
        "tests/negative/test_exchange_attacks.py",
        "tests/negative/test_exchange_guards.py",
    ],
    "evidence": [
        "tests/negative/test_evidence_export.py",
        "tests/unit/test_issuance.py",
    ],
}


def _dirty() -> list[str]:
    """Paths with real changes, ignoring line endings.

    On Windows with `eol=lf` in .gitattributes, writing a file from Python marks
    it modified even when the content is identical, so a plain `git status`
    reported the tree dirty after every edit and the harness refused to start.
    """
    status = subprocess.run(  # noqa: S603 - fixed argv, no shell, no user input
        [GIT, "status", "--porcelain"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    changed = []
    for line in status.stdout.splitlines():
        if not line.strip():
            continue
        path = line[3:].strip().strip('"')
        if line.startswith("??"):
            changed.append(line)
            continue
        diff = subprocess.run(  # noqa: S603
            [GIT, "diff", "--quiet", "--ignore-cr-at-eol", "--", path],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if diff.returncode != 0:
            changed.append(line)
    return changed


def run(targets: list[str], *, allow_dirty: bool) -> int:
    if not allow_dirty and _dirty():
        print(
            "refusing to run: the working tree has uncommitted changes.\n"
            "Mutation testing rewrites source files; commit or stash first, or pass "
            "--allow-dirty if you have your own backup.",
            file=sys.stderr,
        )
        return 2

    survivors: list[str] = []
    equivalents: list[tuple[str, str]] = []
    total = 0
    with tempfile.TemporaryDirectory() as tmp:
        backup_dir = Path(tmp)
        for target in targets:
            mutations = MUTATIONS[target]
            tests = TEST_PATHS[target]
            print(f"\n=== {target} ({len(mutations)} mutations) ===", flush=True)

            touched = {m.path for m in mutations}
            for rel in touched:
                shutil.copy2(ROOT / rel, backup_dir / Path(rel).name)

            for mutation in mutations:
                total += 1
                source_path = ROOT / mutation.path
                original = (backup_dir / Path(mutation.path).name).read_text(encoding="utf-8")
                if mutation.old not in original:
                    print(
                        f"  {mutation.name:28} STRING NOT FOUND - mutation is stale",
                        flush=True,
                    )
                    survivors.append(f"{target}/{mutation.name} (stale)")
                    continue
                source_path.write_text(
                    original.replace(mutation.old, mutation.new, 1), encoding="utf-8"
                )
                try:
                    proc = subprocess.run(  # noqa: S603 - fixed argv from this file only
                        [
                            str(PYTHON),
                            "-m",
                            "pytest",
                            *tests,
                            "-q",
                            "-p",
                            "no:cacheprovider",
                            f"--timeout={RUN_TIMEOUT_SECONDS // 2}",
                        ],
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=RUN_TIMEOUT_SECONDS,
                    )
                except subprocess.TimeoutExpired:
                    print(f"  {mutation.name:28} TIMED OUT after {RUN_TIMEOUT_SECONDS}s")
                    survivors.append(f"{target}/{mutation.name} (timeout)")
                    source_path.write_text(original, encoding="utf-8")
                    continue
                failed = sum(1 for line in proc.stdout.splitlines() if line.startswith("FAILED"))
                if failed:
                    status = f"{failed} killed"
                elif mutation.equivalent:
                    status = "equivalent (documented)"
                else:
                    status = "SURVIVED"
                print(f"  {mutation.name:28} {status}", flush=True)
                if not failed:
                    if mutation.equivalent:
                        equivalents.append((f"{target}/{mutation.name}", mutation.equivalent))
                    else:
                        survivors.append(f"{target}/{mutation.name}")
                source_path.write_text(original, encoding="utf-8")

            for rel in touched:
                shutil.copy2(backup_dir / Path(rel).name, ROOT / rel)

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
    parser = argparse.ArgumentParser(description="Run mutation tests.")
    parser.add_argument("targets", nargs="*", choices=list(MUTATIONS), default=None)
    parser.add_argument("--allow-dirty", action="store_true")
    args = parser.parse_args()
    return run(args.targets or list(MUTATIONS), allow_dirty=args.allow_dirty)


if __name__ == "__main__":
    raise SystemExit(main())
