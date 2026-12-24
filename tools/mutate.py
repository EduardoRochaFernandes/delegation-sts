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
CLIENTS = "sts/clients.py"
DPOP = "sts/dpop.py"
RESOURCE_SERVER = "demo/resource_server.py"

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
            "cycle-client-acts-twice",
            VERIFIER,
            '            if hop.get("client_id") in actors:',
            "            if False:",
        ),
        Mutation(
            "cycle-subject-acts-on-its-own-token",
            VERIFIER,
            '            if depth > 1 and hop.get("client_id") == subject:',
            "            if False:",
        ),
        Mutation(
            "narrowing-a-fresh-token-is-not-a-cycle",
            VERIFIER,
            '            if depth > 1 and hop.get("client_id") == subject:',
            '            if hop.get("client_id") == subject:',
        ),
        Mutation(
            "one-key-per-identifier",
            VERIFIER,
            "    if len(matches) != 1:",
            "    if not matches:",
        ),
        Mutation(
            "key-validity-is-readable",
            VERIFIER,
            "        if name in jwk and not _is_time(jwk[name]):",
            "        if False:",
        ),
        Mutation(
            "a-null-date-is-not-no-date",
            VERIFIER,
            "        if name in jwk and not _is_time(jwk[name]):",
            "        if jwk.get(name) is not None and not _is_time(jwk[name]):",
        ),
        Mutation(
            "validity-period-is-not-inside-out",
            VERIFIER,
            "    if not_before is not None and not_after is not None and not_after < not_before:",
            "    if False:",
        ),
        Mutation(
            "key-is-judged-at-the-record-time",
            VERIFIER,
            "            expired = _outside_key_validity(key_jwk, issued.timestamp(), skew)",
            "            expired = _outside_key_validity(key_jwk, iat, skew)",
        ),
        Mutation(
            "key-must-be-a-signature-key",
            VERIFIER,
            '    if jwk.get("use", "sig") != "sig":',
            "    if False:",
        ),
        Mutation(
            "key-operations-must-include-verify",
            VERIFIER,
            '    return operations is None or (isinstance(operations, list) and "verify" in'
            " operations)",
            "    return True",
        ),
        Mutation(
            "key-needs-an-identifier",
            VERIFIER,
            "    if not isinstance(keys, list) or not isinstance(kid, str) or not kid:",
            "    if not isinstance(keys, list):",
        ),
        Mutation(
            "same-identifier-resolved-by-date",
            VERIFIER,
            "    if len(matches) > 1 and moment is not None:",
            "    if False:",
        ),
        Mutation(
            "whole-seconds-round-down",
            VERIFIER,
            "    return (moment - datetime(1970, 1, 1, tzinfo=UTC)) // timedelta(seconds=1)",
            "    return round((moment - datetime(1970, 1, 1, tzinfo=UTC)) / timedelta(seconds=1))",
        ),
        Mutation(
            "registry-depth-limit",
            VERIFIER,
            "            if allowed_depth is not None and depth > min(allowed_depth,"
            " MAX_CHAIN_DEPTH):",
            "            if False:",
        ),
        Mutation(
            "a-failed-chain-is-not-bound",
            VERIFIER,
            "    if not result.ok:\n        # Whatever a token matched",
            "    if False:\n        # Whatever a token matched",
        ),
        Mutation(
            "require-bound-needs-tokens",
            VERIFIER,
            "    if require_bound and not checking_tokens:",
            "    if False:",
        ),
        Mutation(
            "require-bound-is-enforced",
            VERIFIER,
            "        if require_bound and not result.bound:",
            "        if False:",
        ),
        Mutation(
            "client-key-is-not-a-service-key",
            VERIFIER,
            "        if owner is not None:",
            "        if False:",
        ),
        Mutation(
            "token-algorithm-comes-from-the-key",
            VERIFIER,
            "                # Decided by the key, never by the token's own header.\n"
            "                algorithms=[_algorithm_for(key)],",
            '                algorithms=[header.get("alg")],',
        ),
        Mutation(
            "console-cannot-cost-the-verdict",
            VERIFIER,
            '            stream.reconfigure(errors="backslashreplace")',
            "            pass",
        ),
        Mutation(
            "older-token-is-described-as-such",
            VERIFIER,
            "        elif result.server_signed:",
            "        elif False:",
        ),
        Mutation(
            "key-not-valid-after",
            VERIFIER,
            "    if not_after is not None and moment > not_after + skew:",
            "    if False:",
        ),
        Mutation(
            "key-not-valid-before",
            VERIFIER,
            "    if not_before is not None and moment < not_before - skew:",
            "    if False:",
        ),
        Mutation(
            "key-validity-applied-to-a-hop",
            VERIFIER,
            "            if expired:\n                raise _HopFail(",
            "            if False:\n                raise _HopFail(",
        ),
        Mutation(
            "key-validity-applied-to-a-token",
            VERIFIER,
            "        if expired:\n            result.fail(",
            "        if False:\n            result.fail(",
        ),
        Mutation(
            "token-check-needs-a-token",
            VERIFIER,
            "        if not isinstance(tokens, list) or not tokens:",
            "        if False:",
        ),
        Mutation(
            "token-check-needs-the-service-keys",
            VERIFIER,
            '        if not isinstance(server_keys, dict) or not server_keys.get("keys"):',
            "        if False:",
        ),
        Mutation(
            "token-is-an-access-token",
            VERIFIER,
            "        if not isinstance(typ, str) or typ.lower() != ACCESS_TOKEN_TYP:",
            "        if False:",
        ),
        Mutation(
            "token-signature",
            VERIFIER,
            "                # Decided by the key, never by the token's own header.\n"
            "                algorithms=[_algorithm_for(key)],\n"
            "                # The token is long dead by the time anyone audits it; what matters\n"
            "                # is that it was signed, and what was signed into it.\n"
            "                options={\n",
            "                algorithms=[_algorithm_for(key)],\n"
            "                options={\n"
            '                    "verify_signature": False,\n',
        ),
        Mutation(
            "token-issuer",
            VERIFIER,
            '        if claims.get("iss") != issuer:',
            "        if False:",
        ),
        Mutation(
            "token-belongs-to-this-bundle",
            VERIFIER,
            "        record = by_jti.get(jti) if isinstance(jti, str) else None",
            "        record = by_jti.get(jti) if isinstance(jti, str) else None\n"
            "        record = record or hops[-1]",
        ),
        Mutation(
            "token-agrees-with-its-record",
            VERIFIER,
            "        if differing:",
            "        if False:",
        ),
        Mutation(
            "token-scope-is-a-string",
            VERIFIER,
            'if isinstance(scope, str) else ("not a string", scope),',
            "if isinstance(scope, str) else scope,",
        ),
        Mutation(
            "bound-means-the-newest-record",
            VERIFIER,
            '    result.bound = hops[-1]["jti"] in result.server_signed',
            "    result.bound = bool(result.server_signed)",
        ),
        Mutation(
            "hop-was-made-from-the-token-named",
            VERIFIER,
            "            if named_token is not None and named_token != previous_jti:",
            "            if False:",
        ),
        Mutation(
            "token-went-where-the-delegator-allowed",
            VERIFIER,
            '            if allowed_resources is not None and hop.get("audience") not in'
            " allowed_resources:",
            "            if False:",
        ),
        Mutation(
            "destination-limit-only-narrows-down-a-chain",
            VERIFIER,
            "                    set(named) if allowed_resources is None else allowed_resources"
            " & set(named)",
            "                    set(named)",
        ),
        Mutation(
            "destination-is-a-list-of-strings",
            VERIFIER,
            "                    or not all(isinstance(item, str) and item for item in named)",
            "                    or False",
        ),
        Mutation(
            "registration-had-not-ended",
            VERIFIER,
            "                if ended is not None and issued >= ended:",
            "                if False:",
        ),
        Mutation(
            "a-bare-end-date-includes-its-day-for-the-verifier",
            VERIFIER,
            "    return datetime(day.year, day.month, day.day, tzinfo=UTC) + timedelta(days=1)",
            "    return datetime(day.year, day.month, day.day, tzinfo=UTC)",
        ),
        Mutation(
            "a-binding-is-not-dropped-down-a-chain",
            VERIFIER,
            '            if previous_bound and not hop.get("cnf_jkt"):',
            "            if False:",
        ),
        Mutation(
            "a-record-binding-is-a-thumbprint",
            VERIFIER,
            '_THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}")',
            '_THUMBPRINT = re.compile(r".+", re.DOTALL)',
        ),
        Mutation(
            "a-report-line-is-one-line",
            VERIFIER,
            '    return "\\n".join(_one_line(line) for line in lines)',
            '    return "\\n".join(lines)',
        ),
        Mutation(
            "the-signed-binding-is-compared",
            VERIFIER,
            '        "cnf_jkt": _confirmation(claims.get("cnf")),',
            '        "cnf_jkt": None,',
        ),
        Mutation(
            "an-unreadable-binding-is-not-a-bearer-token",
            VERIFIER,
            '    return ("not a key thumbprint", repr(cnf))',
            "    return None",
        ),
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
            "    if delegator is None or not delegator.usable_at(now):",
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
            "        if record is None or not caller.may_read(record.client_id, record.audience):",
            "        if record is None:",
        ),
        Mutation(
            "export-introspection-flag",
            CLIENTS,
            "            or self.may_introspect\n",
            "            or False\n",
        ),
        Mutation(
            "audit-line-is-one-line",
            APP,
            "        if not message.isprintable():",
            "        if False:",
        ),
        Mutation(
            "logged-path-is-bounded",
            APP,
            "        repr(path[:MAX_LOGGED_PATH]),",
            "        repr(path),",
        ),
        Mutation(
            "several-workers-serve-nothing",
            APP,
            "        return _refusing_app(str(misconfigured))",
            "        pass",
        ),
        Mutation(
            "health-probe-is-read-only",
            APP,
            '            "live_tokens": token_store.live_count(now),',
            '            "live_tokens": token_store.purge(now) * 0 + len(token_store),',
        ),
    ],
    "governance": [
        Mutation(
            "request-entitlement-is-enforced",
            APP,
            "        if not client.may_request(audience, strict=settings.require_audience_"
            "entitlements):",
            "        if False:",
        ),
        Mutation(
            "request-list-is-an-allow-list",
            CLIENTS,
            "        return audience in self.may_request_audiences",
            "        return True",
        ),
        Mutation(
            "request-list-unwritten-is-none-when-strict",
            CLIENTS,
            "        if self.may_request_audiences is None:\n            return not strict",
            "        if self.may_request_audiences is None:\n            return True",
        ),
        Mutation(
            "target-entitlement-is-enforced",
            EXCHANGE,
            "    if not actor.may_target(target, strict=strict):",
            "    if False:",
        ),
        Mutation(
            "target-list-is-an-allow-list",
            CLIENTS,
            "        return audience in self.may_target_audiences",
            "        return True",
        ),
        Mutation(
            "target-list-unwritten-is-none-when-strict",
            CLIENTS,
            "        if self.may_target_audiences is None:\n            return not strict",
            "        if self.may_target_audiences is None:\n            return True",
        ),
        Mutation(
            "an-empty-list-is-not-an-absent-one",
            CLIENTS,
            "    if entry.get(field) is None:\n        return None\n    return _build_audiences(",
            "    if not entry.get(field):\n        return None\n    return _build_audiences(",
        ),
        Mutation(
            "own-token-exchange-honours-the-request-limit",
            EXCHANGE,
            "    if subject.client_id == actor.client_id and not actor.may_request(target,"
            " strict=strict):",
            "    if False:",
        ),
        Mutation(
            "chain-stops-when-its-subject-or-holder-has-ended",
            EXCHANGE,
            "        if registered is None or not registered.usable_at(now):",
            "        if False:",
        ),
        Mutation(
            "destination-limit-is-carried-down-the-chain",
            EXCHANGE,
            "    resource_limit: frozenset[str] | None = subject.resource_limit",
            "    resource_limit: frozenset[str] | None = None",
        ),
        Mutation(
            "destination-limit-only-narrows",
            EXCHANGE,
            "                else resource_limit & assertion.resources",
            "                else assertion.resources",
        ),
        Mutation(
            "destination-limit-is-enforced",
            EXCHANGE,
            "    if resource_limit is not None and target not in resource_limit:",
            "    if False:",
        ),
        Mutation(
            "token-binding-needs-assertions",
            "sts/config.py",
            "        if self.require_token_bound_delegation and not"
            " self.require_delegation_assertions:",
            "        if False:",
        ),
        Mutation(
            "same-party-however-it-is-written",
            CLIENTS,
            '        return " ".join(unicodedata.normalize("NFKC", name).casefold().split())',
            "        return name.casefold()",
        ),
        Mutation(
            "a-bare-end-date-includes-its-day",
            CLIENTS,
            "    return datetime(day.year, day.month, day.day, tzinfo=UTC) + timedelta(days=1)",
            "    return datetime(day.year, day.month, day.day, tzinfo=UTC)",
        ),
        Mutation(
            "a-member-written-twice-is-refused",
            CLIENTS,
            "        if name in seen:",
            "        if False:",
        ),
        Mutation(
            "a-resource-has-no-whitespace",
            CLIENTS,
            "        if not audience.isprintable() or any(ch.isspace() for ch in audience):",
            "        if False:",
        ),
        Mutation(
            "governance-requirement-reaches-the-server",
            APP,
            "                require_governance=settings.require_client_governance,",
            "                require_governance=False,",
        ),
        Mutation(
            "introspection-entitlement-is-enforced",
            APP,
            "        if record is not None and not caller.may_read(record.client_id,"
            " record.audience):",
            "        if False:",
        ),
        Mutation(
            "holder-may-read-its-own-token",
            CLIENTS,
            "            holder == self.client_id\n",
            "            False\n",
        ),
        Mutation(
            "read-by-audience-is-granted",
            CLIENTS,
            "            or audience in self.may_introspect_audiences\n",
            "            or False\n",
        ),
        Mutation(
            "read-by-audience-is-only-that-audience",
            CLIENTS,
            "            or audience in self.may_introspect_audiences\n",
            "            or bool(self.may_introspect_audiences)\n",
        ),
        Mutation(
            "registration-ends",
            CLIENTS,
            "        return self.active and (self.valid_until is None or now < self.valid_until)",
            "        return self.active",
        ),
        Mutation(
            "expired-client-cannot-authenticate",
            "sts/clientauth.py",
            "    if client is None or not client.usable_at(now):",
            "    if client is None or not client.active:",
        ),
        Mutation(
            "expired-delegator-cannot-delegate",
            DELEGATION,
            "    if delegator is None or not delegator.usable_at(now):",
            "    if delegator is None or not delegator.active:",
        ),
        Mutation(
            "expired-actor-cannot-exchange",
            EXCHANGE,
            "    if not actor.usable_at(now):",
            "    if not actor.active:",
            equivalent="the actor has just authenticated, and authentication refuses a client "
            "past its end date. Kept so the exchange does not depend on the order of two calls.",
        ),
        Mutation(
            "owner-is-not-approver",
            CLIENTS,
            "    if owner and approved_by and _same_party(owner, approved_by):",
            "    if False:",
        ),
        Mutation(
            "owner-is-not-approver-whatever-the-case",
            CLIENTS,
            "    if owner and approved_by and _same_party(owner, approved_by):",
            "    if owner and approved_by and owner == approved_by:",
        ),
        Mutation(
            "governance-can-be-required",
            CLIENTS,
            "        if require_governance:",
            "        if False:",
        ),
        Mutation(
            "governance-requirement-reaches-files",
            CLIENTS,
            "        return cls.from_mapping(data, require_governance=require_governance)",
            "        return cls.from_mapping(data)",
        ),
        Mutation(
            "assertion-is-for-the-token-it-names",
            DELEGATION,
            "        if token_jti != expected_token_jti:",
            "        if False:",
        ),
        Mutation(
            "token-binding-shape",
            DELEGATION,
            "        if not isinstance(token_jti, str) or not token_jti:",
            "        if False:",
            equivalent="paired with assertion-is-for-the-token-it-names: a value that is not a "
            "non-empty string equals no token identifier, so the comparison refuses it.",
        ),
        Mutation(
            "token-binding-can-be-required",
            DELEGATION,
            "    elif settings.require_token_bound_delegation:",
            "    elif False:",
        ),
        Mutation(
            "assertion-is-for-the-destination-it-names",
            DELEGATION,
            "        if target not in resources:",
            "        if False:",
        ),
        Mutation(
            "destination-is-a-list-of-resources",
            DELEGATION,
            "            or not all(isinstance(item, str) and item for item in named)",
            "            or False",
        ),
    ],
    "dpop": [
        Mutation(
            "proof-header-sent-twice",
            DPOP,
            "    if len(header_values) > 1:",
            "    if False:",
        ),
        Mutation(
            "proof-payload-size",
            DPOP,
            "    max_payload_length = 2048",
            "    max_payload_length = 128000",
        ),
        Mutation(
            "proof-header-size",
            DPOP,
            "    max_header_length = 4096",
            "    max_header_length = 512000",
        ),
        Mutation(
            "proof-typ",
            DPOP,
            "    if not isinstance(typ, str) or typ.lower() != DPOP_TYP:",
            "    if False:",
        ),
        Mutation(
            "proof-alg-allowlist",
            DPOP,
            "    if not isinstance(alg, str) or alg not in SUPPORTED_SIGNING_ALGS:",
            "    if not isinstance(alg, str):",
        ),
        Mutation(
            "proof-carries-no-private-key",
            DPOP,
            "    if PRIVATE_JWK_MEMBERS & set(jwk):",
            "    if False:",
            equivalent="paired with the `key.is_private` check after the key is imported, which "
            "gives the same refusal with the same reason. This one runs on the JSON, before any "
            "library is handed the key.",
        ),
        Mutation(
            "proof-key-fits-its-algorithm",
            DPOP,
            "    if kty != _KEY_TYPE_FOR_ALG.get(alg):",
            "    if False:",
        ),
        Mutation(
            "proof-key-curve",
            DPOP,
            '        if jwk.get("crv") != "P-256":',
            "        if False:",
        ),
        Mutation(
            "proof-key-size",
            DPOP,
            '        if int.from_bytes(modulus, "big").bit_length() < MIN_RSA_BITS:',
            "        if False:",
        ),
        Mutation(
            "rsa-size-is-of-the-number-not-its-encoding",
            DPOP,
            '        if int.from_bytes(modulus, "big").bit_length() < MIN_RSA_BITS:',
            "        if len(modulus) * 8 < MIN_RSA_BITS:",
        ),
        Mutation(
            "rsa-numbers-have-no-leading-zero",
            DPOP,
            "        if modulus[0] == 0 or exponent[0] == 0:",
            "        if False:",
        ),
        Mutation(
            "ec-coordinates-are-the-curves-length",
            DPOP,
            "        if any(len(_number(jwk, member)) != P256_COORDINATE_BYTES for member"
            ' in ("x", "y")):',
            "        if False:",
        ),
        Mutation(
            "key-numbers-are-canonical-base64url",
            DPOP,
            '    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != value:',
            "    if False:",
            equivalent="the JOSE library refuses base64url that is not canonical when it imports "
            "the key, so such a proof is refused either way, as unreadable. Kept so that one key "
            "having one thumbprint does not rest on a library being strict.",
        ),
        Mutation(
            "proof-signature",
            DPOP,
            "        verified = jwt.decode(proof, key, algorithms=[alg], registry=_PROOFS).claims",
            "        verified = claims",
        ),
        Mutation(
            "proof-jti",
            DPOP,
            "    if not isinstance(jti, str) or not jti or len(jti) > MAX_JTI_LENGTH:",
            "    if False:",
        ),
        Mutation(
            "proof-method",
            DPOP,
            '    if verified.get("htm") != method:',
            "    if False:",
        ),
        Mutation(
            "proof-address",
            DPOP,
            "    if not isinstance(htu, str) or not _same_target(htu, endpoint):",
            "    if False:",
        ),
        Mutation(
            "proof-address-has-no-user",
            DPOP,
            "        if split.username is not None or split.password is not None:",
            "        if False:",
        ),
        Mutation(
            "proof-address-default-port",
            DPOP,
            "        if port == _DEFAULT_PORTS[scheme]:",
            "        if False:",
        ),
        Mutation(
            "proof-iat-is-a-time",
            DPOP,
            "    if isinstance(raw_iat, bool) or not isinstance(raw_iat, (int, float)):",
            "    if False:",
        ),
        Mutation(
            "proof-not-from-the-future",
            DPOP,
            "    if issued_at > now + skew:",
            "    if False:",
        ),
        Mutation(
            "proof-not-too-old",
            DPOP,
            "    if issued_at <= now -"
            " timedelta(seconds=settings.dpop_proof_max_age_seconds) - skew:",
            "    if False:",
        ),
        Mutation(
            "proof-forgotten-and-refused-at-the-same-instant",
            DPOP,
            "    if issued_at <= now -"
            " timedelta(seconds=settings.dpop_proof_max_age_seconds) - skew:",
            "    if issued_at < now -"
            " timedelta(seconds=settings.dpop_proof_max_age_seconds) - skew:",
        ),
        Mutation(
            "proof-works-once",
            DPOP,
            "    if not first_use:",
            "    if False:",
        ),
        Mutation(
            "proofs-counted-against-the-client",
            DPOP,
            "            charge_to=client_id,",
            "            charge_to=None,",
        ),
        Mutation(
            "proof-is-unique-for-the-whole-server",
            DPOP,
            "            DPOP_NAMESPACE,\n            seen,",
            '            f"dpop:{client_id}",\n            seen,',
        ),
        Mutation(
            "proof-address-has-no-control-characters",
            DPOP,
            "    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in claimed):",
            "    if False:",
        ),
        Mutation(
            "proof-identifier-can-be-written-down",
            DPOP,
            '        jti.encode("utf-8")',
            "        pass",
        ),
        Mutation(
            "proof-required-when-the-client-always-uses-dpop",
            APP,
            "        if proof is None and (settings.require_dpop or"
            " client.dpop_bound_access_tokens):",
            "        if proof is None and settings.require_dpop:",
        ),
        Mutation(
            "proof-required-when-the-deployment-says-so",
            APP,
            "        if proof is None and (settings.require_dpop or"
            " client.dpop_bound_access_tokens):",
            "        if proof is None and client.dpop_bound_access_tokens:",
        ),
        Mutation(
            "token-is-bound-to-the-proofs-key",
            APP,
            "        dpop_jkt = proof.jkt if proof is not None else None",
            "        dpop_jkt = None",
        ),
        Mutation(
            "binding-is-written-into-the-token",
            "sts/tokens.py",
            '        claims["cnf"] = {"jkt": record_.dpop_jkt}',
            "        pass",
        ),
        Mutation(
            "introspection-reports-the-binding",
            "sts/tokens.py",
            '        | ({"cnf": {"jkt": record_.dpop_jkt}} if record_.dpop_jkt is not None'
            " else {})",
            "        | {}",
        ),
        Mutation(
            "introspection-reports-the-token-type",
            "sts/tokens.py",
            '            "token_type": "DPoP" if record_.dpop_jkt else "Bearer",',
            '            "token_type": "Bearer",',
        ),
        Mutation(
            "bound-token-is-not-exchanged-for-a-bearer-one",
            EXCHANGE,
            "    if subject.dpop_jkt is not None and dpop_jkt is None:",
            "    if False:",
        ),
        Mutation(
            "resource-wants-an-access-token",
            RESOURCE_SERVER,
            '    if str(header.get("typ", "")).lower() != ACCESS_TOKEN_TYP:',
            "    if False:",
        ),
        Mutation(
            "resource-checks-the-audience",
            RESOURCE_SERVER,
            '                "verify_nbf": False,\n'
            '                "require": ["iss", "sub", "aud", "exp", "iat", "jti"],',
            '                "verify_nbf": False,\n'
            '                "verify_aud": False,\n'
            '                "require": ["iss", "sub", "aud", "exp", "iat", "jti"],',
        ),
        Mutation(
            "resource-checks-the-issuer",
            RESOURCE_SERVER,
            '                "verify_nbf": False,\n'
            '                "require": ["iss", "sub", "aud", "exp", "iat", "jti"],',
            '                "verify_nbf": False,\n'
            '                "verify_iss": False,\n'
            '                "require": ["iss", "sub", "aud", "exp", "iat", "jti"],',
        ),
        Mutation(
            "resource-checks-expiry",
            RESOURCE_SERVER,
            "    if moment > expires + CLOCK_SKEW_SECONDS:",
            "    if False:",
        ),
        Mutation(
            "resource-refuses-a-token-from-the-future",
            RESOURCE_SERVER,
            "    if moment < issued_at - CLOCK_SKEW_SECONDS:",
            "    if False:",
        ),
        Mutation(
            "resource-unreadable-binding-is-not-bearer",
            RESOURCE_SERVER,
            "    if not isinstance(bound_to, str) or not bound_to:",
            "    if False:",
        ),
        Mutation(
            "resource-knows-its-own-address",
            RESOURCE_SERVER,
            "    if wanted is None:",
            "    if False:",
        ),
        Mutation(
            "resource-address-has-no-control-characters",
            RESOURCE_SERVER,
            "    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in uri):",
            "    if False:",
        ),
        Mutation(
            "resource-address-has-no-user",
            RESOURCE_SERVER,
            "    if split.username is not None or split.password is not None:\n"
            "        return None\n"
            "    return (",
            "    if False:\n        return None\n    return (",
        ),
        Mutation(
            "resource-proof-identifier",
            RESOURCE_SERVER,
            "    if not isinstance(identifier, str) or not identifier or len(identifier) > 128:",
            "    if False:",
        ),
        Mutation(
            "resource-proof-iat-is-a-number",
            RESOURCE_SERVER,
            "    if isinstance(issued, bool) or not isinstance(issued, (int, float)):",
            "    if False:",
        ),
        Mutation(
            "resource-can-refuse-bearer-tokens",
            RESOURCE_SERVER,
            "        if require_bound:",
            "        if False:",
        ),
        Mutation(
            "resource-bearer-not-dressed-up",
            RESOURCE_SERVER,
            '        if scheme.lower() != "bearer" or dpop is not None:',
            "        if False:",
        ),
        Mutation(
            "resource-bound-token-needs-the-dpop-scheme",
            RESOURCE_SERVER,
            '    if scheme.lower() != "dpop":',
            "    if False:",
        ),
        Mutation(
            "resource-bound-token-needs-a-proof",
            RESOURCE_SERVER,
            "    if not dpop:",
            "    if False:",
        ),
        Mutation(
            "resource-proof-typ",
            RESOURCE_SERVER,
            '    if str(proof_header.get("typ", "")).lower() != DPOP_TYP:',
            "    if False:",
        ),
        Mutation(
            "resource-proof-has-no-private-key",
            RESOURCE_SERVER,
            "    if not isinstance(jwk, dict) or _PRIVATE_MEMBERS & set(jwk):",
            "    if not isinstance(jwk, dict):",
        ),
        Mutation(
            "resource-proof-method",
            RESOURCE_SERVER,
            '    if proof.get("htm") != method:',
            "    if False:",
        ),
        Mutation(
            "resource-proof-address",
            RESOURCE_SERVER,
            '    if not isinstance(proof.get("htu"), str) or _target(proof["htu"]) != wanted:',
            "    if False:",
        ),
        Mutation(
            "resource-proof-age",
            RESOURCE_SERVER,
            "        moment - PROOF_MAX_AGE_SECONDS - CLOCK_SKEW_SECONDS <= issued <="
            " moment + CLOCK_SKEW_SECONDS",
            "        True",
        ),
        Mutation(
            "resource-proof-is-for-this-token",
            RESOURCE_SERVER,
            '    if proof.get("ath") != _b64(hashlib.sha256(token.encode("ascii")).digest()):',
            "    if False:",
        ),
        Mutation(
            "resource-proof-is-by-the-bound-key",
            RESOURCE_SERVER,
            "    if thumbprint(jwk) != bound_to:",
            "    if False:",
        ),
        Mutation(
            "resource-proof-works-once",
            RESOURCE_SERVER,
            "    if replay_key in seen_proofs:",
            "    if False:",
        ),
    ],
}

TEST_PATHS: dict[str, list[str]] = {
    "verifier": [
        "tests/unit/test_verifier.py",
        "tests/unit/test_verifier_checks.py",
        "tests/unit/test_verifier_audit.py",
        "tests/unit/test_verifier_binding.py",
        "tests/negative/test_properties.py",
        "tests/negative/test_entitlements.py",
        "tests/negative/test_dpop.py",
    ],
    "delegation": [
        "tests/negative/test_hop_proof.py",
        "tests/negative/test_entitlements.py",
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
    "dpop": [
        "tests/negative/test_dpop.py",
        "tests/interop/test_dpop_resource.py",
    ],
    "governance": [
        "tests/negative/test_entitlements.py",
        "tests/unit/test_governance.py",
        "tests/unit/test_clients.py",
        "tests/negative/test_evidence_export.py",
        "tests/negative/test_exchange_guards.py",
        "tests/unit/test_issuance.py",
        "tests/negative/test_token_attacks.py",
    ],
    "evidence": [
        "tests/negative/test_evidence_export.py",
        "tests/negative/test_server_hardening.py",
        "tests/negative/test_audit_log.py",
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
