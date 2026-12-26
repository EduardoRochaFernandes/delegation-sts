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
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from queue import Queue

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
JOSE = "sts/jose.py"
CLIENTAUTH = "sts/clientauth.py"
TOKENS = "sts/tokens.py"
EXPIRY = "sts/expiry.py"
CONFIG = "sts/config.py"
ERRORS = "sts/errors.py"
SCOPES = "sts/scopes.py"

MUTATIONS: dict[str, list[Mutation]] = {
    "verifier": [
        Mutation(
            "a-clients-key-is-known-from-the-bundle-too",
            VERIFIER,
            "        if numbers is not None:\n            owners.setdefault(numbers, client_id)",
            "        if False:\n            owners.setdefault(numbers, client_id)",
        ),
        Mutation(
            "typ-prefix-is-taken-off-once",
            VERIFIER,
            'prefix == "application" and rest and "/" not in rest',
            'prefix == "application" and rest',
            equivalent="what is left of a doubled prefix still has a slash in it, and neither "
            "that nor the whole value is a type that is accepted",
        ),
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
            "        if issued < _instant(nbf) - skew:",
            "        if False:",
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
            '    if not _is_identifier(grant.get("to")):',
            "    if False:",
            equivalent=(
                "paired with records-have-identifiers and delegatee-check: the"
                " record's client_id must be a real identifier and must equal"
                " dlg.to."
            ),
        ),
        Mutation(
            "clock-tolerance-applied",
            VERIFIER,
            "    if not (iat - skew <= issued <= exp + skew):",
            "    if not (iat <= issued.timestamp() <= exp):",
        ),
        Mutation(
            "as-of-nothing-dated-later",
            VERIFIER,
            "    if audit.as_of is not None and iat - skew > audit.as_of:",
            "    if False:",
        ),
        Mutation(
            "as-of-newest-token-live",
            VERIFIER,
            "    if not (begins.timestamp() - skew <= moment <= ends.timestamp() + skew):",
            "    if False:",
        ),
        Mutation(
            "times-are-finite",
            VERIFIER,
            "    if not _is_time(raw_iat) or not _is_time(raw_exp):",
            "    if False:",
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
            "        if previous is not None and (issued < previous[0] or expires > previous[1]):",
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
            '            (bundle.get("client_keys") if isinstance(bundle,'
            " dict) else None) or trusted_keys,\n"
            "            expected_issuer,",
        ),
        Mutation(
            "issuer-check",
            VERIFIER,
            "    if issuer != audit.issuer:",
            "    if False:",
        ),
        Mutation(
            "aud-check",
            VERIFIER,
            "    if audience != audit.issuer and audience != [audit.issuer]:",
            "    if False:",
        ),
        Mutation(
            "delegator-check",
            VERIFIER,
            "    if delegator != chain.delegator:",
            "    if False:",
        ),
        Mutation(
            "assertion-subject-check",
            VERIFIER,
            '    if claims.get("sub") != chain.subject:',
            "    if False:",
        ),
        Mutation(
            "record-subject-check",
            VERIFIER,
            '    if hop.get("subject") != chain.subject:',
            "    if False:",
        ),
        Mutation(
            "delegatee-check",
            VERIFIER,
            '    if grant.get("to") != hop.get("client_id"):',
            "    if False:",
        ),
        Mutation(
            "parent-hash-check",
            VERIFIER,
            '    if (grant.get("parent_hash") or None) != (chain.previous_hash or None):',
            "    if False:",
        ),
        Mutation(
            "parent-jti-check",
            VERIFIER,
            '    if hop.get("parent_jti") != chain.previous_jti:',
            "    if False:",
        ),
        Mutation(
            "act-check",
            VERIFIER,
            '    if hop.get("act") != act:',
            "    if False:",
        ),
        Mutation(
            "typ-check",
            VERIFIER,
            "    if _media_type(typ) != DELEGATION_TYP:",
            "    if False:",
        ),
        Mutation(
            "lifetime-bound",
            VERIFIER,
            "    if exp - iat > timedelta(seconds=MAX_ASSERTION_LIFETIME_SECONDS):",
            "    if False:",
        ),
        Mutation(
            "valid-at-issuance",
            VERIFIER,
            "    if not (iat - skew <= issued <= exp + skew):",
            "    if False:",
        ),
        Mutation(
            "depth-ceiling",
            VERIFIER,
            "    if chain.depth > chain.depth_ceiling:",
            "    if False:",
        ),
        Mutation(
            "max-depth-sanity",
            VERIFIER,
            "    if raw_depth < 1:",
            "    if False:",
            equivalent=(
                "paired with depth-ceiling: max_depth below 1 makes the ceiling 0,"
                " so the ceiling check refuses the hop anyway."
            ),
        ),
        Mutation(
            "chain-hash-recompute",
            VERIFIER,
            '    if recomputed != hop.get("chain_hash"):',
            "    if False:",
        ),
        Mutation(
            "scope-within-grant",
            VERIFIER,
            "    if not token_scope <= granted:",
            "    if False:",
        ),
        Mutation(
            "scope-narrowing",
            VERIFIER,
            "    if not token_scope <= chain.previous_scope:",
            "    if False:",
        ),
        Mutation(
            "root-no-chain-hash",
            VERIFIER,
            '    if root.get("chain_hash") or root.get("assertion"):',
            "    if False:",
        ),
        Mutation(
            "root-no-parent",
            VERIFIER,
            '    if root.get("parent_jti"):',
            "    if False:",
        ),
        Mutation(
            "cycle-client-acts-twice",
            VERIFIER,
            "    if delegatee in chain.actors:",
            "    if False:",
        ),
        Mutation(
            "cycle-subject-acts-on-its-own-token",
            VERIFIER,
            "    if chain.depth > 1 and delegatee == chain.subject:",
            "    if False:",
        ),
        Mutation(
            "narrowing-a-fresh-token-is-not-a-cycle",
            VERIFIER,
            "    if chain.depth > 1 and delegatee == chain.subject:",
            "    if delegatee == chain.subject:",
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
            "    expired = _outside_key_validity(key_jwk, issued.timestamp(), audit.skew)",
            "    expired = _outside_key_validity(key_jwk, raw_iat, audit.skew)",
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
            "    return operations is None or (isinstance(operations, list)"
            ' and "verify" in operations)',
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
            "    if allowed_depth is not None and chain.depth >"
            " min(allowed_depth, MAX_CHAIN_DEPTH):",
            "    if False:",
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
            "                # Decided by the key, never by the token's own"
            " header.\n"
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
            "    if expired:\n        raise _HopFail(",
            "    if False:\n        raise _HopFail(",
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
            "        if _media_type(typ) != ACCESS_TOKEN_TYP:",
            "        if False:",
        ),
        Mutation(
            "token-asks-for-no-extension",
            VERIFIER,
            "        if _needs_an_extension(header):\n            result.fail(",
            "        if False:\n            result.fail(",
        ),
        Mutation(
            "service-key-is-the-one-that-was-loaded",
            VERIFIER,
            "        owner = owners.get(_numbers_of(key))",
            "        owner = owners.get(_key_numbers(key_jwk) or ())",
        ),
        Mutation(
            "a-shared-secret-is-no-key",
            VERIFIER,
            "    if not isinstance(key, (EllipticCurvePublicKey, RSAPublicKey)):",
            "    if False:",
        ),
        Mutation(
            "token-signature",
            VERIFIER,
            "                # Decided by the key, never by the token's own"
            " header.\n"
            "                algorithms=[_algorithm_for(key)],\n"
            "                # The token is long dead by the time anyone"
            " audits it; what matters\n"
            "                # is that it was signed, and what was signed into"
            " it.\n"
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
            "        record = by_jti.get(jti) if isinstance(jti, str) else"
            " None\n"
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
            '    if "token_jti" in grant and grant["token_jti"] != chain.previous_jti:',
            "    if False:",
        ),
        Mutation(
            "token-went-where-the-delegator-allowed",
            VERIFIER,
            "    if chain.resources is not None and"
            ' hop.get("audience") not in list(chain.resources):',
            "    if False:",
        ),
        Mutation(
            "destination-limit-only-narrows-down-a-chain",
            VERIFIER,
            "set(named) if chain.resources is None else chain.resources & set(named)",
            "set(named)",
        ),
        Mutation(
            "destination-is-a-list-of-strings",
            VERIFIER,
            "        or not all(isinstance(item, str) and item for item in named)",
            "        or False",
        ),
        Mutation(
            "registration-had-not-ended",
            VERIFIER,
            "        if ended is not None and issued >= ended:",
            "        if False:",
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
            '    if chain.previous_bound and not hop.get("cnf_jkt"):',
            "    if False:",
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
        Mutation(
            "unknown-limit-fails-the-hop",
            VERIFIER,
            "    if unknown:\n        raise _HopFail(",
            "    if False:\n        raise _HopFail(",
        ),
        Mutation(
            "critical-header-fails-the-hop",
            VERIFIER,
            "    if _needs_an_extension(header):\n        raise _HopFail(",
            "    if False:\n        raise _HopFail(",
        ),
        Mutation(
            "typ-is-read-in-one-spelling",
            VERIFIER,
            '    return rest if prefix == "application" and rest and "/" not in rest else lowered',
            "    return lowered",
        ),
        Mutation(
            "null-token-is-not-no-token",
            VERIFIER,
            '    if "token_jti" in grant and grant["token_jti"] != chain.previous_jti:',
            '    if grant.get("token_jti") and grant["token_jti"] != chain.previous_jti:',
        ),
        Mutation(
            "null-resource-is-not-no-limit",
            VERIFIER,
            '    if "resource" not in grant:',
            '    if grant.get("resource") is None:',
        ),
        Mutation(
            "grant-scope-syntax",
            VERIFIER,
            "    if not all(_SCOPE_TOKEN.fullmatch(name) for name in granted):",
            "    if False:",
        ),
        Mutation(
            "last-delegatee-is-registered",
            VERIFIER,
            "    if audit.registered is not None and delegatee not in audit.registered:",
            "    if False:",
        ),
        Mutation(
            "inactive-client-is-not-registered",
            VERIFIER,
            "if isinstance(entry, dict) and (include_inactive or"
            ' entry.get("active", True) is True)',
            "if isinstance(entry, dict)",
        ),
        Mutation(
            "keys-compared-as-numbers",
            VERIFIER,
            '        numbers.append(int.from_bytes(raw, "big"))',
            "        numbers.append(raw)",
        ),
        Mutation(
            "unreadable-client-key-is-not-ignored",
            VERIFIER,
            "        if numbers is None:\n            result.fail(",
            "        if numbers is None:\n            continue\n            result.fail(",
        ),
        Mutation(
            "disabled-clients-keys-are-compared",
            VERIFIER,
            "            everyone = keys_from_registry(registry, include_inactive=True)",
            "            everyone = None",
        ),
        Mutation(
            "one-thing-said-twice",
            VERIFIER,
            "        if name in seen:\n            raise ValueError(",
            "        if False:\n            raise ValueError(",
        ),
        Mutation(
            "file-errors-are-one-printable-line",
            VERIFIER,
            '        print(_one_line(f"cannot read input: {exc}"), file=sys.stderr)',
            '        print(f"cannot read input: {exc}", file=sys.stderr)',
        ),
        Mutation(
            "null-scope-list-is-no-scope",
            VERIFIER,
            "        if allowed is None:\n            allowed = []",
            "        if allowed is None:\n            continue",
        ),
        Mutation(
            "times-are-read-to-the-microsecond",
            VERIFIER,
            "    if exp - iat > timedelta(seconds=MAX_ASSERTION_LIFETIME_SECONDS):",
            "    if raw_exp - raw_iat > MAX_ASSERTION_LIFETIME_SECONDS:",
        ),
        Mutation(
            "assertion-ends-after-it-begins",
            VERIFIER,
            "    if exp <= iat:\n        raise _HopFail(",
            "    if False:\n        raise _HopFail(",
        ),
    ],
    "delegation": [
        Mutation(
            "a-request-is-judged-no-earlier-than-its-token",
            EXCHANGE,
            "        now = not_before(subject, now)",
            "        pass",
        ),
        Mutation(
            "dlg-typ",
            DELEGATION,
            '    if media_type(header.get("typ")) != DELEGATION_TYP:',
            "    if False:",
        ),
        Mutation(
            "dlg-alg-allowlist",
            DELEGATION,
            "    if alg not in SUPPORTED_SIGNING_ALGS:",
            "    if False:",
            equivalent=(
                "jwt.decode is called with algorithms=[alg] from the same header,"
                " so an unsupported algorithm is refused there instead - different"
                " reason_code, same outcome."
            ),
        ),
        Mutation(
            "dlg-kid-required",
            DELEGATION,
            "    if not isinstance(kid, str) or not kid:",
            "    if False:",
            equivalent=(
                "a missing kid matches no registered key, so the lookup below"
                " refuses it as delegation_kid_unknown."
            ),
        ),
        Mutation(
            "dlg-expected-delegator",
            DELEGATION,
            "    if issuer != expected_delegator:",
            "    if False:",
            equivalent=(
                "paired with dlg-claims-tampered, which re-checks iss against"
                " expected_delegator on the verified payload. Removing both fails"
                " 2 tests; removing either alone changes nothing."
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
            "        verified = jwt.decode(assertion, key, algorithms=[alg],"
            " registry=INBOUND).claims",
            "        verified = unverified",
        ),
        Mutation(
            "dlg-claims-tampered",
            DELEGATION,
            '    if verified.get("iss") != expected_delegator:',
            "    if False:",
            equivalent="paired with dlg-expected-delegator; see that entry.",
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
            CLIENTAUTH,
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
            "    if isinstance(max_depth, bool) or not isinstance(max_depth,"
            " int) or max_depth < 1:",
            "    if False:",
        ),
        Mutation(
            "dlg-parent-hash",
            DELEGATION,
            "    if (parent_hash or None) != (expected_parent_hash or None):",
            "    if False:",
        ),
        Mutation(
            "dlg-expired",
            DELEGATION,
            "    if expires_at <= now - skew:",
            "    if False:",
        ),
        Mutation(
            "dlg-lifetime-vs-now",
            DELEGATION,
            "    if expires_at > now + MAX_DELEGATION_LIFETIME + skew:",
            "    if False:",
            equivalent=(
                "iat is mandatory here, and the iat-future and exp-minus-iat"
                " checks together already imply exp <= now + skew + MAX."
                " Demonstrated: with this removed, an assertion long enough to"
                " trip it is refused as iat_invalid instead."
            ),
        ),
        Mutation(
            "dlg-iat-future",
            DELEGATION,
            "    if issued_at > now + skew:",
            "    if False:",
        ),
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
        Mutation(
            "dlg-replay",
            DELEGATION,
            "    if not first_use:",
            "    if False:",
        ),
        Mutation(
            "dlg-size-cap",
            DELEGATION,
            '    if len(assertion.encode("utf-8", errors="ignore")) > MAX_ASSERTION_BYTES:',
            "    if False:",
        ),
        Mutation(
            "dlg-critical-header",
            DELEGATION,
            "    if needs_an_extension(header):",
            "    if False:",
        ),
        Mutation(
            "dlg-unknown-member",
            DELEGATION,
            "    if set(grant) - GRANT_MEMBERS:",
            "    if False:",
        ),
        Mutation(
            "dlg-scope-syntax",
            DELEGATION,
            '    if scope is None:\n        raise InvalidDelegation("delegation_scope_shape")',
            "    if scope is None:\n        scope = frozenset(raw_scope.split())",
        ),
        Mutation(
            "dlg-exp-after-iat",
            DELEGATION,
            "    if expires_at <= issued_at:",
            "    if False:",
        ),
        Mutation(
            "dlg-null-token",
            DELEGATION,
            '    if "token_jti" in grant:',
            '    if grant.get("token_jti") is not None:',
        ),
        Mutation(
            "dlg-null-resource",
            DELEGATION,
            '    if "resource" in grant:',
            '    if grant.get("resource") is not None:',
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
            "            effective_cap = min(effective_cap,"
            " subject.depth_limit)",
            "        if False:\n"
            "            effective_cap = min(effective_cap,"
            " subject.depth_limit)",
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
            "a-chain-cut-short-is-an-error-of-the-server",
            APP,
            "        except EvidenceIncomplete as exc:",
            "        except ZeroDivisionError as exc:",
        ),
        Mutation(
            "failed-issue-gives-the-assertion-back",
            APP,
            "                release_delegation_assertion(request.assertion, jti_cache=jti_cache)",
            "                pass",
        ),
        Mutation(
            "entitlement-before-actor-token",
            EXCHANGE,
            "    if actor_token is not None:\n        # Supported only when it names",
            "    if actor_token is not None and False:\n        # Supported only when it names",
            equivalent=(
                "not a removal of a check: the protection is the ORDER of two"
                " checks, which a single-string mutation cannot reverse. Covered"
                " by test_an_actor_token_does_not_reveal_whether_someone_elses_toke"
                "n_is_live."
            ),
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
            '            "live_tokens": token_store._make_room_locked("", now)'
            " or len(token_store),",
        ),
    ],
    "governance": [
        Mutation(
            "request-entitlement-is-enforced",
            APP,
            "        if not client.may_request(target,"
            " strict=settings.require_audience_entitlements):",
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
            "    if subject.client_id == actor.client_id and not"
            " actor.may_request(target, strict=strict):",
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
            CONFIG,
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
            "        elif not caller.may_read(record.client_id, record.audience):",
            "        elif False:",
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
            CLIENTAUTH,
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
            equivalent=(
                "the actor has just authenticated, and authentication refuses a"
                " client past its end date. Kept so the exchange does not depend"
                " on the order of two calls."
            ),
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
            equivalent=(
                "paired with assertion-is-for-the-token-it-names: a value that is"
                " not a non-empty string equals no token identifier, so the"
                " comparison refuses it."
            ),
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
            "proof-typ",
            DPOP,
            '    if media_type(header.get("typ")) != DPOP_TYP:',
            "    if False:",
        ),
        Mutation(
            "proof-alg-allowlist",
            DPOP,
            "    if not isinstance(alg, str) or alg not in SUPPORTED_SIGNING_ALGS:",
            "    if not isinstance(alg, str):",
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
            TOKENS,
            '        claims["cnf"] = {"jkt": record_.dpop_jkt}',
            "        pass",
        ),
        Mutation(
            "introspection-reports-the-binding",
            TOKENS,
            '        | ({"cnf": {"jkt": record_.dpop_jkt}} if record_.dpop_jkt'
            " is not None else {})",
            "        | {}",
        ),
        Mutation(
            "introspection-reports-the-token-type",
            TOKENS,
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
            '                "require": ["iss", "sub", "aud", "exp", "iat",'
            ' "jti"],',
            '                "verify_nbf": False,\n'
            '                "verify_aud": False,\n'
            '                "require": ["iss", "sub", "aud", "exp", "iat",'
            ' "jti"],',
        ),
        Mutation(
            "resource-checks-the-issuer",
            RESOURCE_SERVER,
            '                "verify_nbf": False,\n'
            '                "require": ["iss", "sub", "aud", "exp", "iat",'
            ' "jti"],',
            '                "verify_nbf": False,\n'
            '                "verify_iss": False,\n'
            '                "require": ["iss", "sub", "aud", "exp", "iat",'
            ' "jti"],',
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
            "        moment - PROOF_MAX_AGE_SECONDS - CLOCK_SKEW_SECONDS <="
            " issued <= moment + CLOCK_SKEW_SECONDS",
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
        Mutation(
            "proof-critical-header",
            DPOP,
            "    if needs_an_extension(header):",
            "    if False:",
        ),
    ],
    "keys": [
        Mutation(
            "header-size",
            JOSE,
            "    max_header_length = 4096",
            "    max_header_length = 512000",
        ),
        Mutation(
            "unknown-header-is-ignored",
            JOSE,
            "SUPPORTED_SIGNING_ALGS), strict_check_header=False",
            "SUPPORTED_SIGNING_ALGS), strict_check_header=True",
        ),
        Mutation(
            "no-private-key",
            JOSE,
            "    if PRIVATE_JWK_MEMBERS & set(jwk):",
            "    if False:",
        ),
        Mutation(
            "key-fits-its-algorithm",
            JOSE,
            "    if alg is not None and kty != _KEY_TYPE_FOR_ALG.get(alg):",
            "    if False:",
        ),
        Mutation(
            "curve",
            JOSE,
            '        if jwk.get("crv") != "P-256":',
            "        if False:",
        ),
        Mutation(
            "rsa-minimum",
            JOSE,
            "        if bits < MIN_RSA_BITS:",
            "        if False:",
        ),
        Mutation(
            "rsa-size-is-of-the-number",
            JOSE,
            '        bits = int.from_bytes(modulus, "big").bit_length()',
            "        bits = len(modulus) * 8",
        ),
        Mutation(
            "rsa-maximum",
            JOSE,
            "        if bits > MAX_RSA_BITS:",
            "        if False:",
        ),
        Mutation(
            "rsa-no-leading-zero",
            JOSE,
            "            if raw[0] == 0:",
            "            if False:",
        ),
        Mutation(
            "ec-coordinate-length",
            JOSE,
            "            if len(_number(jwk, member)) != P256_COORDINATE_BYTES:",
            "            if False:",
        ),
        Mutation(
            "numbers-are-canonical-base64url",
            JOSE,
            '    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != value:',
            "    if False:",
        ),
        Mutation(
            "typ-prefix",
            JOSE,
            '    return rest if prefix == "application" and rest and "/" not in rest else lowered',
            "    return lowered",
        ),
        Mutation(
            "b64-is-an-extension",
            JOSE,
            '    return "crit" in header or header.get("b64", True) is not True',
            '    return "crit" in header',
        ),
        Mutation(
            "kid-length",
            CLIENTS,
            "        if not isinstance(kid, str) or len(kid) > MAX_KID_LENGTH:",
            "        if not isinstance(kid, str):",
        ),
        Mutation(
            "use-is-signature",
            CLIENTS,
            '        if jwk.get("use", "sig") != "sig":',
            "        if False:",
        ),
        Mutation(
            "key-ops-verify",
            CLIENTS,
            '        if not isinstance(operations, list) or "verify" not in operations:',
            "        if False:",
        ),
        Mutation(
            "registered-alg",
            CLIENTS,
            "        if alg is not None and alg not in SUPPORTED_SIGNING_ALGS:",
            "        if False:",
        ),
        Mutation(
            "scope-syntax",
            SCOPES,
            "    if not all(is_scope_token(token) for token in tokens):",
            "    if False:",
        ),
        Mutation(
            "scope-separator",
            SCOPES,
            'value.split(" ")',
            "value.split()",
        ),
    ],
    "clientauth": [
        Mutation(
            "bool-is-not-a-date",
            CLIENTAUTH,
            "if isinstance(raw, bool) or not isinstance(raw, (int, float)):",
            "if not isinstance(raw, (int, float)):",
        ),
        Mutation(
            "exp-boundary",
            CLIENTAUTH,
            "    if exp <= now - skew:",
            "    if exp < now - skew:",
        ),
        Mutation(
            "exp-ignored",
            CLIENTAUTH,
            "    if exp <= now - skew:",
            "    if False:",
        ),
        Mutation(
            "exp-too-far",
            CLIENTAUTH,
            "    if exp > now + MAX_ASSERTION_LIFETIME + skew:",
            "    if False:",
        ),
        Mutation(
            "nbf",
            CLIENTAUTH,
            "        if nbf > now + skew:",
            "        if False:",
        ),
        Mutation(
            "iat-future",
            CLIENTAUTH,
            "        if iat > now + skew:",
            "        if False:",
        ),
        Mutation(
            "iat-lifetime",
            CLIENTAUTH,
            "        if exp - iat > MAX_ASSERTION_LIFETIME:",
            "        if False:",
        ),
        Mutation(
            "kid-fallback",
            CLIENTAUTH,
            '    raise InvalidClient("assertion_kid_unknown")',
            "    return client.jwks.keys[0]",
        ),
        Mutation(
            "alg-list",
            CLIENTAUTH,
            "        return jwt.decode(assertion, key, algorithms=[alg], registry=INBOUND).claims",
            "        return jwt.decode(\n"
            "            assertion, key,"
            " algorithms=list(SUPPORTED_SIGNING_ALGS), registry=INBOUND\n"
            "        ).claims",
            equivalent=(
                "the library takes the algorithm from the header, and `alg` is that same value,"
                " already known to be in the list; a key of the other type is refused either way."
                " Kept so that the call says what it means."
            ),
        ),
        Mutation(
            "type",
            CLIENTAUTH,
            "    if client_assertion_type != CLIENT_ASSERTION_TYPE:\n        raise",
            "    if False:\n        raise",
        ),
        Mutation(
            "size",
            CLIENTAUTH,
            '    if len(client_assertion.encode("utf-8", errors="ignore")) > MAX_ASSERTION_BYTES:',
            "    if False:",
        ),
        Mutation(
            "typ",
            CLIENTAUTH,
            '    if "typ" in header and media_type(header["typ"]) not in ACCEPTED_TYP:',
            "    if False:",
        ),
        Mutation(
            "alg-check",
            CLIENTAUTH,
            "    if alg not in SUPPORTED_SIGNING_ALGS:",
            "    if False:",
        ),
        Mutation(
            "kid-required",
            CLIENTAUTH,
            "    if not isinstance(kid, str) or not kid:",
            "    if False:",
        ),
        Mutation(
            "claims-required",
            CLIENTAUTH,
            "    if [c for c in _REQUIRED_CLAIMS if c not in unverified]:",
            "    if False:",
        ),
        Mutation(
            "iss-sub-type",
            CLIENTAUTH,
            "    if not isinstance(issuer_claim, str) or not isinstance(subject_claim, str):",
            "    if False:",
        ),
        Mutation(
            "iss-eq-sub",
            CLIENTAUTH,
            "    if issuer_claim != subject_claim:",
            "    if False:",
        ),
        Mutation(
            "client-id-param",
            CLIENTAUTH,
            "    if client_id is not None and client_id != issuer_claim:",
            "    if False:",
        ),
        Mutation(
            "dummy-unknown-client",
            CLIENTAUTH,
            "        _verify_against_dummy(client_assertion, alg)\n"
            '        raise InvalidClient("client_unknown_or_inactive")',
            '        raise InvalidClient("client_unknown_or_inactive")',
        ),
        Mutation(
            "dummy-unknown-kid",
            CLIENTAUTH,
            "        _verify_against_dummy(client_assertion, alg)\n        raise\n",
            "        raise\n",
        ),
        Mutation(
            "recheck-verified",
            CLIENTAUTH,
            '    if verified.get("iss") != issuer_claim or verified.get("sub") != issuer_claim:',
            "    if False:",
            equivalent=(
                "both readings are of the same bytes, by the same JSON parser. Kept so that nothing"
                " read before the signature was checked is relied on after it."
            ),
        ),
        Mutation(
            "jti-shape",
            CLIENTAUTH,
            "    if not isinstance(jti, str) or not jti:",
            "    if False:",
        ),
        Mutation(
            "jti-length",
            CLIENTAUTH,
            "    if len(jti) > MAX_JTI_LENGTH:",
            "    if False:",
        ),
        Mutation(
            "retain-skew",
            CLIENTAUTH,
            "    retain_until = exp + timedelta(seconds=settings.clock_skew_seconds)",
            "    retain_until = exp",
        ),
        Mutation(
            "replay",
            CLIENTAUTH,
            "    if not first_use:",
            "    if False:",
        ),
        Mutation(
            "replay-full",
            CLIENTAUTH,
            '        raise TemporarilyUnavailable("replay_cache_full") from exc',
            "        first_use = True",
        ),
        Mutation(
            "boundary-500",
            CLIENTAUTH,
            '        raise InvalidClient("assertion_processing_error") from exc',
            "        raise",
        ),
        Mutation(
            "claimed-id-logged",
            CLIENTAUTH,
            "        exc.claimed_client_id = issuer_claim",
            "        pass",
        ),
        Mutation(
            "critical-header",
            CLIENTAUTH,
            "    if needs_an_extension(header):",
            "    if False:",
        ),
        Mutation(
            "exp-after-iat",
            CLIENTAUTH,
            "        if exp <= iat:",
            "        if False:",
        ),
    ],
    "tokens": [
        Mutation(
            "duplicate-jti",
            TOKENS,
            "        if token.jti in self._tokens:",
            "        if False:",
        ),
        Mutation(
            "parent-missing-closed",
            TOKENS,
            "                current = self._tokens.get(current.parent_jti)\n"
            "            return False",
            "                current = self._tokens.get(current.parent_jti)\n"
            "            return True",
        ),
        Mutation(
            "revoked-twice",
            TOKENS,
            "            if record_ is None or record_.revoked_at is not None:",
            "            if record_ is None:",
        ),
        Mutation(
            "empty-scope",
            TOKENS,
            "    if not requested.strip():",
            "    if False:",
        ),
        Mutation(
            "scope-chars",
            TOKENS,
            '    if granted is None:\n        raise InvalidScope("scope contains',
            "    if granted is None:\n"
            "        granted = frozenset(requested.split())\n"
            "    if False:\n"
            '        raise InvalidScope("scope contains',
        ),
        Mutation(
            "scope-subset",
            TOKENS,
            "    if unknown:",
            "    if False:",
        ),
        Mutation(
            "no-audiences",
            TOKENS,
            "    if not allowed:",
            "    if False:",
        ),
        Mutation(
            "several-need-resource",
            TOKENS,
            "        if len(allowed) == 1:",
            "        if True:",
        ),
        Mutation(
            "unknown-resource",
            TOKENS,
            "    if resource not in allowed:",
            "    if False:",
        ),
        Mutation(
            "child-outlives",
            TOKENS,
            "    expires_at = min(expires_at, subject.expires_at)",
            "    pass",
        ),
        Mutation(
            "child-expired",
            TOKENS,
            "    if expires_at <= now:\n        raise InvalidSubjectToken",
            "    if False:\n        raise InvalidSubjectToken",
        ),
        Mutation(
            "parent-link",
            TOKENS,
            "        parent_jti=subject.jti,",
            "        parent_jti=None,",
        ),
        Mutation(
            "cnf-in-token",
            TOKENS,
            '        claims["cnf"] = {"jkt": record_.dpop_jkt}',
            "        pass",
        ),
        Mutation(
            "chainhash-in-token",
            TOKENS,
            '        claims["chain_hash"] = record_.chain_hash',
            "        pass",
        ),
        Mutation(
            "act-in-token",
            TOKENS,
            '        claims["act"] = record_.act_chain',
            "        pass",
        ),
        Mutation(
            "lookup-typ",
            TOKENS,
            '    if decoded.header.get("typ") != ACCESS_TOKEN_TYP:',
            "    if False:",
        ),
        Mutation(
            "lookup-iss",
            TOKENS,
            '    if claims.get("iss") != settings.issuer:',
            "    if False:",
        ),
        Mutation(
            "introspect-parent-chain",
            TOKENS,
            "    if record_ is None or not store.is_active(record_.jti, now):",
            "    if record_ is None or not record_.is_active_at(now):",
        ),
        Mutation(
            "introspect-dpop-type",
            TOKENS,
            '"DPoP" if record_.dpop_jkt else "Bearer"',
            '"Bearer"',
        ),
        Mutation(
            "an-ancestor-is-kept",
            TOKENS,
            "        holding = self._is_no_end_locked(record_)\n        # One",
            "        holding = self._holdings[record_.client_id]\n        # One",
        ),
        Mutation(
            "an-expired-ancestor-stops-counting",
            TOKENS,
            "            holding.counted -= 1\n        while (jti := holding.signed",
            "            pass\n        while (jti := holding.signed",
        ),
        Mutation(
            "an-ancestor-counts-again-when-free",
            TOKENS,
            "            self._uncounted.discard(record_.jti)\n            holding.counted += 1",
            "            self._uncounted.discard(record_.jti)",
        ),
        Mutation(
            "only-expired-records-go",
            EXPIRY,
            "        while self._heap and self._heap[0][0] <= now:",
            "        while self._heap:",
        ),
        Mutation(
            "per-client-quota",
            TOKENS,
            "        if holding is None:",
            "        if True:",
        ),
        Mutation(
            "store-limit",
            TOKENS,
            "            if len(self._tokens) < self._max:\n                return",
            "            if True:\n                return",
        ),
        Mutation(
            "own-room-comes-from-own-records",
            TOKENS,
            "            if (jti := holding.own.pop_expired(now)) is None:",
            "            if (jti := self._own.pop_expired(now)) is None:",
        ),
        Mutation(
            "own-room-is-looked-for-again",
            TOKENS,
            "        while True:\n            self._make_room_in_quota_locked(client_id, now)\n",
            "        self._make_room_in_quota_locked(client_id, now)\n        while True:\n",
        ),
        Mutation(
            "not-dated-before-its-parent",
            TOKENS,
            "    return max(now, subject.issued_at)",
            "    return now",
        ),
        Mutation(
            "a-reused-jti-has-one-expiry",
            "sts/replay.py",
            "                self._expiring.remove(key)\n                self._uncount_locked(key)",
            "                self._uncount_locked(key)",
        ),
        Mutation(
            "parent-has-to-be-recorded",
            TOKENS,
            "            if parent is None:\n                raise",
            "            if False:\n                raise",
        ),
        Mutation(
            "a-hop-is-not-only-its-holders",
            TOKENS,
            "        if record_.signed_by_another:",
            "        if False:",
        ),
        Mutation(
            "a-hop-signed-to-oneself-is-ones-own",
            TOKENS,
            "self.assertion is not None and self.delegator != self.client_id",
            "self.assertion is not None",
        ),
        Mutation(
            "expired-hops-have-a-limit",
            TOKENS,
            "        while len(holding.signed) + len(holding.evidence) + coming "
            "> self._max_per_client:",
            "        while False:",
        ),
        Mutation(
            "an-expired-hop-stops-counting",
            TOKENS,
            "            holding.counted -= 1\n            holding.evidence.add(",
            "            holding.evidence.add(",
        ),
        Mutation(
            "a-hop-that-stopped-counting-is-not-taken-off-again",
            TOKENS,
            "        if jti in self._uncounted:\n",
            "        if False:\n",
        ),
        Mutation(
            "an-expired-hop-that-gets-a-child-stops-counting-once",
            TOKENS,
            "        if record_.jti not in self._uncounted:",
            "        if True:",
        ),
        Mutation(
            "a-client-with-only-evidence-is-remembered",
            TOKENS,
            " and not len(holding.evidence):",
            ":",
        ),
        Mutation(
            "a-full-store-gives-up-hops-last",
            TOKENS,
            "            jti = self._own.pop_expired(now)\n"
            "            if jti is None:\n"
            "                jti = self._signed.pop_expired(now)\n",
            "            jti = self._signed.pop_expired(now)\n"
            "            if jti is None:\n"
            "                jti = self._own.pop_expired(now)\n",
        ),
        Mutation(
            "what-stops-counting-is-looked-for-again",
            TOKENS,
            "        while holding.counted >= self._max_per_client:\n"
            "            self._stop_counting_locked(holding, now)\n",
            "        if holding.counted >= self._max_per_client:\n"
            "            self._stop_counting_locked(holding, now)\n"
            "        while holding.counted >= self._max_per_client:\n",
        ),
        Mutation(
            "a-holders-own-request-displaces-no-hop",
            TOKENS,
            "        if token.signed_by_another:\n            self._make_place",
            "        if True:\n            self._make_place",
        ),
        Mutation(
            "a-hop-that-costs-its-holder-one-costs-nobody-else",
            TOKENS,
            "            if len(self._tokens) >= self._max and token.signed_by_another "
            "and holding:",
            "            if False:",
        ),
        Mutation(
            "a-discarded-hop-is-logged",
            TOKENS,
            "            self._discarded.append((record_, reason))",
            "            pass",
        ),
        Mutation(
            "a-discarded-hop-is-logged-once",
            TOKENS,
            "                    discarded, self._discarded = self._discarded, []",
            "                    discarded = list(self._discarded)",
        ),
        Mutation(
            "a-released-jti-is-forgotten-everywhere",
            "sts/replay.py",
            "                self._expiring.remove((client_id, jti))\n",
            "",
        ),
        Mutation(
            "removed-keys-leave-the-heap",
            EXPIRY,
            "        if len(self._heap) > 2 * len(self._until) + _MIN_COMPACT:",
            "        if False:",
        ),
        Mutation(
            "a-key-has-one-expiry",
            EXPIRY,
            "            if self._until.get(key) == until:\n                del",
            "            if key in self._until:\n                del",
        ),
    ],
    "http": [
        Mutation(
            "repeated-header",
            APP,
            "        if repeated:\n            refusal",
            "        if False:\n            refusal",
        ),
        Mutation(
            "repeated-parameter",
            APP,
            "    if repeated:\n        raise",
            "    if False:\n        raise",
        ),
        Mutation(
            "parameter-count",
            APP,
            "    if keys.total() > MAX_PARAMETERS:",
            "    if False:",
        ),
        Mutation(
            "one-authentication-method",
            APP,
            "    if methods > 1:",
            "    if False:",
        ),
        Mutation(
            "authorization-header-is-answered",
            APP,
            "    if authorization is not None:\n        raise",
            "    if False:\n        raise",
        ),
        Mutation(
            "client-secret-is-answered",
            APP,
            '    if "client_secret" in keys:',
            "    if False:",
        ),
        Mutation(
            "grant-type-missing",
            APP,
            "        if not grant_type:",
            "        if False:",
        ),
        Mutation(
            "token-missing",
            APP,
            "        if not token:\n            raise",
            "        if False:\n            raise",
        ),
        Mutation(
            "head",
            APP,
            '_READ = ["GET", "HEAD"]',
            '_READ = ["GET"]',
        ),
        Mutation(
            "description-charset",
            ERRORS,
            '    return _NOT_ALLOWED_IN_DESCRIPTION.sub("?", text.replace(\'"\', "\'"))',
            "    return text",
        ),
        Mutation(
            "challenge-scheme-is-a-token",
            ERRORS,
            'token if re.fullmatch(r"[A-Za-z0-9-]{1,32}", token) else "Basic"',
            "token",
        ),
        Mutation(
            "unknown-setting-is-reported",
            APP,
            "        for name, meant in unknown_variables().items():",
            "        for name, meant in dict[str, str]().items():",
        ),
        Mutation(
            "dotenv-names-are-read-too",
            CONFIG,
            "    if Path(env_file).is_file():",
            "    if False:",
        ),
        Mutation(
            "configuration-error-is-one-line",
            APP,
            "    except (ValueError, SettingsError) as exc:",
            "    except ZeroDivisionError as exc:",
        ),
        Mutation(
            "issuer-characters",
            CONFIG,
            "        if any(ch.isspace() or not ch.isprintable() for ch in self.issuer):",
            "        if False:",
        ),
        Mutation(
            "issuer-bare-question-mark",
            CONFIG,
            '        if "?" in raw or "#" in raw:',
            "        if parsed.query or parsed.fragment:",
        ),
        Mutation(
            "audience-is-not-this-server",
            CONFIG,
            "            if _comparable(audience) in reserved:",
            "            if audience in {self.issuer, self.token_endpoint}:",
        ),
        Mutation(
            "audience-characters",
            CONFIG,
            "            if any(ch.isspace() or not ch.isprintable() for ch in audience):",
            "            if False:",
        ),
        Mutation(
            "audience-fragment",
            CONFIG,
            '            if "#" in audience:',
            "            if False:",
        ),
    ],
}

TEST_PATHS: dict[str, list[str]] = {
    "verifier": [
        "tests/unit/test_verifier_checks.py",
        "tests/unit/test_verifier_inputs.py",
        "tests/unit/test_verifier.py",
        "tests/unit/test_verifier_audit.py",
        "tests/unit/test_verifier_binding.py",
        "tests/negative/test_properties.py",
        "tests/negative/test_entitlements.py",
        "tests/negative/test_dpop.py",
    ],
    "delegation": [
        "tests/negative/test_hop_proof.py",
        "tests/negative/test_request_contract.py",
        "tests/negative/test_entitlements.py",
        "tests/negative/test_client_auth_attacks.py",
        "tests/negative/test_server_hardening.py",
        "tests/unit/test_verifier.py",
        "tests/interop/test_server_verifier_agreement.py",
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
        "tests/unit/test_token_retention.py",
    ],
    "keys": [
        "tests/unit/test_keys_and_headers.py",
        "tests/unit/test_clients.py",
        "tests/negative/test_request_contract.py",
        "tests/negative/test_dpop.py",
    ],
    "clientauth": [
        "tests/negative/test_client_auth_attacks.py",
        "tests/negative/test_request_contract.py",
        "tests/negative/test_server_hardening.py",
        "tests/unit/test_token_endpoint.py",
    ],
    "tokens": [
        "tests/unit/test_token_retention.py",
        "tests/unit/test_tokens.py",
        "tests/unit/test_issuance.py",
        "tests/negative/test_token_attacks.py",
        "tests/negative/test_exchange_attacks.py",
        "tests/unit/test_exchange.py",
        "tests/negative/test_dpop.py",
        "tests/negative/test_token_verification.py",
        "tests/negative/test_exchange_guards.py",
        "tests/negative/test_request_contract.py",
        "tests/unit/test_replay.py",
    ],
    "http": [
        "tests/unit/test_startup.py",
        "tests/negative/test_request_contract.py",
        "tests/negative/test_token_attacks.py",
        "tests/negative/test_server_hardening.py",
        "tests/unit/test_config.py",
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
            # Not the console's code page, which on Windows cannot read every
            # byte: the output was then None, and the tool stopped there.
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=RUN_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return None


#: pytest exit statuses: 0 everything passed, 1 some test failed. Anything else
#: (interrupted, internal error, usage error, nothing collected) is not a verdict.
PASSED, TESTS_FAILED = 0, 1


def _apply(work: Path, mutation: Mutation, tests: list[str]) -> tuple[str, str]:
    """Try one mutation in a copy. Returns a verdict and what to print."""
    source_path = work / mutation.path
    original = source_path.read_text(encoding="utf-8")
    if mutation.old not in original:
        return "stale", "STRING NOT FOUND - mutation is stale"
    source_path.write_text(original.replace(mutation.old, mutation.new, 1), encoding="utf-8")
    try:
        proc = _pytest(work, tests)
    finally:
        source_path.write_text(original, encoding="utf-8")

    if proc is None:
        return "timeout", f"TIMED OUT after {RUN_TIMEOUT_SECONDS}s"
    if proc.returncode not in (PASSED, TESTS_FAILED):
        return "broken run", f"BROKEN RUN (pytest exit {proc.returncode})"
    if proc.returncode == TESTS_FAILED:
        first = next(
            (
                line.split("::", 1)[1].split(" ", 1)[0]
                for line in proc.stdout.splitlines()
                if line.startswith(("FAILED", "ERROR")) and "::" in line
            ),
            "",
        )
        if mutation.equivalent:
            # The label said no test could notice. One did, so the label is
            # wrong, and it would hide the day the test stops noticing.
            return "wrongly labelled", f"killed by {first}, but labelled equivalent"
        return "killed", f"killed by {first}" if first else "killed"
    if mutation.equivalent:
        return "equivalent", "equivalent (documented)"
    return "survived", "SURVIVED"


def run(targets: list[str], jobs: int) -> int:
    results: list[tuple[str, Mutation, str]] = []
    with (
        tempfile.TemporaryDirectory(prefix="sts-mutate-", ignore_cleanup_errors=True) as tmp,
        ThreadPoolExecutor(jobs) as pool,
    ):
        # One copy of the project for each run that happens at the same time:
        # two mutations in one copy would be tested together.
        copies: Queue[Path] = Queue()
        for number in range(jobs):
            _copy_project(Path(tmp) / str(number))
            copies.put(Path(tmp) / str(number))

        def in_a_copy(target: str, mutation: Mutation | None) -> tuple[str, str]:
            work = copies.get()
            try:
                if mutation is not None:
                    return _apply(work, mutation, TEST_PATHS[target])
                baseline = _pytest(work, TEST_PATHS[target])
                if baseline is not None and baseline.returncode == PASSED:
                    return "passed", ""
                return "failed", baseline.stdout[-1500:] if baseline else "  (timed out)"
            finally:
                copies.put(work)

        for target, (verdict, output) in zip(
            targets, pool.map(lambda name: in_a_copy(name, None), targets), strict=True
        ):
            if verdict != "passed":
                print(
                    f"{target}: the unmutated tests do not pass, so no mutation result would "
                    f"mean anything:\n{output}",
                    file=sys.stderr,
                )
                return 2

        work_list = [(target, mutation) for target in targets for mutation in MUTATIONS[target]]
        heading = ""
        for (target, mutation), (verdict, shown) in zip(
            work_list, pool.map(lambda item: in_a_copy(*item), work_list), strict=True
        ):
            if target != heading:
                heading = target
                print(f"\n=== {target} ({len(MUTATIONS[target])} mutations) ===", flush=True)
            print(f"  {mutation.name:44} {shown}", flush=True)
            results.append((target, mutation, verdict))

    killed = sum(verdict == "killed" for _, _, verdict in results)
    equivalents = [(t, m) for t, m, verdict in results if verdict == "equivalent"]
    survivors = [
        f"{t}/{m.name}" + ("" if verdict == "survived" else f" ({verdict})")
        for t, m, verdict in results
        if verdict not in ("killed", "equivalent")
    ]
    print(f"\n{killed}/{len(results)} mutations killed, {len(equivalents)} equivalent")
    if equivalents:
        print("\nEQUIVALENT - redundant checks, demonstrated not merely assumed:")
        for target, mutation in equivalents:
            print(f"  - {target}/{mutation.name}\n      {mutation.equivalent}")
    if survivors:
        print("\nSURVIVORS - these protections have no test behind them:")
        for name in survivors:
            print(f"  - {name}")
    return 1 if survivors else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run mutation tests on a copy of the project.")
    parser.add_argument("targets", nargs="*", choices=list(MUTATIONS), default=None)
    parser.add_argument(
        "--jobs",
        type=int,
        default=max(1, min(4, (os.cpu_count() or 1) // 2)),
        help="how many mutations to try at once (default: half the processors, at most 4)",
    )
    args = parser.parse_args()
    return run(args.targets or list(MUTATIONS), max(1, args.jobs))


if __name__ == "__main__":
    raise SystemExit(main())
