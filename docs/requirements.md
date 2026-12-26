# Requirements this implementation addresses

Mapped against *Delegation for Agentic AI in OAuth-Based Architectures:
Requirements and Gap Analysis*, `draft-cea-list-vaultys-oauth-agent-deleg-reqs-gaps-00`
([text](https://www.ietf.org/archive/id/draft-cea-list-vaultys-oauth-agent-deleg-reqs-gaps-00.html),
[datatracker](https://datatracker.ietf.org/doc/draft-cea-list-vaultys-oauth-agent-deleg-reqs-gaps/)),
read 2026-12-21.

That draft states requirements **R0–R14** for a delegation model and then scores
the existing RFCs against them, classifying unmet sub-requirements as RFC gaps.
It is a requirements-and-gaps document, not a wire protocol: it says what a model
must define, not how.

**Two honesty notes before the table.**

1. The draft's requirements are of the form "the model MUST *define*" — they are
   satisfied by having a stated, defensible answer, not by any particular
   mechanism. So "addressed" below means *this project defines and enforces an
   answer*, never *this project is conformant*. There is nothing here to be
   conformant to.
2. Each requirement has lettered sub-requirements. Only R1, R9, R11 and R12 have
   been read in full for this document; the rest are mapped from their titles and
   the gap-analysis summaries. **Rows marked ◻ have not been read in detail and
   may be mapped wrongly.**

## Mapping

| Req | Title (abbreviated) | Status | Where |
|---|---|---|---|
| **R1** | Delegation MUST be distinguished from impersonation | **addressed** | Delegation only; there is no code path that omits `act`. R1(b) "the acting party is represented separately from the subject" is `sub` vs `act`; R1(c) "identity collapse is prevented across multi-hop chains" is the nested chain. [ADR 0005](adr/0005-delegation-only.md) |
| **R2** ◻ | Delegated authority MUST be explicitly scoped | **addressed** | `dlg.scope` states what is delegated; three narrowing ceilings in `sts/exchange.py` |
| **R3** ◻ | Delegation constraints MUST be enforceable by a defined actor | **partial** | The STS enforces; the offline verifier re-checks. Resource servers are **not** given a way to enforce beyond `aud` and `scope` |
| **R4** ◻ | Subject, actor and delegate roles MUST be defined | **addressed** | `sub` = subject, `act` = actors innermost-oldest, `client_id` = the authenticated caller |
| **R5** ◻ | Delegation lifetime MUST be bounded | **addressed** | Assertions ≤ 300 s; an exchanged token never outlives its subject |
| **R6** ◻ | Revocation semantics MUST be defined | **addressed** | `parent_jti` linkage: revoking an ancestor withdraws the subtree, for introspection and for further exchange alike. RFC 7009 endpoint. **Gap:** a revoked JWT still verifies cryptographically until it expires, so a resource server that does not introspect keeps accepting it |
| **R7** ◻ | Token validation and introspection requirements MUST be defined | **addressed** | RFC 7662 introspection reports `act` and `chain_hash`; `typ` pins the artefact type |
| **R8** ◻ | Delegation artifact security semantics MUST be defined | **addressed** | `dlg+jwt`, signed by the delegator, single-use `jti`, size and lifetime caps, closed algorithm allowlist |
| **R9** | Delegated authority binding semantics MUST be defined | **addressed, opt-in** | R9 asks what the authority is bound to. Here: to the **delegatee's client identity** (`dlg.to`, checked against the authenticated caller); to **one chain position** (`parent_hash`) and, when the delegator says so, to one token (`dlg.token_jti`); and, when the client sends a DPoP proof, to a **key the presenter proves possession of** (`cnf.jkt`, RFC 9449), which a chain then keeps to its end. The last is not the default, and it constrains the presenter only where the resource server checks |
| **R10** ◻ | Least-privilege and authority attenuation analysis | **addressed** | Scope narrows only, across three ceilings, each with a test that fails when it is removed |
| **R11** | Re-delegation semantics MUST be explicit | **addressed** | R11(a) "whether that mechanism carries re-delegation permission": `dlg.max_depth`, with the smallest cap in the chain winning. R11(b) "depth constraints and chain integrity": per-client depth, a hard ceiling of 10, cycles refused, hash-linked integrity |
| **R12** | Delegation provenance requirements MUST be defined | **partly addressed — and the project's reason to exist** | R12(a) asks for "per-artifact audit metadata (issuer, subject, issuance time, unique artifact identifier) and the history of successive actors ... together with the integrity, verification, and traversal procedures". That is the token record, which holds the assertion, plus the hash-linked chain plus `verifier/verify_chain.py`. The draft marks **5 of 7 sub-requirements as RFC gaps**. **Only R12(a) is implemented.** The remaining sub-requirements, (b) to (g), have not been read closely enough to claim |
| **R13** ◻ | Human approval and autonomous execution semantics | **not addressed** | There is no human in this flow. `draft-oauth-ai-agents-on-behalf-of-user` (an individual draft whose last version, -02, has expired) is the work that set out to address it, by a front-channel route this project does not implement. The draft marks 8 of 9 sub-requirements as gaps |
| **R14** ◻ | Failure semantics MUST be defined | **partial** | Every refusal by the token, introspection, revocation and evidence endpoints has a machine-readable `reason` in the audit log, and a wire error that does not say more than it should. **Not** defined: what a resource server should do when a chain fails to verify |
| **R0** ◻ | Delegation participant identification semantics | **addressed** | Client ids from a registry under change control; `kid`-addressed keys |

## What this project does *not* claim

- It does not implement the IETF agent-delegation draft. That draft extends the
  authorization code flow for **user** consent; this is machine-to-machine with
  no user present. See [prior-art.md](prior-art.md).
- It does not satisfy R13 at all, and only partly satisfies R3 and R14.
- **R9 was the most significant weakness** and is now addressed as an option: tokens can be bound to a key with DPoP (RFC 9449),
  and a chain that is bound stays bound. A deployment that does not require it still issues bearer tokens, and mTLS (RFC 8705) is
  not implemented. See [ADR 0014](adr/0014-sender-constrained-tokens.md).

## Requirement first, mechanism second

The justification for this project is **R12** and the gap analysis, not the
mechanism. The signed assertion is one way to meet a requirement the RFCs leave
open; the requirement is what makes it worth building.
