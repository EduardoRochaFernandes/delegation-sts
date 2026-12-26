# Prior art

The question this document exists to answer is the uncomfortable one:

> Macaroons and biscuit tokens already do attenuation and offline verification of
> a credential chain. Why implement this inside OAuth 2.0 instead of using them?

A project in this space that cannot answer it has not understood its own
neighbourhood.

## The short answer

**Attenuation and provenance are different problems, and the existing schemes
solve the first one.**

In macaroons and in biscuit, the **holder** narrows its own credential and passes
it on. The scheme guarantees that authority only ever shrinks. What it does not
say is *who* the next holder is: anyone who receives the token can attenuate it
further, and the credential carries no statement of the form "A authorised B".

This project needs the second statement. The question is not "could this
authority have grown"; attenuation already answers that. It is "**who authorised
whom**, and can you show me". (A comment on Keycloak issue
[#50690](https://github.com/keycloak/keycloak/issues/50690) asks what an auditor
can establish afterwards, and starts one step further on: it takes `sub` and
`act` as the record of who authorised whom, and asks whether the action stayed
within it. For one hop, with a user's consent at the start, that is reasonable.
For a chain, the earlier entries of `act` are the token service's word.) That requires each hop to name its
delegatee and be signed by the delegating party, which is a different mechanism
from caveat attenuation.

The IETF gap analysis separates exactly these two concerns:

- **R10** — *Delegation MUST Support Least-Privilege and Authority Attenuation
  Analysis*: what macaroons and biscuit do.
- **R12** — *Delegation Provenance Requirements MUST Be Defined*: "the metadata
  detailing the chain of custody of the authorization artifact itself across
  distinct actors ... and the history of successive actors across delegation
  operations, together with the integrity, verification, and traversal
  procedures applicable to that history."

The draft marks **5 of R12's 7 sub-requirements as RFC gaps**. That is the gap
this project implements, and it is not the gap macaroons fill.

Source: *Delegation for Agentic AI in OAuth-Based Architectures: Requirements and
Gap Analysis*, `draft-cea-list-vaultys-oauth-agent-deleg-reqs-gaps-00`,
<https://www.ietf.org/archive/id/draft-cea-list-vaultys-oauth-agent-deleg-reqs-gaps-00.html>
(read 2026-12-21).

## The second answer: deployability

Even where the mechanisms overlap, neither macaroons nor biscuit is deployable
into the estates this project targets. A resource server behind Entra ID, or a
Keycloak realm, validates JWTs against a published JWKS. It does not speak
macaroon, and adding that means changing every resource server. Everything here —
`at+jwt` access tokens, `dlg+jwt` assertions, JWKS distribution, introspection —
is already in the path those deployments run.

That is an engineering argument, not a cryptographic one, and it should be
presented as such.

## Comparison

| | Macaroons | Biscuit | This project |
|---|---|---|---|
| What narrows authority | Holder adds caveats | Holder attenuates offline | Delegator states the scope it grants |
| Who the next holder is | Not named | Not named | **Named in the assertion and bound to it** |
| Chain of custody between parties | Not represented | Not represented | **The `act` chain plus hash-linked assertions** |
| Offline verification | Requires the root key (see below) | Public key | Public key, auditor-supplied |
| Deployable into a JWT estate | No | No | Yes |

### Claims in that table that still need checking against the primary sources

Marked honestly rather than asserted:

- **Macaroon verification requires the target service's root HMAC key.** This is
  the author's understanding of Birgisson et al. (NDSS 2014), and it is the
  reason third-party caveats need discharge macaroons — but the paper has not
  been read end to end for this document. If it is wrong, the "offline
  verification" row is wrong.
- **Biscuit uses public-key signatures so a third party can verify without a
  shared secret.** Same status: understood, not verified from the specification.
  `biscuitsec.org/docs/reference/specifications/` returned 404 when this was
  written; find the current URL before citing it.
- Whether either scheme has an extension that *does* name the next holder. If one
  does, the "short answer" above needs revising, not defending.

**The table above is therefore not settled.** Until the macaroons paper and the
Biscuit specification have been read against it, those two rows are a working
understanding, not a finding.

## Other things in the neighbourhood

| Project | What it does | Relationship |
|---|---|---|
| **Keycloak** | Full IdP; implements RFC 8693. Standard token exchange is supported; delegation is a preview feature | **Compared directly**, against a running 26.8.4: [keycloak-comparison.md](keycloak-comparison.md). Its delegation is user-to-agent, authorised by a `may_act` claim Keycloak itself writes, and stops after one hop. It does not attempt service-to-service chains, which is the case this project takes on |
| **Ory Hydra** | Certified OAuth2/OIDC server | Whether it implements RFC 8693, and whether hops carry proof, is **unchecked** |
| **SPIFFE / SPIRE** | Workload identity, short-lived SVIDs, attestation-based issuance | Answers *how a workload proves what it is*. This answers *who authorised it to act for whom*. Complementary. SPIRE's delegated identity API has **not** been examined and may overlap more than assumed |
| **Entra Agent ID / Agent 365** | Registers and governs Microsoft-platform agents; sponsors, expiry, access packages | Product-level governance inside one vendor's tenant, not a protocol mechanism. Does not produce an artefact a third party can verify |
| **`draft-oauth-ai-agents-on-behalf-of-user`** | IETF draft: extends the authorization code flow so a **user** can consent to an agent acting for them | **Solves a different problem.** It is front-channel and user-consent-driven; this project is back-channel, machine-to-machine, with no user present. It introduces `requested_actor` and `actor_token` — **not** signed hop assertions or chain hashing. So this project is not aligned with it, and should not claim to be. The version read here is -01, which stated it expired on 9 November 2025; a -02 has since been posted and has not been read |

## What this means for what the project claims

1. **It is not a standard.** `dlg+jwt` and the `dlg` claim are this project's
   invention. They are informed by R12 of the gap analysis, not specified by it.
2. **It is not claimed to be novel**, at least until the unchecked rows above are checked.
   The honest claim is narrower and still worth making: *a working implementation
   of delegation provenance inside the OAuth machinery that real deployments
   already run, in a place the RFCs leave open.*
3. **The gap analysis comes first, the mechanism second.** R12 with five of seven
   sub-requirements unmet is the justification; the signed assertion is just one
   way to meet it.

## Remaining checklist

- [ ] Read Birgisson et al., *Macaroons: Cookies with Contextual Caveats*
      (NDSS 2014), and correct the comparison table
- [ ] Read the biscuit specification; find its current URL
- [x] Run Keycloak and perform a delegated token exchange; record what its token
      actually looks like — done against 26.8.4, see
      [keycloak-comparison.md](keycloak-comparison.md) and `tests/differential/`
- [ ] Check whether Ory Hydra implements RFC 8693
- [ ] Examine SPIRE's delegated identity API
- [ ] Search for existing RFC 8693 implementations that verify hop authorisation
