# Prior art

**Status: draft, assembled from research on 2026-12-19. Not yet verified by reading the primary sources.**
Phase 0 requires you to confirm or correct every row below. The honest conclusion
matters more than the favourable one: if the contribution already exists, change
the contribution.

## Things that solve a nearby problem

| Project | What it does | How this differs — *to verify* |
|---|---|---|
| **Keycloak** (token exchange) | Full IdP; implements RFC 8693 token exchange, marked **experimental** for delegation | [Issue #50690](https://github.com/keycloak/keycloak/issues/50690) asks what an auditor can establish after a delegated exchange, unanswered. The claim here is that hops are unverifiable, not that exchange is missing. **Verify by performing an exchange and inspecting the token.** |
| **Ory Hydra** | Certified OAuth2/OIDC server | Check whether it implements RFC 8693 at all, and if so whether hops carry proof |
| **Authentik / Authelia** | Self-hosted IdPs | Primarily browser flows; confirm token-exchange support |
| **SPIFFE / SPIRE** | Workload identity, short-lived SVIDs, attestation-based issuance | Solves *how a workload proves what it is*. This project is about *who authorised a workload to act for whom*. These are complementary, not competing — but check whether SPIRE's delegated identity API already covers the chain |
| **Macaroons** (Google, 2014) | Bearer credentials with cryptographically enforced **caveat attenuation** | **This is the closest conceptual prior art to mechanism 2 (scope attenuation) and arguably to mechanism 3.** Read the paper before claiming novelty |
| **Biscuit tokens** | Attenuable, offline-verifiable tokens with a Datalog policy language | Same warning as macaroons: offline verification of an attenuated chain is exactly biscuit's design goal. Be ready to explain why you are doing it inside OAuth/JWT instead |
| **Entra Agent ID / Agent 365** | Registers and governs Microsoft-platform agents; sponsors, expiry, access packages | Product-level governance inside one vendor's tenant, not a protocol mechanism |
| **`draft-oauth-ai-agents-on-behalf-of-user`** | IETF draft for agents acting on behalf of users | **May already specify a signed-hop mechanism.** If it does, build a reference implementation of it rather than a parallel invention |

## The uncomfortable question to answer in Phase 0

> Macaroons and biscuits already do attenuation and offline chain verification.
> Why implement this as an OAuth 2.0 / RFC 8693 extension instead of using them?

A defensible answer exists — the OAuth ecosystem, resource servers, JWKS
distribution and audit tooling are what enterprises actually run, and neither
macaroons nor biscuits are deployable into an Entra or Keycloak estate — but you
must be able to give it unprompted. An interviewer who knows this field will ask.

Write that answer here once you have read the macaroons paper.

## Verification checklist

- [ ] Read the macaroons paper; record what it does and does not cover
- [ ] Read the biscuit specification
- [ ] Read both IETF drafts in full; record whether either specifies signed hops
- [ ] Run Keycloak, perform a delegated token exchange, inspect the resulting token
- [ ] Search GitHub for existing RFC 8693 implementations that verify hop authorisation
- [ ] Write the "why OAuth and not macaroons" answer above
