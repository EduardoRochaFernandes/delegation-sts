# What this supports in a control framework, and what it does not

An auditor does not ask whether a token service is clever. They ask which
control it is part of, who owns that control, and what shows it worked last
quarter. This page relates the project to the frameworks such a person would
bring.

**Nothing here is a claim of compliance.** A piece of software cannot comply
with ISO/IEC 27001 or pass a SOC 2 examination; an organisation does, with
people, procedures and a period of evidence. There are four different things a
mapping like this can mean, and they are kept apart throughout:

| Level | Meaning | What this repository can offer |
|---|---|---|
| 1 | **A technical capability that supports a control** | Yes. That is every row below |
| 2 | **A documented control implementation**: how *this organisation* meets the control, who owns it, how often | No. The repository documents a mechanism, not anyone's control. Its documents can be cited from one |
| 3 | **Evidence that the control operated effectively** over a period | Partly, and only raw material: signed delegation assertions, signed tokens, an audit log, a dated access review. Somebody has to collect and keep them |
| 4 | **Compliance** of an organisation | No, and not something software provides |

So read each "Supports" cell as "a deployment could point at this", and each
"Still needed" cell as the work that turns a capability into a control.

Identifiers and titles were checked against the sources listed at the end.
Where a framework's text is not freely readable, that is said.

## NIST SP 800-53 Rev. 5

| Control | Supports | Still needed |
|---|---|---|
| **AC-2** Account Management | The registry is the complete inventory of identities; each entry can carry an owner, a purpose, an approver and an end date; `valid_until` disables an identity on a date; `python -m sts.review` produces the list for the periodic review AC-2 part j asks for | AC-2's statement is about accounts in general and names service accounts only in its discussion; an organisation has to decide these identities are in scope. The process around the list — who requests, who reviews, how often, what happens to findings — is the control. Nothing here notices that an owner has left |
| **AC-3** Access Enforcement | Every token is bounded by its client's `allowed_scopes`, by the token it was derived from, and by what the delegator granted; resources by `may_request_audiences`, `may_target_audiences` and every earlier delegator's `dlg.resource` | Enforcement at the resource server: this issues tokens, it does not protect an API. A resource server that ignores `aud` or `scope` undoes all of it |
| **AC-4** Information Flow Enforcement | A token names one audience; an exchange can be held to named downstream resources by the registry and by the delegator | The audience limits are opt-in by default ([threat model](threat-model.md)). It governs which service may call which, not what data flows |
| **AC-5** Separation of Duties | A delegatee cannot authorise itself: who must sign is decided by the chain. The service cannot invent a hop nobody signed. The auditor verifies with keys the service did not supply. `owner` may not equal `approved_by` | One process holds the signing key, the stores and the log. Owner and approver are two strings one person can write; the separation is real only where changes to the registry are reviewed |
| **AC-6** Least Privilege | Scope can only narrow down a chain; depth is capped by the delegator, the registry and a hard limit; introspection can be limited to the resources a client serves | The review reports where an identity is still on a permissive default. Deciding that a scope is no longer needed is a person's judgement |
| **AU-2** Event Logging, **AU-3** Content of Audit Records | A line for every token issued, exchanged, introspected or revoked, every bundle exported and every refused request, with the reason, the client, whether it authenticated, and the path | Which events an organisation requires is its decision. There is no log of registry changes; that is the change history of the file |
| **AU-9** Protection of Audit Information | A caller cannot write a line of its own into the log; a health probe cannot discard records; a client that uses up its own quota discards only records of its own that no other token depends on, and not a hop another client signed; a hop that is discarded is named in the log | The log is ordinary process output: unsigned, unchained, readable and writable by whoever runs the process. Protecting it is where it is shipped to. Evidence is in memory. A store that is full altogether discards anybody's, expired hops last, and a client's oldest hops give way to its newer ones: exporting it in time is the operator's task |
| **AU-10** Non-repudiation | Each hop is signed by the delegator with its own key, and the chain is hash-linked; the service signs the token that names the chain. Both verify offline, without the service | Non-repudiation of a *client*, which is whoever holds the key. A bearer token does not prove who *used* it; one bound with DPoP does, to the holder of a key, at a resource server that checks |
| **IA-3** Device Identification and Authentication, **IA-9** Service Identification and Authentication | Every caller is a registered service authenticating with a signed assertion over its own key (`private_key_jwt`); no shared secrets exist | Protecting each private key where the client runs |
| **IA-4** Identifier Management | Client ids are unique, reserved prefixes are refused, a key belongs to one client only, compared in the one way it may be written | Naming conventions and reuse rules over time |
| **IA-5** Authenticator Management | Public keys only in the registry; minimum key strength enforced, on the size of the number itself; assertions are single-use and short-lived; an auditor's key file can date a rotated key | Rotation schedules, and compromise handling: removing a key needs a registry change and a restart |
| **SC-12** Cryptographic Key Establishment and Management | Staged rotation of the service's signing key, with a published key set and a grace period validated against token lifetime | The service's key lives in process memory and is regenerated at restart. No HSM, no KMS, no escrow. Rotation is off by default |
| **SC-13** Cryptographic Protection | ES256 and RS256 only. The `alg` a client writes has to be one of the two and has to fit the type of its registered key; the verifier takes the algorithm for the service's tokens from the key alone. `none` and symmetric algorithms are refused and tested | Whether those algorithms meet an organisation's own standard |
| **SC-23** Session Authenticity | Tokens are signed, audience-bound and short-lived (five minutes unless the deployment sets otherwise; there is no upper limit on that setting); delegation assertions are single-use and bound to a chain, and optionally to one token. With a DPoP proof a token is bound to a key its holder proves possession of on each use | Binding is opt-in unless the deployment requires it, and it holds only where the resource server asks for the proof. No mTLS |

## ISO/IEC 27001:2022, Annex A

Titles as in ISO/IEC 27002:2022, whose clauses Annex A follows. The standard
itself is not freely readable; see the sources.

| Control | Supports | Still needed |
|---|---|---|
| **A.5.3** Segregation of duties | As AC-5 above | As AC-5 above |
| **A.5.15** Access control | Rules for what each identity may hold, reach and look up are in one reviewable file, and enforced on every request | The organisation's access control policy, of which this file would be an implementation |
| **A.5.16** Identity management | One entry per identity, with owner, purpose, approver and end date; nothing authenticates that is not in the file | The full life cycle: this has no joiner-mover-leaver process and no directory behind the names ([governance.md](governance.md)) |
| **A.5.17** Authentication information | No passwords or shared secrets to manage; private keys never reach the server | Handling of private keys on the client side |
| **A.5.18** Access rights | Rights are provisioned only by changing the registry; `valid_until` removes them on a date; `python -m sts.review` supports their periodic review | The review itself, and its record |
| **A.8.2** Privileged access rights | The broadest rights are reported by every review: global introspection, which is a flag, and unlimited audiences, which is what the *absence* of a list means | The token service's operator is privileged and is not constrained by anything here |
| **A.8.3** Information access restriction | Audience and scope on every token; introspection restricted to the holder or the resource addressed | Enforcement at the resource |
| **A.8.5** Secure authentication | Asymmetric client authentication with replay protection and a strict audience rule (RFC 7523 as updated by RFC 10070) | Transport security is assumed; plain HTTP is accepted for localhost only |
| **A.8.15** Logging | As AU-2, AU-3 and AU-9 above | As above |
| **A.8.24** Use of cryptography | As SC-12 and SC-13 above | A key management policy; durable key storage |

## SOC 2 — Trust Services Criteria (common criteria)

Paraphrased; see the note on sources.

| Criterion | Supports | Still needed |
|---|---|---|
| **CC6.1** logical access security over protected assets | Authentication of every caller; tokens scoped to an audience and a set of scopes | The assets themselves are protected by resource servers |
| **CC6.2** registering and authorising users before issuing credentials, and removing them | An identity exists only as an approved registry entry; `valid_until` and `active` remove it | "Approved" is a field. The authorisation is the reviewed change that set it |
| **CC6.3** access authorised, modified or removed by role, with least privilege and segregation of duties | As AC-5 and AC-6 above; the review lists every entitlement | The decisions, and the period of evidence an examination samples |
| **CC7.2** monitoring for anomalies | An audit line for every refusal with its reason; a read-only health endpoint | No alerting, no anomaly detection, no monitoring. This produces events; it does not watch them |

## NIST Cybersecurity Framework 2.0

| Outcome | Supports | Still needed |
|---|---|---|
| **PR.AA-01** "Identities and credentials for authorized users, services, and hardware are managed by the organization" | The registry, its governance fields, and the review | The managing |
| **PR.AA-03** "Users, services, and hardware are authenticated" | Every service, on every request | Users and hardware are out of scope |
| **PR.AA-05** "Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties" | Defined in the registry; enforced by the server; reviewable with `python -m sts.review`; least privilege and separation as in AC-5 and AC-6 | The policy, and the review as an activity with a record |
| **PR.PS-04** "Log records are generated and made available for continuous monitoring" | Generated, one event per line, to standard error | Making them available: shipping, retention and protection are the operator's |
| **DE.CM-09** "Computing hardware and software, runtime environments, and their data are monitored to find potentially adverse events" | Refusals are logged with reasons that distinguish a mistake from an attempt | Monitoring |

## NIST SP 800-207, Zero Trust Architecture

Three of the seven tenets in section 2.1 bear on a token service.

| Tenet | Where this stands |
|---|---|
| 3. "Access to individual enterprise resources is granted on a per-session basis." | A token is for one audience and lives five minutes by default; reaching a second resource means a second token, or a delegation someone signed. The tenet's text adds least privilege "needed to complete the task": scope can only narrow |
| 4. "Access to resources is determined by dynamic policy…" | Only partly. Each request is evaluated against the registry, the chain and the delegator's grant, but the policy is static configuration. There is no device state, behaviour or environment in the decision |
| 6. "All resource authentication and authorization are dynamic and strictly enforced before access is allowed." | Every request is authenticated and authorised before a token is issued. Enforcement before *access* happens at the resource server, which this is not. A revoked token keeps a valid signature until it expires, so prompt revocation needs introspection |

Being a policy decision point for service-to-service calls is the role this
would play in such an architecture. It is not a zero trust architecture, and it
does not make a deployment one.

## What an audit could actually be given

For a deployment that kept them, in rising order of how much they prove:

1. **The registry and its change history**: every identity, what it may do, who
   owns it and who approved it, and when each of those changed.
2. **Dated outputs of `python -m sts.review --json`**: that the list existed and
   what was on it. Not that anyone acted.
3. **The audit log**, if shipped somewhere its writer cannot edit.
4. **Evidence bundles with their tokens**, verified offline: for a given
   delegated action, that each party authorised it and the service issued a
   token for it. This is the one item that does not rest on trusting the
   operator.

What is missing for any of the frameworks above is the same in each case: a
named owner for the control, a stated frequency, and a record that it was done.

## Sources

- **NIST SP 800-53 Rev. 5.** Titles from NIST's OSCAL catalog,
  [NIST_SP-800-53_rev5_catalog.json](https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json)
  (release 5.2.0); publication page
  [csrc.nist.gov/pubs/sp/800/53/r5/upd1/final](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final).
  A per-control reading copy is at
  [csf.tools](https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-2/), which is
  a mirror, not NIST. AC-2 part j reads "Review accounts for compliance with
  account management requirements".
- **ISO/IEC 27001:2022.** Not freely readable. Identifiers and titles were
  checked against the contents of ISO/IEC 27002:2022 in a
  [reseller's preview](https://cdn.standards.iteh.ai/samples/75652/0430bd40787c42488cea9c48525b8fc2/ISO-IEC-27002-2022.pdf)
  and against a
  [public listing of Annex A](https://www.isms.online/iso-27001/annex-a-2022/5-16-identity-management-2022/).
  The two agree; neither is ISO.
- **SOC 2.** The authority is the AICPA's
  [2017 Trust Services Criteria (With Revised Points of Focus – 2022)](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022),
  which needs an account to download and was **not** read. The four criteria
  were confirmed to exist, and are paraphrased, from a copy of the 2017 criteria
  with March 2020 updates. Check the wording against the current edition before
  relying on it.
- **NIST CSF 2.0.** [NIST CSWP 29](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf).
  The outcome texts are quoted exactly.
- **NIST SP 800-207.** [Zero Trust Architecture](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf),
  section 2.1. Tenets 3 and 6 are quoted in full; tenet 4 is cut short.
