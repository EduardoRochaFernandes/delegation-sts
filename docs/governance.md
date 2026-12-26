# Governing the identities

A token service decides, request by request, what a piece of software may do.
Governance is the slower question behind it: should this identity exist, who
answers for it, is what it may do still right, and who would notice if it were
not. This page says what the project gives an organisation for that question,
and where it stops.

It is written for someone who has to operate, review or audit a deployment, and
it tries not to claim that a mechanism is a control.

## The identities

Every identity here is **non-human**: an agent or a service that authenticates
with a private key it holds. There are no user accounts, no passwords and no
shared secrets ([ADR 0001](adr/0001-no-authorization-endpoint.md)). The
registry's `kind` — `agent`, `service`, `human-proxy` — is a label for a
reader; no rule depends on it.

Each identity is one entry in one file, the client registry. That file is the
whole inventory. Nothing can authenticate that is not in it, and the server
cannot add to it: there is no dynamic registration. So the question "what
non-human identities do we have, and what can each do?" has an answer a person
can read, and `python -m sts.review` prints it.

## What the registry records, and what the server does with it

| Question | Where it is answered | What the server enforces | What it cannot know |
|---|---|---|---|
| Who answers for this identity? | `owner` | With `require_client_governance`, that it is present | That the owner exists, knows, or would act |
| Why does it exist? | `purpose` | As above | Whether the purpose is still true |
| Who agreed to what it may do? | `approved_by` | That it is not written as the same name as `owner`; with the switch, that it is present | That the approval happened, or that the two names are two people |
| When does it end? | `valid_until` | After it: no authentication, no delegation, and no extending a chain that acts for it. Checked on every request, and by the verifier | — |
| What may it hold? | `allowed_scopes` | A ceiling on every token it ever holds | Whether it still needs each one |
| Which resources may it ask for? | `may_request_audiences` | Refused otherwise, as if the resource did not exist; including when it exchanges its own token | — |
| Where may it take delegated authority? | `may_target_audiences`, and every earlier delegator's `dlg.resource` | Both, on every exchange, to the end of the chain | — |
| How deep in a chain may it stand? | `max_delegation_depth` | On every exchange, and by the offline verifier | — |
| Whose tokens may it look up? | `may_introspect_audiences` | Introspection and evidence export | — |
| Which keys speak for it? | `jwks` | One client per key, however the key is written; only signature keys; RSA of 2048 to 4096 bits | Who holds the private half |

The last column is the honest part. A registry entry is a record. It becomes a
control when somebody is accountable for its being true.

## The lifecycle of an identity

| Step | In this project | Outside it |
|---|---|---|
| **Request** | — | Somebody asks for an identity and says what for |
| **Approve** | `approved_by`, different from `owner` | The approval itself: a reviewed change to the file |
| **Create** | A registry entry with a public key; the private key never leaves the client | Generating and storing the private key |
| **Use** | Every token is issued to a named client and every hop is signed by one | — |
| **Review** | `python -m sts.review`, on demand or in a pipeline | A person reading it and deciding, and the record that they did |
| **Rotate a key** | Add the new key, later remove the old; the verifier's key file can date both ([ADR 0011](adr/0011-key-validity-periods.md)) | Deciding when, and telling whoever audits |
| **Renew or expire** | `valid_until` stops the identity, and every chain acting for it, at the end of the date | Noticing in time: `--expiring-within` |
| **Disable** | `active: false`, or removing the entry | The decision; and a restart, which costs the in-memory evidence |
| **Revoke what it holds** | `POST /revoke` by the holder withdraws a token and everything delegated from it | An operator cannot revoke on a client's behalf, and a client that has expired or been disabled can no longer revoke for itself |

Two rows are weaker than they look and are in the threat model: the registry is
read at start-up, so a change to it means a restart; and a restart loses keys,
tokens and evidence.

## Reviewing access

```
python -m sts.review clients.json --expiring-within 60
```

prints, for each client, who owns it and everything it may do, and then what a
reviewer should be told: nobody answers for it; it has no end date, or the date
has passed or is near; it is switched off and still there; it has two keys; it
may introspect everything; nobody has written its audience lists; it may
introspect a resource it does not serve.

Run with `--fail-on-findings` in the pipeline that changes the registry, it
stops a change that leaves an identity unowned from merging unnoticed. Run with
`--json` on a schedule, its output is a dated statement of every identity and
entitlement, which is what a periodic access review starts from.

What it produces is **the list**. The review is a person reading the list and
keeping, changing or removing each line, and the evidence of a review is their
decision recorded somewhere that lasts. This project does not hold that record.

## Who can do what to whom

Separation of duties in a system like this is mostly about the registry file,
because whoever can write it can give any client anything.

| Duty | Held by | Kept apart from |
|---|---|---|
| Deciding what an identity may do | Whoever approves changes to the registry | The identity's owner, as far as a file can show it: `owner` and `approved_by` may not be the same name |
| Holding an identity's private key | The client | The server, which sees public keys only and refuses a registry containing private ones |
| Authorising a delegation | The delegator, by signature | The delegatee, who cannot sign for itself: who must sign is decided by the chain |
| Issuing tokens | The token service | The delegators: the service cannot invent a hop nobody signed |
| Checking a chain afterwards | The auditor, with keys they obtained themselves | The token service: the verifier trusts no key the bundle supplies, and the service's own keys only to say what the service signed |
| Looking a token up | Its holder, or the resource server it is addressed to (who thereby also sees the chain behind it) | Revoking it, which only the holder can do |

The fourth and fifth rows are the reason the project exists. The token service
is the most privileged component, and after an incident it is one of the things
under suspicion. The delegators' signatures bound what it can have done, and
the verifier lets someone else check.

What is **not** separated: one process holds the signing key, the stores and
the audit log; whoever operates it can read all three. And nothing stops one
person writing both `owner` and `approved_by`. The second is caught, if it is
caught, by reviewing the change.

## Accountability and evidence

Three things can be shown after the fact, each to a different standard.

| Evidence | What it shows | Who signed it | Survives a restart? |
|---|---|---|---|
| A delegation assertion | That this delegator authorised this delegatee, for this subject, scope and depth — and, if it said so, this token and destination | The delegator | Only if exported |
| An access token | That the service issued a token for exactly this chain, to this client, for this audience and scope | The service | The client and the resource server hold it |
| The audit log | Every token issued, looked up or revoked, and every request an endpoint refused, with the reason | Nobody | It is ordinary process output; where it goes is the operator's choice |

The first two are evidence a third party can verify without trusting the
operator. The third is not: it is not signed, not chained and not shipped
anywhere, and it is as trustworthy as the place it is kept. It is one event per
line and a caller cannot write a line of its own into it, which is the least a
log reader needs and no more than that.

## Exceptions

A deployment will sometimes need something the defaults forbid, or permit
something they should not. Each of these is a deliberate weakening and each is
visible:

| Exception | How it is made | How it shows |
|---|---|---|
| A client with global introspection | `may_introspect: true` | A finding in every review |
| A client limited to no audiences in particular | No `may_request_audiences` / `may_target_audiences` | A finding in every review |
| An identity with no end date | No `valid_until` | A finding in every review |
| Delegation without proof | `STS_REQUIRE_DELEGATION_ASSERTIONS=false` | The metadata document says so; the chain is RFC 8693's again |
| Auditing a chain signed by a client since disabled | `--include-inactive` on the verifier | It is the auditor's command line, in whatever records the audit |

There is no approval workflow for an exception and no expiry on one, other than
`valid_until` on the client it concerns. Recording why an exception exists is
what `purpose` is for, and it is a line of text.

## Where this stops

An organisation that governs identities properly has things this project does
not try to be:

- **A directory.** `owner` is a string. Nothing resolves it to people.
- **A joiner-mover-leaver process.** A team that is dissolved leaves its clients
  behind unless someone notices. `valid_until` is the backstop, not the process.
- **An entitlement catalogue.** Scopes are words in a list; nothing says what
  `inventory.write` lets a holder do.
- **Certification campaigns.** The review tool makes the list; it does not
  assign it to reviewers, chase them or record their answers.
- **Federation.** Every identity is local to one registry. There is no trust
  between token services.
- **A policy engine.** The rules are the ones on this page, in code. There is no
  language for writing others.
- **Human identities.** By design.

The intended place for this project in a larger estate is behind those things:
an identity governance platform decides that an identity should exist and what
it may do, and writes the registry; this enforces it request by request, proves
each delegation, and hands back a file that can be reviewed.

[control-mapping.md](control-mapping.md) relates all of this to the control
frameworks an auditor would bring, one level at a time.
