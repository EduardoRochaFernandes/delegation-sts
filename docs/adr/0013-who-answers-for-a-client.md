# ADR 0013 — The registry says who answers for a client, and what it may reach

**Status:** accepted · **Date:** 2026-12-24

## Context

The client registry described what each non-human identity could do: its keys,
its scopes, how deep in a chain it could stand, which resources it was. It said
nothing about who was responsible for it, why it existed, who had agreed to it,
or when anybody would look at it again. And three of the things it did say were
coarser than they needed to be.

A hands-on evaluation of the published project put it plainly: the protocol
work was there and the governance of the identities using it was not. It was
right, and it reproduced the three coarse limits against a running server:

- **any registered client could ask for a token for any configured resource**
  (`resource_audiences` was one server-wide list, and not a boundary);
- **a client allowed to introspect could introspect everything**, for every
  resource and every other client;
- **a registration never ended.**

This project is not an identity governance product and does not become one
here. What a token service *can* do is hold the facts governance needs in the
one file that defines its identities, enforce the ones a server can enforce,
and make the file reviewable.

## Decision

### What an entry records

| Field | |
|---|---|
| `owner` | Who answers for this identity: a team or a role, not a person who may leave |
| `purpose` | Why it exists, in a line |
| `approved_by` | Who agreed to what it may do |
| `valid_until` | The last day it works (a bare date runs to the end of that day, UTC), or an exact moment |

All four are optional, so an existing registry still loads. Two things are
enforced regardless:

- **`owner` and `approved_by` may not be the same party**, compared without
  regard to case, spacing, full-width letters or how an accent is encoded. That
  is separation of duties as far as a file can hold it: whoever answers for an
  identity is not the one who approves it.
- **After `valid_until` the client is unusable**, as if it were marked
  inactive: it cannot authenticate, an assertion it signed is no longer
  accepted as a delegation, and no chain that acts for it, or through a token it
  holds, can be extended by anyone. The check is made on every request, not
  when the file is loaded, so a registration ends when it says it does and not
  at the next restart. The offline verifier, given the registry, applies the
  same date to every hop.

`STS_REQUIRE_CLIENT_GOVERNANCE` makes owner, purpose and approver mandatory: the
server refuses to load a registry in which any client lacks one.

### What an entry limits

| Field | Limits | Absent | Empty list |
|---|---|---|---|
| `may_request_audiences` | resources it may ask for a token in its own name | any configured | none |
| `may_target_audiences` | resources it may aim an *exchanged* token at | any configured | none |
| `may_introspect_audiences` | whose tokens it may look up and export evidence for: those addressed to these resources | its own only | its own only |

A list that is absent (or `null`) means nobody has decided, and keeps the
behaviour from before the field existed. A list that is written is the decision, and an empty
one is a decision too. The two used to be treated alike for
`may_target_audiences`, which left no way to write "this service never asks for
a token of its own" for one client.

`STS_REQUIRE_AUDIENCE_ENTITLEMENTS` turns the registry into an allow-list: an
absent `may_request_audiences` or `may_target_audiences` then means none.

A client that exchanges a token it holds itself is asking for a token of its
own by another door, so `may_request_audiences` applies to that as well as
`may_target_audiences`. Without it a client held to one resource reached any
other in two requests, which a review demonstrated.

This changes one thing for an existing registry: `"may_target_audiences": []`
used to mean any resource and now means none.

A resource a client may not have is refused with the same answer as a resource
that does not exist, so the refusal is not a list of the deployment's resources.

`may_introspect` is kept. It is the global form of the same right, some
deployment may need it, and removing it would break registries. The review
below reports every client that has it.

Reading a token includes exporting its evidence, and a bundle is the whole
chain. So a client entitled to the *last* token of a chain sees the records of
the earlier ones, whatever they were addressed to, which it could not have
introspected one by one. That is what a chain's history is, and it is the same
for a token's holder ([ADR 0008](0008-evidence-export.md)).

### The review

```
python -m sts.review clients.json [--as-of DATE] [--expiring-within DAYS] [--json] [--fail-on-findings]
```

It reads the registry with the server's own loader and prints it as an access
review: one block per client with who owns it and everything it may do, and
under each the things a reviewer should be told without having to notice them.
No owner, purpose or approver. No end date; an end date passed, or close. A
client switched off and still registered. Two keys, which is a rotation nobody
finished. Global introspection. An audience list nobody wrote. Introspection of
a resource it does not serve. Depth and audiences that do not fit each other.

With `--fail-on-findings` it is a gate for the pipeline that changes the file.

## Why this, and not more

- **Why the registry and not a separate governance store.** The registry is the
  thing under change control that the server and the verifier both read. A
  second file would be a second source of truth about the same identities.
- **Why text for owner and approver.** The server has no directory to check a
  name against and should not grow one. What it can do is refuse the
  contradiction it can see, and print the rest for someone who can check.
- **Why defaults stay permissive.** Tightening a default breaks every existing
  registry on upgrade, silently for the operator who did not read the notes.
  Each limit is opt-in per client, there is one switch for the deployment that
  wants allow-lists throughout, and the review names every client still on a
  default.

## Honest limitations

- **Nothing here is verified against the world.** `owner: "inventory-platform"`
  is a string. That the team exists, knows it owns this, and would notice its
  misuse is not something a token service can know.
- **Separation of duties is two strings that differ.** One person can write
  both, and a look-alike letter from another alphabet makes one name into two.
  The control this supports is the review of the change that wrote them, which
  happens wherever the file is kept.
- **A review that runs is not a review that happened.** The tool produces the
  list. Evidence that someone read it and decided is a signed-off change or a
  ticket, outside this repository.
- **`valid_until` ends a client; it does not revoke its tokens.** A token issued
  a minute before the end lives out its five minutes at whatever resource it
  was for. It cannot be exchanged onward. And the client, being unable to
  authenticate, can no longer revoke it; nobody else can either.
- **The registry is read at start-up.** Extending a registration, or ending one
  early, still means a restart, with what that costs (the threat model's
  "disabling a client destroys the evidence about it").
- **No federation, no joiner-mover-leaver process, no entitlement catalogue, no
  certification campaigns.** Those are an identity governance platform's work.
  [governance.md](../governance.md) says where this project stops.

## Consequences

- `sts/clients.py` carries the fields and the three questions the server asks
  of a client: `usable_at`, `may_request`, `may_target`, `may_read`.
- `sts/review.py` is the review.
- `clients.example.json` and both demos' registries are written the way the
  review wants a registry written. Reviewed as of the day it was written, the
  example has no findings except the decommissioned client it is there to show;
  its end dates are fixed, so read later it will, correctly, report them.
- The loader refuses a member written twice, a resource with whitespace in it
  and a name that is not one printable line, and the server warns at start-up
  about a list naming a resource it does not serve.
- `tests/unit/test_governance.py` and `tests/negative/test_entitlements.py`.
