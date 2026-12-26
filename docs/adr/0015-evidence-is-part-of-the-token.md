# ADR 0015 — The evidence for a hop is part of the token's record

**Status:** accepted · **Date:** 2026-12-26

## Context

The server kept two stores: one for tokens, one for the hop assertions behind
them. Each was bounded and each gave up its oldest expired entries when it was
full. An outside audit ([review 0009](../reviews/0009-outside-audit.md)) showed
that the two together did not keep what the project promises to keep:

- **The assertion store had no quota per client.** Any registered client could
  fill it with hops of its own and, once other clients' tokens had expired,
  push out the assertions behind their chains.
- **Whoever started a chain could erase its beginning.** A token's record counted
  against its holder's quota and was discarded when the holder needed room. The
  holder of the root is the first delegator, so requesting enough tokens for
  itself removed the root of a chain that other clients were in.

What was left exported without an error. A bundle that stops before its root
does not verify, and it looks exactly like one that was tampered with, so the
clients in it would have had to explain it.

Both stores also sorted everything they held each time they made room, and full
is the normal state of a process that has run for a while.

## Decision

**One store.** The signed assertion and the name of its delegator are fields of
the token's record. A hop is recorded with its evidence or not at all.

**A record is not discarded while a token derived from it is still recorded.**
Evidence leaves from the newest end of a chain, one whole hop at a time, and
what is left always reaches the root.

**What is discarded, and when.** Nothing, while there is room. A client at its
quota gives up its own longest-expired record, among those nothing was derived
from. A full store gives up the longest-expired of anybody's. A record that has
not expired is never discarded; the request is answered `503` instead.

**An expired record that others were derived from stops counting against its own
client.** Otherwise a client that delegates a great deal would fill its quota
with records it is not allowed to lose. It is held in place by the records
derived from it, which do count, against the clients that hold them.

If a chain that does not reach its root is ever found, the export fails and says
so in the audit log. It should not be possible, and it must not leave here
looking like evidence.

## Alternatives

- **A quota for the assertion store.** It fixes the first problem and not the
  second, and leaves two stores that have to agree about what to forget.
- **Charging a whole chain to whoever holds its newest token.** Simple to state,
  but a client at the end of long chains would run out of quota because of
  records other clients made.
- **Writing evidence to disk.** The real answer to "how long is it kept", and
  still not done; see below.

## Consequences

- What one client can keep in the store is its quota **plus** the ancestors of
  what is in its quota. A chain is at most ten hops, so that is bounded, and the
  global limit bounds it again.
- When the **whole** store is full, records of any client can go, the longest
  expired first. A quota limits how much of that pressure one client can cause;
  enough clients together can still cause it. So evidence is kept while there is
  room and not for a stated time, and [operating.md](../operating.md) still says
  to export it.
- `live_count`, which `/healthz` calls, still walks the whole store.
- Making room no longer depends on how much is stored: entries come out of a
  heap in order of expiry.
- `tests/unit/test_token_retention.py` states the rules, and lets Hypothesis
  look for a sequence of requests that breaks a chain or a count.
