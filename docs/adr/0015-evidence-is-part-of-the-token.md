# ADR 0015 — The evidence for a hop is part of the token's record

**Status:** accepted · **Date:** 2026-12-26 · **Amended:** the same day, see
"The newest hop"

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
quota gives up the longest-expired of the tokens it asked for itself. A full
store gives up the longest-expired such token of anybody's, and a hop only when
there is none left. A record that has not expired is never discarded; the request
is answered `503` instead.

**The newest hop.** The first version of this decision protected every record of
a chain but the last. Nothing depends on that one, so it went as soon as its
holder needed room, and its holder is the client that was handed the authority:
the one whose conduct an auditor would be asking about. The audit's author
came back, asked for 2,000 tokens in that client's name, and the hop was gone
without a line in the log. So:

- A hop **signed by another client** is never discarded to make room for its
  holder's own tokens, and once expired it does not take up its quota either.
  A client may hold as many such hops as its quota, besides those that others
  were derived from, and only being handed another makes the longest-expired go.
  A client that exchanges its own token for itself signs that hop itself; those
  count as its own tokens.
- **Every hop that is discarded is named in the audit log**, with its chain hash,
  who signed it, who held it, whose request took its place and why
  (`evidence_discarded`).

**An expired record that others were derived from stops counting against its own
client.** Otherwise a client that delegates a great deal would fill its quota
with records it is not allowed to lose. It is held in place by the records
derived from it, which are limited, for the clients that hold them.

If a chain that does not reach its root is ever found, the export fails and says
so in the audit log. It should not be possible, and it must not leave here
looking like evidence.

## Alternatives

- **A quota for the assertion store.** It fixes the first problem and not the
  second, and leaves two stores that have to agree about what to forget.
- **Charging a whole chain to whoever holds its newest token.** Simple to state,
  but a client at the end of long chains would run out of quota because of
  records other clients made.
- **Discarding hops only when the whole store is full.** Suggested for the
  newest hop, and it undoes the rest. If expired hops counted against nobody, one
  client could fill the store with them and push out everybody's. If they went
  on counting and could not be discarded, a client would lock itself out for
  good after 2,000 hops.
- **Writing evidence to disk.** The real answer to "how long is it kept", and
  still not done; see below.

## Consequences

- What one client can keep in the store is its quota, as many hops again,
  and the ancestors of both. When other clients' records go, a hop of its own that
  was an ancestor may be one no longer, and it keeps those as well until it is next
  handed a hop. That takes other clients' help, and the global limit still holds.
- A client that goes on being delegated to does lose its oldest hops, after 2,000
  newer ones. Two clients working together can do that on purpose: one signs, the
  other exchanges. So can one delegator, to a service that exchanges whatever it
  is sent. It takes a signature by another client for each, and leaves a line in
  the log for each.
- When the **whole** store is full, hops of any client can go, the longest
  expired first. A quota limits how much of that pressure one client can cause;
  enough clients together can still cause it. So evidence is kept while there is
  room and not for a stated time, and [operating.md](../operating.md) still says
  to export it.
- `live_count`, which `/healthz` calls, still walks the whole store.
- Making room no longer depends on how much is stored: entries come out of a
  heap in order of expiry.
- `tests/unit/test_token_retention.py` states the rules, and lets Hypothesis
  look for a sequence of requests that breaks a chain or a count.
