# A five-minute walkthrough

For presenting the project live or recording it. One terminal, one command, and
what to say while it runs. Nothing here needs a network connection.

**Before starting:** a terminal in the project directory with the virtual
environment already installed, font large enough to read, and this page open
beside it.

```powershell
.\.venv\Scripts\python.exe -m demo.live
```

The command takes a few seconds. Run it once, then talk through the output from
top to bottom; it is numbered to match.

What it prints, abridged:

```text
3. agent obtains a token              -> HTTP 200  token_type=DPoP
4. exchange WITHOUT a hop proof        -> HTTP 400 invalid_request
5. agent delegates to frontend         -> HTTP 200  act={"sub": "frontend"}
6. frontend delegates to backend       -> HTTP 200  act={"sub": "backend", "act": {"sub": "frontend"}}
7. evidence exported by the server     -> HTTP 200, 3 records
8. Server stopped. Everything from here on is offline.

9. Verifier (separate process, PyJWT; trust anchors: the registry file for
   the clients, the service's published keys for the token):

       [0] ok   agent obtained a token for agent
                scope: inventory.read inventory.write
       [1] ok   agent -> frontend
                scope: inventory.read
                limit: to https://api.local/billing https://api.local/orders only
       [2] ok   frontend -> backend
                scope: inventory.read
                limit: to https://api.local/billing only
                token: signed by the token service, and it matches this record

     PASS - every hop is signed, with a key you supplied, by the party that
            had to authorise it; every link recomputes; scope never widens.

            The token service signed the newest token, with a key you
            supplied, and that token names this exact chain: its chain hash
            covers every assertion above, in order. So the service signed
            for this chain, and a bundle put together by hand would have
            no such token.

            Still on the server's word: whether anything was revoked, and,
            for each record not marked as matched by a signed token, its
            identifier, audience, times and exact scope, and the key it is
            bound to, if any.

10. The same bundle with one assertion's scope widened by hand:

       [1] FAIL ? -> ?
                error: bad signature

11. The newest record's audience rewritten, every signature left alone.
    The delegator had signed where its authority could go:

       [2] FAIL ? -> ?
                error: audience outside delegation

12. The newest record's expiry moved two minutes earlier.
    Without the token: PASS - no delegator signs when a token expires.
    With the token the service signed:

     FAIL
       - record … does not match the token the service signed: exp differ

13. The newest token, used at the billing service.
    by the backend, with a proof from its key      -> let in
    a copy, sent as a bearer token                 -> refused - a token bound to a key was presented as a bearer token
    a copy, with a proof from somebody else's key  -> refused - proof was made with a key the token is not bound to
```

| Time | On screen | What to say |
|---|---|---|
| 0:00 | Nothing yet | "An agent calls a service, which calls another. When the request arrives at the last one, whose authority is it carrying? OAuth token exchange writes that down in the token — but nothing proves the earlier services ever agreed. You take the token server's word for it. This project removes the need to." |
| 0:40 | Steps 1–2 | "Three clients, each with its own key pair. The server is started from a file of their **public** keys only. It is a separate process; everything from here is real HTTP." |
| 1:10 | Step 3 | "The agent authenticates by signing with its key — there are no shared secrets anywhere — and gets a token for the first service." |
| 1:30 | Step 4 | "The first service tries to exchange that token to call onward, the way plain RFC 8693 allows. Refused. Here a hop does not happen unless someone authorised it." |
| 2:00 | Steps 5–6 | "Now the agent signs a short statement: *I delegate read access, to the frontend*. With that, the exchange succeeds, and the token records the frontend as the actor. The frontend then does the same for the backend. Look at the `act` claim: backend, acting through frontend." |
| 2:40 | Steps 7–8 | "The server exports the evidence for this chain: the records and the signed statements. No tokens are in it. The backend keeps the token it was given, and the auditor keeps a copy of the server's public keys. Then the server is **stopped**. The rest happens without it." |
| 3:05 | Step 9 | "A different program, using a different JWT library, checks every signature against the public keys in the registry file — which the auditor brings; the keys inside the bundle are ignored. Every hop is signed by the party that had to authorise it. Then it checks the newest token: signed by the server, and naming this exact chain. And it says plainly what it is still *not* vouching for." |
| 3:50 | Step 10 | "Now the same evidence with one statement edited to grant write access. It fails, and names the hop. The signature no longer matches, and nobody without that client's private key can make it match." |
| 4:10 | Step 11 | "A subtler edit: no signature is touched, only the server's record of where the last token could be used. It still fails, because when the frontend delegated it also signed *where* its authority could be taken." |
| 4:25 | Step 12 | "And one nobody delegating could have signed: when the token expired. On its own that passes. Checked against the token the server signed, it fails, and says which claim differs." |
| 4:35 | Step 13 | "Last: the token arriving at the service it was for. From the backend, with a proof made by its key, it is let in. A copy of the same token, sent the way a stolen one would be, is refused: the token is bound to a key the thief does not have." |
| 4:50 | — | "Limits, so nobody is misled: a resource server has to ask for that proof or the binding does nothing, the keys live in memory, and the signed statement is my own format, not a standard. Each of those is written down in the threat model, with the test that pins it." |

## If someone asks

**"Why not just trust the token server?"** — Because after an incident the token
server is one of the things under suspicion. This gives the auditor something to
check that does not depend on it.

**"Doesn't Keycloak do delegation?"** — For a person delegating to an assistant,
yes, as a preview feature, and well. It stops after one hop: a delegated token
cannot be exchanged again. `tests/differential/` shows that against a real
Keycloak 26.8.4. Service-to-service chains are the case this project covers.

**"What does a PASS prove, and what does it not?"** — That each party that handed
authority on signed for it, with a key the auditor supplied, and that scope only
narrowed. With the newest token as well: that the service signed a token for
exactly this chain. Not what the token was used for, and not whether it was
revoked; those are the server's word or the resource server's.

**"What if a client's key is stolen?"** — Whoever has it is that client: they can
get tokens as it, and sign hops *from* it. They cannot sign for anyone else, widen
a scope, or go where another delegator in the chain did not allow. Tokens last
five minutes. The client is disabled in the registry, which today takes a restart
and loses the evidence in memory, so export first. Afterwards the auditor gives
that key an end date, and the verifier refuses hops dated after it. That date is
the server's record unless the token is supplied too.

**"What would it take to run this in production?"** — A database for tokens and
evidence, signing keys in a KMS or HSM, revocation and registry changes without
a restart, rate limiting, the strict options switched on, and a review by someone
who does this for a living. In that order.

**"What would you do next?"** — Make it survive a restart. Keys, tokens and evidence are all in memory,
so evidence nobody exported in time is gone, however well it would have
verified.

**"How do you know the tests test anything?"** — `tools/mutate.py` removes each
security check in turn and confirms a test fails. It found, more than once,
tests that were passing for the wrong reason.

## Other ways to run it

```powershell
.\.venv\Scripts\python.exe -m demo.run_demo   # same chain in one process, plus a bundle forged from scratch
docker compose up --build                     # same demo, three containers
```
