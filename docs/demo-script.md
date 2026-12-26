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
